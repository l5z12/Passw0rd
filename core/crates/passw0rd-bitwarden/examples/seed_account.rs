//! Test helper: registers an account on a local test server and adds one login to it.
//!
//!   cargo run -p passw0rd-bitwarden --example seed_account -- <server-url> <email> <password> [policies]
//!
//! With `policies`, the account also owns an organization with a password generator policy
//! (40 characters, numbers), "remove unlock with PIN" and "restricted item types" (cards); the
//! server must allow organizations (Vaultwarden).
//!
//! Used by the UI tests; never point it at a real server.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use passw0rd_bitwarden::BwError;
use passw0rd_bitwarden::account::{self, Account};
use passw0rd_bitwarden::api::{Api, DeviceInfo};
use passw0rd_bitwarden::auth::{self, Credentials, GrantOutcome};
use passw0rd_bitwarden::env::Environment;
use passw0rd_bitwarden::store::Store;
use passw0rd_crypto::bitwarden::Kdf;
use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{Zeroizing, b64};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{Item, Login, LoginUri};
use passw0rd_vault::local_unlock::DeviceProtector;
use reqwest::Method;
use serde_json::{Value, json};

struct Plain;

impl DeviceProtector for Plain {
    fn protect(&self, data: &[u8]) -> passw0rd_vault::Result<Vec<u8>> {
        Ok(data.to_vec())
    }
    fn unprotect(&self, data: &[u8]) -> passw0rd_vault::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(data.to_vec()))
    }
}

async fn run(
    server: &str,
    email: &str,
    password: &str,
    policies: bool,
) -> passw0rd_bitwarden::Result<()> {
    let env = Environment::self_hosted(server)?;
    let device = || DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap_or_default());
    let api = Arc::new(Api::new(env.clone(), device())?);
    auth::register(
        &api,
        email,
        password.as_bytes(),
        Kdf::Pbkdf2 {
            iterations: 600_000,
        },
    )
    .await?;
    let pre = auth::prelogin(&api, email).await?;
    let creds = Credentials::derive(email, password.as_bytes(), &pre)?;
    let GrantOutcome::Success(grant) = auth::password_grant(&api, &creds, None, None).await? else {
        return Err(passw0rd_bitwarden::BwError::Server(
            "the seeding login needs a second factor".into(),
        ));
    };
    let keys = auth::login_keys(&grant.body, &creds)?;
    let dir = std::env::temp_dir().join(format!("p0-seed-{}", passw0rd_crypto::uuid_v4()?));
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let h = Mutex::new(Account::from_login(api, store, &creds, &grant, &keys)?);
    account::sync(&h).await?;
    account::save_item(
        &h,
        Item {
            name: "Seeded login".into(),
            data: Some(Data::Login(Login {
                username: "seed@example.com".into(),
                password: "Seeded-Pa55word".into(),
                uris: vec![LoginUri {
                    uri: "https://seed.example.com".into(),
                    r#match: 0,
                }],
                ..Login::default()
            })),
            ..Item::default()
        },
        false,
    )
    .await?;
    if policies {
        add_policy_org(&h, email).await?;
    }
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// An organization owned by the account (created the way the web vault does), with policies that
/// bind owners too.
async fn add_policy_org(h: &Mutex<Account>, email: &str) -> passw0rd_bitwarden::Result<()> {
    let api = h
        .lock()
        .map_err(|_| BwError::Protocol("lock".into()))?
        .api();
    let keys = api.get("/accounts/keys").await?;
    let user_public = keys["publicKey"]
        .as_str()
        .and_then(b64::decode)
        .ok_or_else(|| BwError::Protocol("no public key".into()))?;
    let org_key = SymmetricKey::generate()?;
    let (org_private, pkcs8) = RsaPrivateKey::generate()?;
    let body = json!({
        "name": "Policy Org",
        "billingEmail": email,
        "planType": 0,
        "key": RsaPublicKey::from_spki(&user_public)?.encrypt_sha1(&org_key.to_bytes())?.to_string(),
        "keys": {
            "publicKey": b64::encode(org_private.public_key_spki()),
            "encryptedPrivateKey": org_key.encrypt(&pkcs8)?.to_string(),
        },
        "collectionName": org_key.encrypt(b"Default collection")?.to_string(),
    });
    let org = api.api(Method::POST, "/organizations", Some(&body)).await?;
    let org = org["id"]
        .as_str()
        .ok_or_else(|| BwError::Protocol("no organization id".into()))?;
    for (kind, data) in [
        (2, json!({ "minLength": 40, "useNumbers": true })),
        (14, Value::Null),
        (15, Value::Null),
    ] {
        // Vaultwarden reads {"policy": {...}}; Bitwarden the fields themselves.
        let body = json!({
            "type": kind, "enabled": true, "data": data,
            "policy": { "enabled": true, "data": data },
        });
        api.api(
            Method::PUT,
            &format!("/organizations/{org}/policies/{kind}"),
            Some(&body),
        )
        .await?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (server, email, password, policies) = match args.as_slice() {
        [s, e, p] => (s, e, p, false),
        [s, e, p, flag] if flag == "policies" => (s, e, p, true),
        _ => {
            eprintln!("usage: seed_account <server-url> <email> <password> [policies]");
            return ExitCode::from(2);
        }
    };
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    match rt.block_on(run(server, email, password, policies)) {
        Ok(()) => {
            println!("seeded {email}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("seeding failed: {e}");
            ExitCode::FAILURE
        }
    }
}
