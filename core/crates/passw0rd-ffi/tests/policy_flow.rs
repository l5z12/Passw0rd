//! Organization policies through the C ABI: the account's info carries the effective policy, the
//! generator applies its minimums, and PIN unlock is refused. Needs a test server that can create
//! organizations (Vaultwarden):
//!   PASSW0RD_E2E_SERVER=http://localhost:18080 cargo test -p passw0rd-ffi --test policy_flow -- --include-ignored
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use std::sync::{Arc, Mutex};

use common::{TempDir, call, expect_error, free_input, init, typed};
use passw0rd_bitwarden::account::Account;
use passw0rd_bitwarden::login::{PendingLogin, Step};
use passw0rd_core::p0_shutdown;
use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{Zeroizing, b64};
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    BitwardenEnvironment, BitwardenLoginRequest, BitwardenRegion, ErrorCode, GenerateRequest,
    PassphraseOptions, PasswordOptions, SecureInputRef, SetPinRequest, SyncVaultRequest,
    bitwarden_login_result, generate_request,
};
use reqwest::Method;
use serde_json::json;

const PASSWORD: &str = "correct horse battery staple";

struct Plain;

impl passw0rd_vault::local_unlock::DeviceProtector for Plain {
    fn protect(&self, data: &[u8]) -> passw0rd_vault::Result<Vec<u8>> {
        Ok(data.to_vec())
    }
    fn unprotect(&self, data: &[u8]) -> passw0rd_vault::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(data.to_vec()))
    }
}

/// Creates an organization owned by the account (as the web vault does); None when the server
/// needs a license for that.
async fn create_org(a: &Mutex<Account>, email: &str) -> Option<String> {
    let api = a.lock().unwrap().api();
    let keys = api.get("/accounts/keys").await.unwrap();
    let user_public = b64::decode(keys["publicKey"].as_str().unwrap()).unwrap();
    let org_key = SymmetricKey::generate().unwrap();
    let (org_private, pkcs8) = RsaPrivateKey::generate().unwrap();
    let body = json!({
        "name": "Policy Org",
        "billingEmail": email,
        "planType": 0,
        "key": RsaPublicKey::from_spki(&user_public).unwrap().encrypt_sha1(&org_key.to_bytes()).unwrap().to_string(),
        "keys": {
            "publicKey": b64::encode(org_private.public_key_spki()),
            "encryptedPrivateKey": org_key.encrypt(&pkcs8).unwrap().to_string(),
        },
        "collectionName": org_key.encrypt(b"Default collection").unwrap().to_string(),
    });
    api.api(Method::POST, "/organizations", Some(&body))
        .await
        .ok()
        .map(|org| org["id"].as_str().unwrap().to_owned())
}

/// False when the server does not know the policy type.
async fn set_policy(a: &Mutex<Account>, org: &str, kind: i64, data: serde_json::Value) -> bool {
    let api = a.lock().unwrap().api();
    let body = json!({
        "type": kind, "enabled": true, "data": data,
        "policy": { "enabled": true, "data": data },
    });
    match api
        .api(
            Method::PUT,
            &format!("/organizations/{org}/policies/{kind}"),
            Some(&body),
        )
        .await
    {
        Ok(_) => true,
        Err(e) => {
            eprintln!("policy type {kind} not available: {e}");
            false
        }
    }
}

#[test]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
fn organization_policy_over_the_abi() {
    let server = std::env::var("PASSW0RD_E2E_SERVER").expect("PASSW0RD_E2E_SERVER");
    let email = format!("{}@example.com", passw0rd_crypto::uuid_v4().unwrap());
    let dir = TempDir::new("policy");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let env = passw0rd_bitwarden::env::Environment::self_hosted(&server).unwrap();

    // The owner's other device creates the organization and its policies.
    let org = rt.block_on(async {
        let api = passw0rd_bitwarden::api::Api::new(
            env.clone(),
            passw0rd_bitwarden::api::DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap()),
        )
        .unwrap();
        passw0rd_bitwarden::auth::register(
            &api,
            &email,
            PASSWORD.as_bytes(),
            passw0rd_crypto::bitwarden::Kdf::Pbkdf2 {
                iterations: 600_000,
            },
        )
        .await
        .unwrap();
        let store = Arc::new(passw0rd_bitwarden::store::Store::new(
            dir.0.join("other"),
            Arc::new(Plain),
        ));
        let (_, step) = PendingLogin::begin(
            env.clone(),
            passw0rd_bitwarden::api::DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap()),
            store,
            &email,
            PASSWORD.as_bytes(),
        )
        .await
        .unwrap();
        let Step::Done(a) = step else { panic!() };
        let a = Mutex::new(*a);
        let org = create_org(&a, &email).await?;
        assert!(
            set_policy(
                &a,
                &org,
                2,
                json!({ "minLength": 40, "useNumbers": true, "overridePasswordType": "password" }),
            )
            .await
        );
        assert!(set_policy(&a, &org, 14, serde_json::Value::Null).await);
        // Vaultwarden does not implement the maximum vault timeout policy.
        let timeout = set_policy(&a, &org, 9, json!({ "minutes": 30, "action": "lock" })).await;
        Some((org, timeout))
    });
    let Some((_, timeout_policy)) = org else {
        eprintln!("skipped: the server cannot create organizations without a license");
        return;
    };

    init(&dir.0.join("data"));
    let pw = typed(PASSWORD);
    let R::BitwardenLogin(result) = call(Op::BitwardenLogin(BitwardenLoginRequest {
        environment: Some(BitwardenEnvironment {
            region: BitwardenRegion::SelfHosted as i32,
            base_url: server.clone(),
            ..Default::default()
        }),
        email: email.clone(),
        password: Some(SecureInputRef { id: pw }),
        label: String::new(),
    })) else {
        panic!("login failed")
    };
    free_input(pw);
    let Some(bitwarden_login_result::Step::Vault(vault)) = result.step else {
        panic!("expected a finished login")
    };
    let id = vault.id.clone();
    let R::Vault(info) = call(Op::SyncVault(SyncVaultRequest {
        vault_id: id.clone(),
    })) else {
        panic!("sync failed")
    };

    // The effective policy.
    let policy = info.policy.expect("the account info carries its policy");
    let generator = policy.generator.expect("a generator policy");
    assert_eq!(generator.min_length, 40);
    assert_eq!(generator.override_type, "password");
    assert!(policy.pin_disabled);
    if timeout_policy {
        assert_eq!(policy.max_vault_timeout_minutes, 30);
        assert!(!policy.vault_timeout_logs_out);
    }

    // The generator raises the options for this account; other requests are untouched.
    let short = PasswordOptions {
        length: 8,
        lowercase: true,
        ..Default::default()
    };
    let R::Generated(g) = call(Op::Generate(GenerateRequest {
        options: Some(generate_request::Options::Password(short)),
        vault_id: id.clone(),
    })) else {
        panic!("generate failed")
    };
    assert_eq!(g.value.chars().count(), 40);
    assert!(g.value.chars().any(|c| c.is_ascii_digit()));
    let R::Generated(g) = call(Op::Generate(GenerateRequest {
        options: Some(generate_request::Options::Password(short)),
        vault_id: String::new(),
    })) else {
        panic!("generate failed")
    };
    assert_eq!(g.value.chars().count(), 8);
    assert_eq!(
        expect_error(Op::Generate(GenerateRequest {
            options: Some(generate_request::Options::Passphrase(PassphraseOptions {
                words: 5,
                separator: "-".into(),
                ..Default::default()
            })),
            vault_id: id.clone(),
        })),
        ErrorCode::PermissionDenied
    );

    // PIN unlock is not allowed.
    let pin = typed("1234");
    assert_eq!(
        expect_error(Op::SetPin(SetPinRequest {
            vault_id: id.clone(),
            pin: Some(SecureInputRef { id: pin }),
            persist: true,
        })),
        ErrorCode::PermissionDenied
    );
    free_input(pin);
    assert_eq!(p0_shutdown(), 0);
}
