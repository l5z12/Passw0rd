//! End-to-end tests against a real Bitwarden-compatible server (see tests/e2e/docker-compose.yml).
//!
//! Ignored by default. Run with:
//!   docker compose -f tests/e2e/docker-compose.yml up -d vaultwarden
//!   PASSW0RD_E2E_SERVER=http://localhost:18080 cargo test -p passw0rd-bitwarden --test server -- --include-ignored
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::print_stderr
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use passw0rd_bitwarden::BwError;
use passw0rd_bitwarden::account::{self, Account};
use passw0rd_bitwarden::api::{Api, DeviceInfo};
use passw0rd_bitwarden::auth::{self, Credentials, GrantOutcome, SecondFactor};
use passw0rd_bitwarden::env::Environment;
use passw0rd_bitwarden::login::{PendingLogin, Step};
use passw0rd_bitwarden::notifications::{self, HubEvent};
use passw0rd_bitwarden::store::Store;
use passw0rd_bitwarden::{auth_request, send};
use passw0rd_crypto::bitwarden::Kdf;
use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{Zeroizing, b64};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{
    Folder, Item, Login, LoginUri, ReceivedSend, SendDraft, SendType, TwoFactorProvider,
};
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

const PASSWORD: &[u8] = b"correct horse battery staple";
const KDF: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};

fn server() -> String {
    std::env::var("PASSW0RD_E2E_SERVER")
        .expect("set PASSW0RD_E2E_SERVER to a test server, e.g. http://localhost:18080")
}

fn env() -> Environment {
    Environment::self_hosted(&server()).unwrap()
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "p0-bw-{tag}-{}",
        passw0rd_crypto::uuid_v4().unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn new_api() -> Arc<Api> {
    Arc::new(Api::new(env(), DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap())).unwrap())
}

async fn new_user() -> String {
    let email = format!("{}@example.com", passw0rd_crypto::uuid_v4().unwrap());
    auth::register(&new_api(), &email, PASSWORD, KDF)
        .await
        .unwrap();
    email
}

async fn creds(api: &Api, email: &str) -> Credentials {
    let pre = auth::prelogin(api, email).await.unwrap();
    Credentials::derive(email, PASSWORD, &pre).unwrap()
}

/// Logs in (no second factor) and returns a fresh account.
async fn login(email: &str, store: Arc<Store>) -> Account {
    let api = new_api();
    let c = creds(&api, email).await;
    let GrantOutcome::Success(grant) = auth::password_grant(&api, &c, None, None).await.unwrap()
    else {
        panic!("expected a plain login");
    };
    let keys = auth::login_keys(&grant.body, &c).unwrap();
    Account::from_login(api, store, &c, &grant, &keys).unwrap()
}

fn login_item(name: &str, user: &str, password: &str) -> Item {
    Item {
        name: name.into(),
        data: Some(Data::Login(Login {
            username: user.into(),
            password: password.into(),
            uris: vec![LoginUri {
                uri: "https://example.com/login".into(),
                r#match: 0,
            }],
            ..Login::default()
        })),
        ..Item::default()
    }
}

fn password_of(item: &Item) -> String {
    match &item.data {
        Some(Data::Login(l)) => l.password.clone(),
        _ => panic!("not a login"),
    }
}

fn find(h: &Mutex<Account>, id: &str) -> Option<Item> {
    let a = h.lock().unwrap();
    a.doc().unwrap().items.iter().find(|i| i.id == id).cloned()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn account_lifecycle() {
    let email = new_user().await;
    let dir = temp_dir("life");
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let h = Mutex::new(login(&email, Arc::clone(&store)).await);

    // Empty vault.
    account::sync(&h).await.unwrap();
    assert!(h.lock().unwrap().doc().unwrap().items.is_empty());
    assert_eq!(h.lock().unwrap().fingerprint().unwrap().len(), 5);

    // Create, then read back from the server.
    let saved = account::save_item(&h, login_item("Example", "alice", "pw-1"), false)
        .await
        .unwrap();
    let id = saved.id.clone();
    assert!(!id.is_empty());
    account::sync(&h).await.unwrap();
    let item = find(&h, &id).unwrap();
    assert_eq!(item.name, "Example");
    assert_eq!(password_of(&item), "pw-1");

    // Update: the old password moves to the history.
    let mut edit = item.clone();
    if let Some(Data::Login(l)) = &mut edit.data {
        l.password = "pw-2".into();
    }
    account::save_item(&h, edit, false).await.unwrap();
    account::sync(&h).await.unwrap();
    let item = find(&h, &id).unwrap();
    assert_eq!(password_of(&item), "pw-2");
    assert_eq!(item.password_history[0].password, "pw-1");

    // Edits from a redacted copy keep the stored secret.
    let mut redacted = item.clone();
    if let Some(Data::Login(l)) = &mut redacted.data {
        l.password.clear();
    }
    redacted.name = "Example (renamed)".into();
    account::save_item(&h, redacted, true).await.unwrap();
    account::sync(&h).await.unwrap();
    let item = find(&h, &id).unwrap();
    assert_eq!(item.name, "Example (renamed)");
    assert_eq!(password_of(&item), "pw-2");

    // Folders.
    let folder = account::save_folder(
        &h,
        Folder {
            name: "Work".into(),
            ..Folder::default()
        },
    )
    .await
    .unwrap();
    let mut moved = item.clone();
    moved.folder_id.clone_from(&folder.id);
    account::save_item(&h, moved, true).await.unwrap();
    account::save_folder(
        &h,
        Folder {
            name: "Work/Servers".into(),
            ..folder.clone()
        },
    )
    .await
    .unwrap();
    account::sync(&h).await.unwrap();
    {
        let a = h.lock().unwrap();
        let doc = a.doc().unwrap();
        assert_eq!(doc.folders.len(), 1);
        assert_eq!(doc.folders[0].name, "Work/Servers");
        assert_eq!(doc.items[0].folder_id, folder.id);
    }
    account::delete_folder(&h, &folder.id).await.unwrap();
    account::sync(&h).await.unwrap();
    assert!(find(&h, &id).unwrap().folder_id.is_empty());

    // Favorite.
    account::set_favorite(&h, &id, true).await.unwrap();
    account::sync(&h).await.unwrap();
    assert!(find(&h, &id).unwrap().favorite);

    // Attachments.
    let content = b"attachment bytes \x00\x01\x02".repeat(1000);
    match account::add_attachment(&h, &id, "notes.bin", &content).await {
        // Bitwarden requires premium (a license on self-hosted servers) for attachments.
        Err(BwError::Server(m)) if m.contains("premium") => {
            eprintln!("attachments skipped: {m}");
        }
        result => {
            assert_eq!(result.unwrap().attachment_count, 1);
            account::sync(&h).await.unwrap();
            let item = find(&h, &id).unwrap();
            assert_eq!(item.attachments.len(), 1);
            assert_eq!(item.attachments[0].file_name, "notes.bin");
            let att = item.attachments[0].id.clone();
            let back = account::download_attachment(&h, &id, &att).await.unwrap();
            assert_eq!(&back[..], &content[..]);
            account::delete_attachment(&h, &id, &att).await.unwrap();
            assert!(find(&h, &id).unwrap().attachments.is_empty());
        }
    }

    // Trash, restore, delete.
    account::trash_item(&h, &id, false).await.unwrap();
    assert_ne!(find(&h, &id).unwrap().deleted_date, 0);
    account::sync(&h).await.unwrap();
    assert_ne!(find(&h, &id).unwrap().deleted_date, 0);
    account::restore_item(&h, &id).await.unwrap();
    account::sync(&h).await.unwrap();
    assert_eq!(find(&h, &id).unwrap().deleted_date, 0);
    let second = account::save_item(&h, login_item("Second", "bob", "x"), false)
        .await
        .unwrap();
    account::trash_item(&h, &second.id, false).await.unwrap();
    account::empty_trash(&h).await.unwrap();
    account::sync(&h).await.unwrap();
    assert!(find(&h, &second.id).is_none());
    assert!(find(&h, &id).is_some());

    // Lock, then unlock offline from the cache.
    let (kdf, salt) = h.lock().unwrap().kdf();
    h.lock().unwrap().lock();
    assert!(matches!(h.lock().unwrap().doc(), Err(BwError::Locked)));
    let mk = passw0rd_crypto::bitwarden::derive_master_key(PASSWORD, &salt, &kdf).unwrap();
    let wrong = passw0rd_crypto::bitwarden::derive_master_key(b"nope", &salt, &kdf).unwrap();
    assert!(matches!(
        h.lock().unwrap().unlock_with_master_key(&wrong),
        Err(BwError::WrongPassword)
    ));
    h.lock().unwrap().unlock_with_master_key(&mk).unwrap();
    assert_eq!(password_of(&find(&h, &id).unwrap()), "pw-2");

    // PIN-style local key.
    let local = h.lock().unwrap().local_key().unwrap();
    let again = h.lock().unwrap().local_key().unwrap();
    assert!(
        local.expose(|a| again.expose(|b| a == b)),
        "the local key is reused"
    );
    h.lock().unwrap().lock();
    h.lock().unwrap().unlock_with_local_key(&local).unwrap();
    assert!(find(&h, &id).is_some());

    // A restart: the stored record + refresh token give a working session, once unlocked (the
    // token is sealed with a key the user key opens).
    drop(h);
    let records = store.load_all();
    assert_eq!(records.len(), 1);
    assert!(records[0].refresh_token.is_none() && records[0].session.is_some());
    let device = DeviceInfo::new(store.device_id().unwrap());
    let mut reloaded =
        Account::from_record(records[0].clone(), Arc::clone(&store), device).unwrap();
    assert!(!reloaded.is_unlocked());
    assert!(!reloaded.has_session());
    reloaded.unlock_with_master_key(&mk).unwrap();
    assert!(reloaded.has_session());
    let h = Mutex::new(reloaded);
    account::sync(&h).await.unwrap();
    assert_eq!(password_of(&find(&h, &id).unwrap()), "pw-2");

    // Logout forgets everything on this device.
    h.lock().unwrap().forget().unwrap();
    assert!(store.load_all().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

/// Two-step login settings can only be managed from the web vault (`client_id=web`): the server
/// refuses desktop tokens there. Logs in as the web vault and calls the API with that token.
async fn web_api(email: &str, hash: &str, method: Method, path: &str, body: &Value) -> Value {
    let (status, value) = web_api_status(email, hash, method, path, body).await;
    assert!(status.is_success(), "{path}: {status} {value}");
    value
}

/// [`web_api`] without the success check: the status and the (normalized) answer.
async fn web_api_status(
    email: &str,
    hash: &str,
    method: Method,
    path: &str,
    body: &Value,
) -> (reqwest::StatusCode, Value) {
    let env = env();
    let http = reqwest::Client::new();
    let device = passw0rd_crypto::uuid_v4().unwrap();
    let token: Value = http
        .post(passw0rd_bitwarden::env::endpoint(
            &env.identity,
            "/connect/token",
        ))
        .header("Bitwarden-Client-Name", "web")
        .header(
            "Bitwarden-Client-Version",
            passw0rd_bitwarden::COMPATIBLE_CLIENT_VERSION,
        )
        .header("Device-Type", "9")
        .form(&[
            ("grant_type", "password"),
            ("username", email),
            ("password", hash),
            ("scope", "api offline_access"),
            ("client_id", "web"),
            ("deviceType", "9"),
            ("deviceIdentifier", &device),
            ("deviceName", "chrome"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access = token["access_token"]
        .as_str()
        .expect("web login")
        .to_owned();
    let response = http
        .request(method, passw0rd_bitwarden::env::endpoint(&env.api, path))
        .bearer_auth(access)
        .header("Bitwarden-Client-Name", "web")
        .header(
            "Bitwarden-Client-Version",
            passw0rd_bitwarden::COMPATIBLE_CLIENT_VERSION,
        )
        .header("Device-Type", "9")
        .json(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    (status, passw0rd_bitwarden::json::normalize(value))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn two_step_login_with_authenticator_and_remember() {
    let email = new_user().await;
    let store = Arc::new(Store::new(temp_dir("2fa"), Arc::new(Plain)));
    let _known = login(&email, Arc::clone(&store)).await;
    let totp = enable_authenticator(&email).await;
    let now = unix_now;

    // A new login now needs the code.
    let api2 = new_api();
    let c2 = creds(&api2, &email).await;
    let outcome = auth::password_grant(&api2, &c2, None, None).await.unwrap();
    let GrantOutcome::TwoFactor { options, .. } = outcome else {
        panic!("expected two-step login, got {outcome:?}");
    };
    assert!(
        options
            .iter()
            .any(|o| o.provider == TwoFactorProvider::Authenticator as i32)
    );

    // A wrong code is refused with the server's message.
    let wrong = SecondFactor {
        provider: TwoFactorProvider::Authenticator,
        token: Zeroizing::new("000000".into()),
        remember: false,
    };
    let err = auth::password_grant(&api2, &c2, Some(&wrong), None)
        .await
        .unwrap_err();
    assert!(matches!(err, BwError::Server(_)), "{err:?}");

    // The right code, remembered.
    let right = SecondFactor {
        provider: TwoFactorProvider::Authenticator,
        // The enabling code was just used; the server refuses replays but accepts the next step.
        token: Zeroizing::new(totp.code_at(now() + 30).unwrap().0.to_string()),
        remember: true,
    };
    let GrantOutcome::Success(grant) = auth::password_grant(&api2, &c2, Some(&right), None)
        .await
        .unwrap()
    else {
        panic!("expected success");
    };
    let keys = auth::login_keys(&grant.body, &c2).unwrap();
    let remember = keys.two_factor_token.clone().expect("remember token");

    // The remember token replaces the code next time (same device).
    let api3 = Arc::new(Api::new(env(), api2.device.clone()).unwrap());
    let c3 = creds(&api3, &email).await;
    let token = SecondFactor {
        provider: TwoFactorProvider::Remember,
        token: remember,
        remember: false,
    };
    let outcome = auth::password_grant(&api3, &c3, Some(&token), None)
        .await
        .unwrap();
    assert!(matches!(outcome, GrantOutcome::Success(_)), "{outcome:?}");
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Turns on the authenticator app for an account (what the web vault does). The code used to
/// turn it on is spent; use the next one.
async fn enable_authenticator(email: &str) -> passw0rd_tools::totp::Totp {
    let hash = creds(&new_api(), email)
        .await
        .server_hash()
        .unwrap()
        .to_owned();
    let setup = web_api(
        email,
        &hash,
        Method::POST,
        "/two-factor/get-authenticator",
        &json!({ "masterPasswordHash": hash }),
    )
    .await;
    let secret = setup["authenticator"]["key"]
        .as_str()
        .or_else(|| setup["key"].as_str())
        .unwrap()
        .to_owned();
    let verification = setup["userVerificationToken"].clone();
    let totp = passw0rd_tools::totp::Totp::parse(&secret).unwrap();
    let code = totp.code_at(unix_now()).unwrap().0.to_string();
    web_api(
        email,
        &hash,
        Method::PUT,
        "/two-factor/authenticator",
        &json!({
            "key": secret,
            "token": code,
            "masterPasswordHash": hash,
            "userVerificationToken": verification,
        }),
    )
    .await;
    totp
}

/// Creates an organization the way the web vault does; returns its id.
async fn create_org(a: &Mutex<Account>, email: &str) -> Option<String> {
    let api = a.lock().unwrap().api();
    // The user's public key, from the server.
    let keys = api.get("/accounts/keys").await.unwrap();
    let user_public = b64::decode(keys["publicKey"].as_str().unwrap()).unwrap();
    let org_key = SymmetricKey::generate().unwrap();
    let protected_org_key = RsaPublicKey::from_spki(&user_public)
        .unwrap()
        .encrypt_sha1(&org_key.to_bytes())
        .unwrap()
        .to_string();
    let (org_private, pkcs8) = RsaPrivateKey::generate().unwrap();
    let body = json!({
        "name": "Test Org",
        "billingEmail": email,
        "planType": 0,
        "key": protected_org_key,
        "keys": {
            "publicKey": b64::encode(org_private.public_key_spki()),
            "encryptedPrivateKey": org_key.encrypt(&pkcs8).unwrap().to_string(),
        },
        "collectionName": org_key.encrypt(b"Default collection").unwrap().to_string(),
    });
    match api.api(Method::POST, "/organizations", Some(&body)).await {
        Ok(org) => Some(org["id"].as_str().unwrap().to_owned()),
        // Self-hosted Bitwarden needs an organization license file; not available in tests.
        Err(BwError::Server(m)) if m.contains("not self hosted") => None,
        Err(e) => panic!("create organization: {e:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn organizations_collections_and_sharing() {
    let email = new_user().await;
    let store = Arc::new(Store::new(temp_dir("org"), Arc::new(Plain)));
    let h = Mutex::new(login(&email, Arc::clone(&store)).await);
    let Some(org_id) = create_org(&h, &email).await else {
        eprintln!("skipped: the server cannot create organizations without a license");
        return;
    };
    account::sync(&h).await.unwrap();
    let collection = {
        let a = h.lock().unwrap();
        assert_eq!(a.organizations().unwrap().len(), 1);
        assert_eq!(a.organizations().unwrap()[0].name, "Test Org");
        let cols = a.collections().unwrap();
        assert_eq!(cols.len(), 1);
        assert_eq!(cols[0].name, "Default collection");
        cols[0].id.clone()
    };

    // A new item directly in the organization.
    let mut item = login_item("Shared", "team", "team-pw");
    item.organization_id.clone_from(&org_id);
    item.collection_ids = vec![collection.clone()];
    let s = account::save_item(&h, item, false).await.unwrap();
    assert_eq!(s.organization_id, org_id);
    account::sync(&h).await.unwrap();
    let shared = find(&h, &s.id).unwrap();
    assert_eq!(password_of(&shared), "team-pw");
    assert_eq!(shared.collection_ids, vec![collection.clone()]);

    // Organization items without a collection are refused locally.
    let mut bad = login_item("Bad", "x", "y");
    bad.organization_id.clone_from(&org_id);
    assert!(account::save_item(&h, bad, false).await.is_err());

    // Move a personal item (with an attachment) into the organization.
    let personal = account::save_item(&h, login_item("Mine", "me", "mine-pw"), false)
        .await
        .unwrap();
    account::add_attachment(&h, &personal.id, "a.txt", b"hello")
        .await
        .unwrap();
    account::share_item(&h, &personal.id, &org_id, std::slice::from_ref(&collection))
        .await
        .unwrap();
    account::sync(&h).await.unwrap();
    let moved = find(&h, &personal.id).unwrap();
    assert_eq!(moved.organization_id, org_id);
    assert_eq!(password_of(&moved), "mine-pw");
    let att = moved.attachments[0].id.clone();
    let back = account::download_attachment(&h, &personal.id, &att)
        .await
        .unwrap();
    assert_eq!(&back[..], b"hello");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn live_updates_from_another_device() {
    let email = new_user().await;
    let store_a = Arc::new(Store::new(temp_dir("hub-a"), Arc::new(Plain)));
    let store_b = Arc::new(Store::new(temp_dir("hub-b"), Arc::new(Plain)));
    let a = Arc::new(Mutex::new(login(&email, store_a).await));
    let b = Mutex::new(login(&email, store_b).await);
    account::sync(a.as_ref()).await.unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let on_event: Arc<dyn Fn(HubEvent) + Send + Sync> = Arc::new(move |e| {
        let _ = tx.send(e);
    });
    let task = tokio::spawn(notifications::run(Arc::clone(&a), on_event, stop_rx));

    // Wait for the hub.
    let live = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("hub connect timed out");
    assert_eq!(live, Some(HubEvent::Live(true)));

    // Device B creates an item; device A hears about it.
    let s = account::save_item(&b, login_item("From B", "b", "b-pw"), false)
        .await
        .unwrap();
    let changed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if rx.recv().await == Some(HubEvent::Changed) {
                break;
            }
        }
    })
    .await;
    assert!(changed.is_ok(), "no live update arrived");
    assert_eq!(password_of(&find(&a, &s.id).unwrap()), "b-pw");

    // Device B deletes it; A drops it.
    account::trash_item(&b, &s.id, true).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while find(&a, &s.id).is_some() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("delete did not propagate");

    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("hub task did not stop")
        .unwrap();
}

/// The newest 6-digit code mailed to `to`, from the mailpit catcher (PASSW0RD_E2E_MAIL).
async fn mailed_code(to: &str, after: usize) -> String {
    let mail =
        std::env::var("PASSW0RD_E2E_MAIL").unwrap_or_else(|_| "http://localhost:18025".into());
    let http = reqwest::Client::new();
    for _ in 0..50 {
        let list: Value = http
            .get(search_url(&mail, to))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let messages = list["messages"].as_array().cloned().unwrap_or_default();
        if messages.len() > after {
            let id = messages[0]["ID"].as_str().unwrap();
            let message: Value = http
                .get(format!("{mail}/api/v1/message/{id}"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let text = message["Text"].as_str().unwrap_or_default();
            let digits: Vec<char> = text.chars().collect();
            for w in digits.windows(6).enumerate() {
                let (i, w) = w;
                let before_ok = i == 0 || !digits[i - 1].is_ascii_digit();
                let after_ok = digits.get(i + 6).is_none_or(|c| !c.is_ascii_digit());
                if before_ok && after_ok && w.iter().all(char::is_ascii_digit) {
                    return w.iter().collect();
                }
            }
            panic!("no code in the mail: {text}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("no mail arrived for {to}");
}

async fn mail_count(to: &str) -> usize {
    let mail =
        std::env::var("PASSW0RD_E2E_MAIL").unwrap_or_else(|_| "http://localhost:18025".into());
    let list: Value = reqwest::Client::new()
        .get(search_url(&mail, to))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    list["messages"].as_array().map_or(0, Vec::len)
}

/// E-mail two-step login through the multi-step login object. Needs a server that sends mail to
/// the mailpit catcher (the Vaultwarden service in docker-compose does).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server with mail: set PASSW0RD_E2E_SERVER (and PASSW0RD_E2E_MAIL)"]
async fn two_step_login_by_email() {
    use passw0rd_bitwarden::login::{PendingLogin, Step};

    let email = new_user().await;
    let api = new_api();
    let hash = creds(&api, &email).await.server_hash().unwrap().to_owned();

    // Turn on e-mail two-step login (as the web vault does).
    let setup = web_api(
        &email,
        &hash,
        Method::POST,
        "/two-factor/get-email",
        &json!({ "masterPasswordHash": hash }),
    )
    .await;
    let verification = setup["userVerificationToken"].clone();
    let before = mail_count(&email).await;
    web_api(
        &email,
        &hash,
        Method::POST,
        "/two-factor/send-email",
        &json!({ "email": email, "masterPasswordHash": hash, "userVerificationToken": verification }),
    )
    .await;
    let code = mailed_code(&email, before).await;
    web_api(
        &email,
        &hash,
        Method::PUT,
        "/two-factor/email",
        &json!({
            "email": email,
            "token": code,
            "masterPasswordHash": hash,
            "userVerificationToken": verification,
        }),
    )
    .await;

    // Log in: the server asks for the e-mailed code.
    let store = Arc::new(Store::new(temp_dir("mail2fa"), Arc::new(Plain)));
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let (mut login, step) = PendingLogin::begin(env(), device, store, &email, PASSWORD)
        .await
        .unwrap();
    let Step::TwoFactor(options) = step else {
        panic!("expected two-step login, got {step:?}");
    };
    assert!(
        options
            .iter()
            .any(|o| o.provider == TwoFactorProvider::Email as i32 && !o.detail.is_empty())
    );
    let before = mail_count(&email).await;
    login.send_two_factor_email().await.unwrap();
    let code = mailed_code(&email, before).await;
    let step = login
        .answer_two_factor(TwoFactorProvider::Email, Zeroizing::new(code), false)
        .await
        .unwrap();
    let Step::Done(account) = step else {
        panic!("expected a finished login, got {step:?}");
    };
    assert_eq!(account.email(), email);
}

fn search_url(mail: &str, to: &str) -> url::Url {
    url::Url::parse_with_params(
        &format!("{mail}/api/v1/search"),
        &[("query", format!("to:\"{to}\""))],
    )
    .unwrap()
}

/// A software FIDO2 authenticator (ES256, "none" attestation) standing in for a security key or
/// passkey. It verifies the user (UV) and supports PRF (hmac-secret).
struct SoftKey {
    key: aws_lc_rs::signature::EcdsaKeyPair,
    id: Vec<u8>,
    counter: u32,
    /// The user handle from the creation options (discoverable credentials).
    user_handle: Vec<u8>,
    /// hmac-secret's CredRandom.
    prf_secret: [u8; 32],
}

fn cbor_head(out: &mut Vec<u8>, major: u8, len: usize) {
    let major = major << 5;
    match len {
        0..24 => out.push(major | u8::try_from(len).unwrap()),
        24..256 => out.extend([major | 24, u8::try_from(len).unwrap()]),
        _ => {
            out.push(major | 25);
            out.extend(u16::try_from(len).unwrap().to_be_bytes());
        }
    }
}

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    cbor_head(out, 3, s.len());
    out.extend(s.as_bytes());
}

fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    cbor_head(out, 2, b.len());
    out.extend(b);
}

impl SoftKey {
    fn new() -> Self {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap(),
            id: passw0rd_crypto::random_array::<32>().unwrap().to_vec(),
            counter: 0,
            user_handle: Vec::new(),
            prf_secret: passw0rd_crypto::random_array::<32>().unwrap(),
        }
    }

    /// The PRF output for an input, as the WebAuthn PRF extension defines it over hmac-secret.
    fn prf(&self, input: &[u8]) -> Vec<u8> {
        let salt = passw0rd_crypto::sha256(&[b"WebAuthn PRF\0".as_slice(), input].concat());
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &self.prf_secret);
        aws_lc_rs::hmac::sign(&key, &salt).as_ref().to_vec()
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        self.key.sign(&rng, data).unwrap().as_ref().to_vec()
    }

    /// The `navigator.credentials.create` answer for the server's creation options.
    fn register(&mut self, options: &Value, origin: &str) -> Value {
        use aws_lc_rs::signature::KeyPair;
        // Current servers wrap the options (`{ "options": { ... } }`).
        let options = options.get("options").unwrap_or(options);
        let rp_id = options["rp"]["id"].as_str().unwrap();
        if let Some(user) = options["user"]["id"].as_str() {
            self.user_handle = b64::decode_url(user).unwrap().to_vec();
        }
        let point = self.key.public_key().as_ref(); // 0x04 || x || y
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend(&point[1..33]);
        cose.extend([0x22, 0x58, 0x20]);
        cose.extend(&point[33..65]);
        let mut auth_data = passw0rd_crypto::sha256(rp_id.as_bytes()).to_vec();
        auth_data.push(0x45); // user present and verified, attested credential data
        auth_data.extend(self.counter.to_be_bytes());
        auth_data.extend([0; 16]); // AAGUID
        auth_data.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
        auth_data.extend(&self.id);
        auth_data.extend(cose);
        let mut attestation = vec![0xa3];
        cbor_text(&mut attestation, "fmt");
        cbor_text(&mut attestation, "none");
        cbor_text(&mut attestation, "attStmt");
        attestation.push(0xa0);
        cbor_text(&mut attestation, "authData");
        cbor_bytes(&mut attestation, &auth_data);
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();
        let id = b64::encode_url_unpadded(&self.id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "extensions": {},
            "response": {
                "attestationObject": b64::encode_url_unpadded(&attestation),
                "transports": ["usb"],
                "clientDataJson": b64::encode_url_unpadded(client_data.as_bytes()),
            },
        })
    }

    /// Signs an assertion request, as webauthn.dll would after the user touches the key.
    fn assert(
        &mut self,
        request: &passw0rd_bitwarden::webauthn::AssertionRequest,
    ) -> passw0rd_bitwarden::webauthn::Assertion {
        assert!(request.allow_credentials.iter().any(|c| c.id == self.id));
        self.answer(request)
    }

    /// Answers a request for any discoverable credential (passkey login).
    fn assert_discoverable(
        &mut self,
        request: &passw0rd_bitwarden::webauthn::AssertionRequest,
    ) -> passw0rd_bitwarden::webauthn::Assertion {
        assert!(request.allow_credentials.is_empty());
        self.answer(request)
    }

    fn answer(
        &mut self,
        request: &passw0rd_bitwarden::webauthn::AssertionRequest,
    ) -> passw0rd_bitwarden::webauthn::Assertion {
        self.counter += 1;
        let mut auth_data = passw0rd_crypto::sha256(request.rp_id.as_bytes()).to_vec();
        auth_data.push(0x05); // user present and verified
        auth_data.extend(self.counter.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend(passw0rd_crypto::sha256(&request.client_data_json));
        passw0rd_bitwarden::webauthn::Assertion {
            credential_id: self.id.clone(),
            signature: self.sign(&signed),
            authenticator_data: auth_data,
            user_handle: self.user_handle.clone(),
            used_app_id: false,
            prf: request.prf.map(|p| Zeroizing::new(self.prf(&p))),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn two_step_login_with_a_security_key() {
    use passw0rd_bitwarden::login::{PendingLogin, Step};

    let email = new_user().await;
    let api = new_api();
    let hash = creds(&api, &email).await.server_hash().unwrap().to_owned();
    let origin = passw0rd_bitwarden::webauthn::origin(&env().web_vault).unwrap();

    // Register a security key (what the web vault does). The official server hands out a
    // user-verification token first and wants it on the following calls.
    let setup = web_api(
        &email,
        &hash,
        Method::POST,
        "/two-factor/get-webauthn",
        &json!({ "masterPasswordHash": hash }),
    )
    .await;
    let verification = setup["userVerificationToken"].clone();
    let (status, options) = web_api_status(
        &email,
        &hash,
        Method::POST,
        "/two-factor/get-webauthn-challenge",
        &json!({ "masterPasswordHash": hash, "userVerificationToken": verification }),
    )
    .await;
    if !status.is_success() {
        // The official server offers security keys to premium accounts only.
        eprintln!("skipped: the server refuses security keys for this account: {status} {options}");
        return;
    }
    let mut key = SoftKey::new();
    let response = key.register(&options, &origin);
    web_api(
        &email,
        &hash,
        Method::PUT,
        "/two-factor/webauthn",
        &json!({
            "id": 1,
            "name": "Software key",
            "masterPasswordHash": hash,
            "userVerificationToken": verification,
            "deviceResponse": response,
        }),
    )
    .await;

    // Log in: the server offers the security key.
    let store = Arc::new(Store::new(temp_dir("webauthn"), Arc::new(Plain)));
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let (mut login, step) = PendingLogin::begin(env(), device, store, &email, PASSWORD)
        .await
        .unwrap();
    let Step::TwoFactor(options) = step else {
        panic!("expected two-step login, got {step:?}");
    };
    assert_eq!(options[0].provider, TwoFactorProvider::Webauthn as i32);

    // A cancelled prompt never reaches the server.
    let err = login
        .answer_webauthn(|_| Err(BwError::Cancelled("cancelled".into())), false)
        .await
        .unwrap_err();
    assert!(matches!(err, BwError::Cancelled(_)), "{err:?}");

    // A bad signature is refused; trying again with the key works (fresh challenge).
    let err = login
        .answer_webauthn(
            |req| {
                let mut a = key.assert(req);
                a.signature = key.sign(b"something else");
                Ok(a)
            },
            false,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BwError::Server(_)), "{err:?}");
    let step = login
        .answer_webauthn(|req| Ok(key.assert(req)), false)
        .await
        .unwrap();
    let Step::Done(account) = step else {
        panic!("expected a finished login, got {step:?}");
    };
    assert_eq!(account.email(), email);
}

// ---- log in with a passkey ----------------------------------------------------------------------

/// An authenticator the web vault can register a login passkey with.
trait TestAuthenticator {
    fn register(&mut self, options: &Value, origin: &str) -> Value;
    fn prf(&self, input: &[u8]) -> Vec<u8>;
}

impl TestAuthenticator for SoftKey {
    fn register(&mut self, options: &Value, origin: &str) -> Value {
        SoftKey::register(self, options, origin)
    }
    fn prf(&self, input: &[u8]) -> Vec<u8> {
        SoftKey::prf(self, input)
    }
}

/// Passw0rd's own authenticator (passw0rd-fido2) and the passkey it made, as the browser would
/// use it through Windows.
#[derive(Default)]
struct Passw0rdKey {
    passkey: Option<passw0rd_proto::v1::Fido2Credential>,
}

impl TestAuthenticator for Passw0rdKey {
    fn register(&mut self, options: &Value, origin: &str) -> Value {
        use passw0rd_fido2::passkey::{self, NewPasskey};
        let options = options.get("options").unwrap_or(options);
        let user_id = b64::decode_url(options["user"]["id"].as_str().unwrap()).unwrap();
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let (rp_id, rp_name) = (text(&options["rp"]["id"]), text(&options["rp"]["name"]));
        let (name, display) = (
            text(&options["user"]["name"]),
            text(&options["user"]["displayName"]),
        );
        let made = passkey::register(
            &NewPasskey {
                rp_id: &rp_id,
                rp_name: &rp_name,
                user_id: &user_id,
                user_name: &name,
                user_display_name: &display,
                discoverable: true,
            },
            true,
            0,
        )
        .unwrap();
        self.passkey = Some(made.credential);
        // What the browser hands the relying party: client data and the attestation object
        // ("none") around the authenticator data.
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();
        let id = b64::encode_url_unpadded(&made.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "extensions": {},
            "response": {
                "attestationObject": b64::encode_url_unpadded(&passw0rd_fido2::attestation_object(&made.auth_data)),
                "transports": ["internal"],
                "clientDataJson": b64::encode_url_unpadded(client_data.as_bytes()),
            },
        })
    }

    fn prf(&self, _: &[u8]) -> Vec<u8> {
        unreachable!("Passw0rd's passkeys have no PRF")
    }
}

impl Passw0rdKey {
    fn assert_discoverable(
        &self,
        request: &passw0rd_bitwarden::webauthn::AssertionRequest,
    ) -> passw0rd_bitwarden::webauthn::Assertion {
        use passw0rd_fido2::passkey;
        let c = self.passkey.as_ref().unwrap();
        assert!(passkey::usable_for(c, &request.rp_id, None));
        let hash = passw0rd_crypto::sha256(&request.client_data_json);
        let s = passkey::sign(c, &request.rp_id, &hash, true).unwrap();
        passw0rd_bitwarden::webauthn::Assertion {
            credential_id: s.credential_id,
            signature: s.signature,
            authenticator_data: s.auth_data,
            user_handle: s.user_handle,
            used_app_id: false,
            prf: None,
        }
    }
}

/// Registers a passkey for logging in, as the web vault does; with `prf`, also for vault
/// encryption (the key set the PRF output unlocks). `false` if the server has no passkey login.
async fn register_login_passkey(email: &str, key: &mut impl TestAuthenticator, prf: bool) -> bool {
    use passw0rd_bitwarden::passkey_login;
    use passw0rd_crypto::ProtectedKey;
    use passw0rd_crypto::bitwarden::stretch_master_key;

    let api = new_api();
    let c = creds(&api, email).await;
    let hash = c.server_hash().unwrap().to_owned();
    let (status, options) = web_api_status(
        email,
        &hash,
        Method::POST,
        "/webauthn/attestation-options",
        &json!({ "masterPasswordHash": hash }),
    )
    .await;
    if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
    {
        return false;
    }
    assert!(
        status.is_success(),
        "attestation options: {status} {options}"
    );
    let origin = passw0rd_bitwarden::webauthn::origin(&env().web_vault).unwrap();
    let mut body = json!({
        "deviceResponse": key.register(&options, &origin),
        "name": "Software passkey",
        "token": options["token"],
        "supportsPrf": prf,
    });
    if prf {
        let GrantOutcome::Success(grant) =
            auth::password_grant(&api, &c, None, None).await.unwrap()
        else {
            panic!("expected a plain login");
        };
        let keys = auth::login_keys(&grant.body, &c).unwrap();
        let auth::Proof::Password { master_key, .. } = &c.proof else {
            unreachable!()
        };
        let user_key =
            passw0rd_bitwarden::keys::unlock_user_key(master_key, &keys.protected_user_key)
                .unwrap();
        let output = key.prf(&passkey_login::prf_input());
        let prf_key =
            stretch_master_key(&ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&output)))
                .unwrap();
        let (private_key, pkcs8) = RsaPrivateKey::generate().unwrap();
        let public = RsaPublicKey::from_spki(private_key.public_key_spki()).unwrap();
        body["encryptedPrivateKey"] = json!(prf_key.encrypt(&pkcs8).unwrap().to_string());
        body["encryptedUserKey"] = json!(
            public
                .encrypt_sha1(&user_key.to_bytes())
                .unwrap()
                .to_string()
        );
        body["encryptedPublicKey"] = json!(
            user_key
                .encrypt(private_key.public_key_spki())
                .unwrap()
                .to_string()
        );
    }
    web_api(email, &hash, Method::POST, "/webauthn", &body).await;
    true
}

/// Bitwarden's server checks login passkeys like any relying party (Fido2NetLib), which makes it
/// an independent check of Passw0rd's authenticator: registering and signing in must pass.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn passw0rds_passkeys_satisfy_a_relying_party() {
    let email = new_user().await;
    let mut key = Passw0rdKey::default();
    if !register_login_passkey(&email, &mut key, false).await {
        eprintln!("skipped: the server does not support logging in with a passkey");
        return;
    }
    let dir = temp_dir("passw0rd-passkey");
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    // Twice: a synced passkey's counter stays 0, which the relying party must accept again.
    for _ in 0..2 {
        let a = PendingLogin::with_passkey(env(), device.clone(), Arc::clone(&store), |req| {
            Ok(key.assert_discoverable(req))
        })
        .await
        .unwrap();
        assert_eq!(a.email(), email);
        assert!(!a.is_unlocked(), "a passkey without PRF logs in locked");
    }
    // A signature over other data is refused.
    let err = PendingLogin::with_passkey(env(), device, Arc::clone(&store), |req| {
        let mut answer = key.assert_discoverable(req);
        answer.authenticator_data[32] ^= 0x04; // claim another user verification state
        Ok(answer)
    })
    .await
    .unwrap_err();
    assert!(matches!(err, BwError::Server(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn log_in_with_a_passkey() {
    let email = new_user().await;
    let mut vault_key = SoftKey::new();
    if !register_login_passkey(&email, &mut vault_key, true).await {
        eprintln!("skipped: the server does not support logging in with a passkey");
        let api = new_api();
        let err = passw0rd_bitwarden::passkey_login::challenge(&api)
            .await
            .unwrap_err();
        assert!(matches!(err, BwError::Unsupported(_)), "{err:?}");
        return;
    }
    // Something to decrypt afterwards.
    let dir = temp_dir("passkey");
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let h = Mutex::new(login(&email, Arc::clone(&store)).await);
    let saved = account::save_item(&h, login_item("Passkey", "alice", "pw-passkey"), false)
        .await
        .unwrap();

    // The passkey set up for vault encryption logs in and unlocks; no e-mail, password or
    // two-step login involved.
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let mut seen = None;
    let a = PendingLogin::with_passkey(env(), device.clone(), Arc::clone(&store), |req| {
        assert_eq!(req.rp_id, "localhost");
        assert!(req.prf.is_some());
        seen = Some(req.clone());
        Ok(vault_key.assert_discoverable(req))
    })
    .await
    .unwrap();
    assert!(seen.unwrap().allow_credentials.is_empty());
    assert_eq!(a.email(), email);
    assert!(a.is_unlocked());
    assert!(a.has_master_password());
    let a = Mutex::new(a);
    account::sync(&a).await.unwrap();
    assert_eq!(password_of(&find(&a, &saved.id).unwrap()), "pw-passkey");
    // The master password still unlocks it (KDF settings came with the login).
    let (kdf, salt) = a.lock().unwrap().kdf();
    assert_eq!(kdf, KDF);
    a.lock().unwrap().lock();
    let mk = passw0rd_crypto::bitwarden::derive_master_key(PASSWORD, &salt, &kdf).unwrap();
    a.lock().unwrap().unlock_with_master_key(&mk).unwrap();

    // An authenticator without PRF: logged in, locked; the master password unlocks it.
    let a = PendingLogin::with_passkey(env(), device.clone(), Arc::clone(&store), |req| {
        let mut answer = vault_key.assert_discoverable(req);
        answer.prf = None;
        Ok(answer)
    })
    .await
    .unwrap();
    assert!(!a.is_unlocked());
    let mut a = a;
    a.unlock_with_master_key(&mk).unwrap();

    // A passkey for login only (no vault encryption): locked, too.
    let other = new_user().await;
    let mut login_only = SoftKey::new();
    assert!(register_login_passkey(&other, &mut login_only, false).await);
    let a = PendingLogin::with_passkey(env(), device.clone(), Arc::clone(&store), |req| {
        Ok(login_only.assert_discoverable(req))
    })
    .await
    .unwrap();
    assert_eq!(a.email(), other);
    assert!(!a.is_unlocked());

    // A bad signature and a cancelled prompt are refused.
    let err = PendingLogin::with_passkey(env(), device.clone(), Arc::clone(&store), |req| {
        let mut answer = vault_key.assert_discoverable(req);
        answer.signature = vault_key.sign(b"something else");
        Ok(answer)
    })
    .await
    .unwrap_err();
    assert!(matches!(err, BwError::Server(_)), "{err:?}");
    let err = PendingLogin::with_passkey(env(), device, Arc::clone(&store), |_| {
        Err(BwError::Cancelled("cancelled".into()))
    })
    .await
    .unwrap_err();
    assert!(matches!(err, BwError::Cancelled(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(dir);
}

// ---- single sign-on -----------------------------------------------------------------------------

/// The mock identity provider of tests/e2e (Vaultwarden reaches it as `oidc:8080`).
fn oidc() -> String {
    std::env::var("PASSW0RD_E2E_OIDC").unwrap_or_else(|_| "http://localhost:18090".into())
}

fn location(r: &reqwest::Response) -> String {
    assert!(
        r.status().is_redirection(),
        "expected a redirect, got {}",
        r.status()
    );
    r.headers()["location"].to_str().unwrap().to_owned()
}

/// Plays the browser: from the identity server to the identity provider, signs in there as
/// `email`, and back to the redirect URI (Passw0rd's loopback listener). `None` if the server
/// has no SSO set up.
async fn sso_browser(url: &str, email: &str) -> Option<String> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = http.get(url).send().await.unwrap();
    if !r.status().is_redirection() {
        return None;
    }
    // Vaultwarden binds the flow to the browser with a cookie.
    let cookies: Vec<String> = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|c| c.to_str().ok()?.split(';').next().map(str::to_owned))
        .collect();
    let idp = location(&r).replace("http://oidc:8080", &oidc());
    let claims = json!({ "email": email, "email_verified": true, "name": "SSO Tester" });
    let r = http
        .post(&idp)
        .form(&[("username", email), ("claims", &claims.to_string())])
        .send()
        .await
        .unwrap();
    let back = location(&r);
    let r = http
        .get(&back)
        .header("cookie", cookies.join("; "))
        .send()
        .await
        .unwrap();
    let callback = location(&r);
    let page = http.get(&callback).send().await.unwrap();
    assert!(page.status().is_success(), "{}", page.status());
    Some(page.text().await.unwrap())
}

/// Starts SSO and plays the browser for `email`; `None` if the server has no SSO set up.
async fn sso_login(store: &Arc<Store>, email: &str) -> Option<(PendingLogin, Step)> {
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let (mut login, step) =
        match PendingLogin::begin_sso(env(), device, Arc::clone(store), "", email).await {
            Ok(started) => started,
            Err(BwError::Unsupported(_) | BwError::Invalid(_)) => return None,
            Err(e) => panic!("{e:?}"),
        };
    let Step::Sso(url) = step else {
        panic!("expected the browser step, got {step:?}");
    };
    assert!(url.contains("client_id=desktop"), "{url}");
    assert!(url.contains("code_challenge_method=S256"), "{url}");
    let redirect = login.sso_redirect_uri().unwrap();
    assert!(redirect.starts_with("http://localhost:80"), "{redirect}");
    let mail = email.to_owned();
    let browser = tokio::spawn(async move {
        // A request with the wrong state is ignored.
        let stray = reqwest::get(format!("{redirect}/?code=stolen&state=wrong"))
            .await
            .unwrap();
        assert_eq!(stray.status(), reqwest::StatusCode::NOT_FOUND);
        sso_browser(&url, &mail).await
    });
    let step = login.wait_for_sso(|| false).await.unwrap();
    let page = browser.await.unwrap()?;
    assert!(page.contains("You're logged in"), "{page}");
    Some((login, step))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn single_sign_on() {
    let dir = temp_dir("sso");
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));

    // A member SSO creates sets a master password; the vault unlocks.
    let email = format!("{}@example.com", passw0rd_crypto::uuid_v4().unwrap());
    let Some((mut pending, step)) = sso_login(&store, &email).await else {
        eprintln!("skipped: the server has no single sign-on set up");
        return;
    };
    let Step::SetPassword(policy) = step else {
        panic!("expected to set a master password, got {step:?}");
    };
    let err = pending.set_password(b"too short", "").await.unwrap_err();
    assert!(matches!(err, BwError::Invalid(_)), "{err:?}");
    let _ = policy;
    let step = pending.set_password(PASSWORD, "a hint").await.unwrap();
    let Step::Done(account) = step else {
        panic!("expected a finished login, got {step:?}");
    };
    assert_eq!(account.email(), email);
    assert!(account.is_unlocked());
    assert!(account.has_master_password());
    let h = Mutex::new(*account);
    let saved = account::save_item(&h, login_item("SSO", "sso-user", "pw-sso"), false)
        .await
        .unwrap();
    // The new master password works for a plain login, too.
    let again = Mutex::new(login(&email, Arc::clone(&store)).await);
    account::sync(&again).await.unwrap();
    assert_eq!(password_of(&find(&again, &saved.id).unwrap()), "pw-sso");

    // An account with a master password: SSO logs in, the master password unlocks.
    let (_, step) = sso_login(&store, &email).await.unwrap();
    let Step::Done(account) = step else {
        panic!("expected a finished login, got {step:?}");
    };
    let mut account = *account;
    assert!(!account.is_unlocked());
    let (kdf, salt) = account.kdf();
    let mk = passw0rd_crypto::bitwarden::derive_master_key(PASSWORD, &salt, &kdf).unwrap();
    account.unlock_with_master_key(&mk).unwrap();

    // Two-step login still applies after SSO (the server takes the same code again).
    let totp = enable_authenticator(&email).await;
    let (mut pending, step) = sso_login(&store, &email).await.unwrap();
    let Step::TwoFactor(options) = step else {
        panic!("expected two-step login, got {step:?}");
    };
    assert!(
        options
            .iter()
            .any(|o| o.provider == TwoFactorProvider::Authenticator as i32)
    );
    let code = totp.code_at(unix_now() + 30).unwrap().0.to_string();
    let step = pending
        .answer_two_factor(
            TwoFactorProvider::Authenticator,
            Zeroizing::new(code),
            false,
        )
        .await
        .unwrap();
    let Step::Done(account) = step else {
        panic!("expected a finished login, got {step:?}");
    };
    assert_eq!(account.email(), email);

    // Cancelling while the browser is open.
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let (mut pending, _) = PendingLogin::begin_sso(env(), device, Arc::clone(&store), "", &email)
        .await
        .unwrap();
    let err = pending.wait_for_sso(|| true).await.unwrap_err();
    assert!(matches!(err, BwError::Cancelled(_)), "{err:?}");
    let _ = std::fs::remove_dir_all(dir);
}

// ---- Send ---------------------------------------------------------------------------------------

fn text_send(name: &str, text: &str) -> SendDraft {
    let now = passw0rd_vault::now_ms();
    SendDraft {
        r#type: SendType::Text as i32,
        name: name.into(),
        notes: "only for the owner".into(),
        text: text.into(),
        hide_text: true,
        deletion_date: now + 2 * 86_400_000,
        expiration_date: now + 86_400_000,
        max_access_count: 5,
        ..SendDraft::default()
    }
}

async fn open(link: &str, password: Option<&[u8]>) -> send::Opened {
    send::open(send::parse_link(link).unwrap(), password)
        .await
        .unwrap()
}

fn opened(o: send::Opened) -> (ReceivedSend, Box<send::Receipt>) {
    match o {
        send::Opened::Send { content, receipt } => (*content, receipt),
        send::Opened::PasswordRequired { wrong } => {
            panic!("the Send asked for a password (wrong: {wrong})")
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn sends_create_open_edit_delete() {
    let email = new_user().await;
    let dir = temp_dir("send");
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let h = Mutex::new(login(&email, Arc::clone(&store)).await);
    account::sync(&h).await.unwrap();
    assert!(h.lock().unwrap().sends().unwrap().is_empty());

    // A password-protected text Send.
    let saved = account::save_send(
        &h,
        text_send("Wi-Fi", "hunter2"),
        Some(Zeroizing::new(b"open sesame".to_vec())),
        None,
    )
    .await
    .unwrap();
    assert!(saved.has_password);
    assert_eq!(saved.max_access_count, 5);
    let id = saved.id.clone();

    // Another device sees and decrypts it.
    let other_dir = temp_dir("send-other");
    let other = Mutex::new(
        login(
            &email,
            Arc::new(Store::new(other_dir.clone(), Arc::new(Plain))),
        )
        .await,
    );
    account::sync(&other).await.unwrap();
    let detail = other.lock().unwrap().send_detail(&id).unwrap();
    assert_eq!(detail.text, "hunter2");
    assert_eq!(detail.notes, "only for the owner");
    assert!(detail.hide_text);
    assert_eq!(detail.summary.as_ref().unwrap().name, "Wi-Fi");

    // A recipient opens the link.
    let link = h.lock().unwrap().send_link(&id).unwrap();
    assert!(matches!(
        open(&link, None).await,
        send::Opened::PasswordRequired { wrong: false }
    ));
    assert!(matches!(
        open(&link, Some(b"wrong")).await,
        send::Opened::PasswordRequired { wrong: true }
    ));
    let (received, _) = opened(open(&link, Some(b"open sesame")).await);
    assert_eq!(received.name, "Wi-Fi");
    assert_eq!(received.text, "hunter2");
    assert!(received.hide_text);
    assert!(
        received.creator.eq_ignore_ascii_case(&email),
        "creator {:?}",
        received.creator
    );
    account::sync(&h).await.unwrap();
    assert_eq!(
        h.lock()
            .unwrap()
            .send_detail(&id)
            .unwrap()
            .summary
            .unwrap()
            .access_count,
        1
    );

    // Edit: rename and hide the e-mail address; the password stays.
    let mut edit = text_send("Guest Wi-Fi", "hunter3");
    edit.id.clone_from(&id);
    edit.hide_email = true;
    let edited = account::save_send(&h, edit, None, None).await.unwrap();
    assert!(edited.has_password && edited.hide_email);
    let (received, _) = opened(open(&link, Some(b"open sesame")).await);
    assert_eq!(received.text, "hunter3");
    assert!(
        received.creator.is_empty(),
        "creator {:?}",
        received.creator
    );

    // Without a password anyone with the link can open it.
    let removed = account::remove_send_password(&h, &id).await.unwrap();
    assert!(!removed.has_password);
    let (received, _) = opened(open(&link, None).await);
    assert_eq!(received.name, "Guest Wi-Fi");

    // Disabled: recipients get nothing.
    let mut disable = text_send("Guest Wi-Fi", "hunter3");
    disable.id.clone_from(&id);
    disable.disabled = true;
    account::save_send(&h, disable, None, None).await.unwrap();
    assert!(
        send::open(send::parse_link(&link).unwrap(), None)
            .await
            .is_err()
    );

    // A file Send.
    let content: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let now = passw0rd_vault::now_ms();
    let file_draft = SendDraft {
        r#type: SendType::File as i32,
        name: "Report".into(),
        deletion_date: now + 86_400_000,
        ..SendDraft::default()
    };
    match account::save_send(
        &h,
        file_draft,
        None,
        Some(account::SendFile {
            name: "report.bin".into(),
            data: Zeroizing::new(content.clone()),
        }),
    )
    .await
    {
        // Bitwarden requires premium (a license on self-hosted servers) for file Sends.
        Err(BwError::Server(m)) if m.to_lowercase().contains("premium") => {
            eprintln!("file Sends skipped: {m}");
        }
        result => {
            let file = result.unwrap();
            assert_eq!(file.file_name, "report.bin");
            let file_link = h.lock().unwrap().send_link(&file.id).unwrap();
            let (received, receipt) = opened(open(&file_link, None).await);
            assert_eq!(received.file_name, "report.bin");
            assert!(received.file_size > 0);
            let back = send::download(&receipt).await.unwrap();
            assert_eq!(&back[..], &content[..]);
            account::delete_send(&h, &file.id).await.unwrap();
        }
    }

    // Delete; the link stops working.
    account::delete_send(&h, &id).await.unwrap();
    assert!(h.lock().unwrap().sends().unwrap().is_empty());
    account::sync(&h).await.unwrap();
    assert!(h.lock().unwrap().sends().unwrap().is_empty());
    assert!(
        send::open(send::parse_link(&link).unwrap(), None)
            .await
            .is_err()
    );

    // Drafts are checked before anything is sent.
    let mut too_late = text_send("x", "y");
    too_late.deletion_date = passw0rd_vault::now_ms() + 40 * 86_400_000;
    assert!(matches!(
        account::save_send(&h, too_late, None, None).await,
        Err(BwError::Invalid(_))
    ));
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other_dir);
}

/// Logs in with the master password from a given device (makes the device known to the server).
async fn login_from(email: &str, store: Arc<Store>, device: &DeviceInfo) -> Account {
    let (_, step) = PendingLogin::begin(env(), device.clone(), store, email, PASSWORD)
        .await
        .unwrap();
    let Step::Done(account) = step else {
        panic!("expected a plain login, got {step:?}");
    };
    *account
}

async fn ask(email: &str, store: &Arc<Store>, device: &DeviceInfo) -> (PendingLogin, Vec<String>) {
    let (pending, step) =
        PendingLogin::begin_with_device(env(), device.clone(), Arc::clone(store), email)
            .await
            .unwrap();
    let Step::Approval(phrase) = step else {
        panic!("expected to wait for approval, got {step:?}");
    };
    assert_eq!(phrase.len(), 5);
    (pending, phrase)
}

/// The request with this fingerprint, as the approving device lists it.
async fn listed(a: &Mutex<Account>, phrase: &[String]) -> auth_request::Incoming {
    let requests = account::login_requests(a).await.unwrap();
    requests
        .into_iter()
        .find(|r| r.fingerprint == phrase)
        .expect("the request is listed with the same fingerprint")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn login_with_device() {
    let email = new_user().await;
    let store_a = Arc::new(Store::new(temp_dir("lwd-a"), Arc::new(Plain)));
    let store_b = Arc::new(Store::new(temp_dir("lwd-b"), Arc::new(Plain)));
    let device_b = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());

    // Device A is logged in and unlocked, with an item, and listens for pushes.
    let a = Arc::new(Mutex::new(login(&email, store_a).await));
    let item = account::save_item(a.as_ref(), login_item("Shared", "u", "device-pw"), false)
        .await
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let on_event: Arc<dyn Fn(HubEvent) + Send + Sync> = Arc::new(move |e| {
        let _ = tx.send(e);
    });
    let hub = tokio::spawn(notifications::run(Arc::clone(&a), on_event, stop_rx));
    let live = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("hub connect timed out");
    assert_eq!(live, Some(HubEvent::Live(true)));

    // A device that never logged in to the account cannot ask.
    let stranger = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let err = PendingLogin::begin_with_device(env(), stranger, Arc::clone(&store_b), &email)
        .await
        .unwrap_err();
    assert!(matches!(err, BwError::Invalid(_)), "{err:?}");

    // Device B logged in once before (servers only accept requests from known devices).
    let mut earlier = login_from(&email, Arc::clone(&store_b), &device_b).await;
    earlier.forget().unwrap();

    // B asks; A is told, lists it with the same fingerprint and denies it.
    let (mut pending, phrase) = ask(&email, &store_b, &device_b).await;
    let pushed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(HubEvent::LoginRequest(id)) = rx.recv().await {
                break id;
            }
        }
    })
    .await
    .expect("no push for the login request");
    let request = listed(&a, &phrase).await;
    assert_eq!(request.id, pushed);
    assert!(!request.device.is_empty());
    account::answer_login_request(a.as_ref(), &request.id, false)
        .await
        .unwrap();
    let denied = tokio::time::timeout(Duration::from_secs(15), pending.wait_for_approval(|| false))
        .await
        .expect("the denial was not reported");
    assert!(matches!(denied, Err(BwError::Invalid(_))), "{denied:?}");

    // B asks again; A approves; B is logged in and unlocked with A's user key.
    let (mut pending, phrase) = ask(&email, &store_b, &device_b).await;
    let request = listed(&a, &phrase).await;
    // Only listed requests can be answered.
    let err = account::answer_login_request(a.as_ref(), "not-listed", true)
        .await
        .unwrap_err();
    assert!(matches!(err, BwError::Invalid(_)), "{err:?}");
    account::answer_login_request(a.as_ref(), &request.id, true)
        .await
        .unwrap();
    let Step::Done(b) = pending.wait_for_approval(|| false).await.unwrap() else {
        panic!("expected the login to finish");
    };
    let b = Mutex::new(*b);
    account::sync(&b).await.unwrap();
    assert_eq!(password_of(&find(&b, &item.id).unwrap()), "device-pw");

    // The master password unlocks B later.
    {
        let mut b = b.lock().unwrap();
        b.lock();
        let (kdf, salt) = b.kdf();
        let mk = passw0rd_crypto::bitwarden::derive_master_key(PASSWORD, &salt, &kdf).unwrap();
        b.unlock_with_master_key(&mk).unwrap();
    }
    assert_eq!(password_of(&find(&b, &item.id).unwrap()), "device-pw");

    // A cancelled wait stops without logging in.
    let (mut pending, _) = ask(&email, &store_b, &device_b).await;
    let err = pending.wait_for_approval(|| true).await.unwrap_err();
    assert!(matches!(err, BwError::Cancelled(_)), "{err:?}");

    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), hub)
        .await
        .expect("hub task did not stop")
        .unwrap();
}

/// Turns an organization policy on (as an admin in the web vault would). False when the server
/// does not know the policy type.
async fn set_policy(a: &Mutex<Account>, org: &str, kind: i64, data: Value) -> bool {
    let api = a.lock().unwrap().api();
    // Vaultwarden (and Bitwarden's newer endpoint) wrap it in "policy"; older servers read the
    // fields directly. Each ignores the other shape.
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
            eprintln!("policy type {kind} not available on this server: {e}");
            false
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn organization_policies() {
    let email = new_user().await;
    let store = Arc::new(Store::new(temp_dir("policy"), Arc::new(Plain)));
    let h = Mutex::new(login(&email, Arc::clone(&store)).await);
    let Some(org_id) = create_org(&h, &email).await else {
        eprintln!("skipped: the server cannot create organizations without a license");
        return;
    };
    let card = || Item {
        name: "Card".into(),
        data: Some(Data::Card(passw0rd_proto::v1::Card {
            cardholder_name: "Test".into(),
            number: "4111111111111111".into(),
            ..Default::default()
        })),
        ..Item::default()
    };
    let existing = account::save_item(&h, card(), false).await.unwrap();

    // Generator, PIN and item type policies bind owners too.
    assert!(
        set_policy(
            &h,
            &org_id,
            2,
            json!({ "minLength": 30, "useSpecial": true, "minSpecial": 3 })
        )
        .await
    );
    let pin = set_policy(&h, &org_id, 14, Value::Null).await;
    let restricted = set_policy(&h, &org_id, 15, Value::Null).await;
    account::sync(&h).await.unwrap();

    let summary = h.lock().unwrap().policies().summary();
    let g = summary.generator.expect("the generator policy applies");
    assert_eq!((g.min_length, g.min_special), (30, 3));
    assert!(g.use_special);
    assert_eq!(summary.pin_disabled, pin);
    // Owners are exempt from personal ownership; it is unit-tested.
    if restricted {
        assert_eq!(
            summary.restricted_types,
            vec![passw0rd_proto::v1::ItemType::Card as i32]
        );
        assert!(find(&h, &existing.id).is_none(), "cards are hidden");
        let err = account::save_item(&h, card(), false).await.unwrap_err();
        assert!(matches!(err, BwError::Forbidden(_)), "{err:?}");
        // Other types are fine.
        account::save_item(&h, login_item("Login", "u", "p"), false)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn organization_events() {
    use passw0rd_bitwarden::events::kind;
    use passw0rd_proto::v1::{FieldKind, FieldRef};

    let email = new_user().await;
    let store = Arc::new(Store::new(temp_dir("events"), Arc::new(Plain)));
    let h = Mutex::new(login(&email, Arc::clone(&store)).await);
    let Some(org_id) = create_org(&h, &email).await else {
        eprintln!("skipped: the server cannot create organizations without a license");
        return;
    };
    account::sync(&h).await.unwrap();
    let collection = h.lock().unwrap().collections().unwrap()[0].id.clone();
    let mut item = login_item("Logged", "team", "logged-pw");
    item.organization_id.clone_from(&org_id);
    item.collection_ids = vec![collection];
    let shared = account::save_item(&h, item, false).await.unwrap();
    let personal = account::save_item(&h, login_item("Mine", "me", "pw"), false)
        .await
        .unwrap();

    let password = FieldRef {
        kind: FieldKind::Password as i32,
        index: 0,
    };
    {
        let mut a = h.lock().unwrap();
        a.record_event(kind::VIEWED, &shared.id);
        a.record_reveal(&shared.id, &password);
        a.record_copy(&shared.id, &password);
        // Personal items and fields Bitwarden does not log are not recorded.
        a.record_copy(&personal.id, &password);
        a.record_copy(
            &shared.id,
            &FieldRef {
                kind: FieldKind::Username as i32,
                index: 0,
            },
        );
    }
    let pending = h.lock().unwrap().pending_events();
    if pending == 0 {
        eprintln!("skipped: the organization does not keep event logs on this server");
        return;
    }
    assert_eq!(pending, 3);
    account::upload_events(&h).await.unwrap();
    assert_eq!(h.lock().unwrap().pending_events(), 0);

    // The organization's event log has them.
    let api = h.lock().unwrap().api();
    let start = passw0rd_bitwarden::time::format(passw0rd_vault::now_ms() - 3_600_000);
    let end = passw0rd_bitwarden::time::format(passw0rd_vault::now_ms() + 3_600_000);
    let log = api
        .get(&format!(
            "/organizations/{org_id}/events?start={start}&end={end}"
        ))
        .await
        .unwrap();
    let mut seen: Vec<i64> = log["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["cipherId"].as_str() == Some(shared.id.as_str()))
        .filter_map(|e| e["type"].as_i64())
        .filter(|t| (1107..=1111).contains(t))
        .collect();
    seen.sort_unstable();
    assert_eq!(seen, vec![1107, 1108, 1111]);
}

/// Logs in with any password (the helper above uses `PASSWORD`).
async fn login_with(email: &str, password: &[u8], store: Arc<Store>) -> Result<Account, BwError> {
    let api = new_api();
    let pre = auth::prelogin(&api, email).await?;
    let c = Credentials::derive(email, password, &pre)?;
    let GrantOutcome::Success(grant) = auth::password_grant(&api, &c, None, None).await? else {
        panic!("expected a plain login");
    };
    let keys = auth::login_keys(&grant.body, &c)?;
    Account::from_login(api, store, &c, &grant, &keys)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn account_settings_password_kdf_sessions_delete() {
    const NEW: &[u8] = b"a brand new master password";
    let email = new_user().await;
    let store = Arc::new(Store::new(temp_dir("settings"), Arc::new(Plain)));
    let a = Mutex::new(login(&email, Arc::clone(&store)).await);
    account::sync(&a).await.unwrap();
    // The sync brings the server's global equivalent domains (Google's set includes YouTube).
    let equivalent = a.lock().unwrap().equivalent_domains();
    assert!(
        equivalent
            .iter()
            .any(|s| s.iter().any(|d| d == "google.com") && s.iter().any(|d| d == "youtube.com")),
        "{equivalent:?}"
    );
    let id = account::save_item(&a, login_item("Kept", "alice", "pw"), false)
        .await
        .unwrap()
        .id;

    // A wrong current password changes nothing.
    assert!(
        account::change_master_password(&a, b"not the password", NEW, "", None)
            .await
            .is_err()
    );
    account::change_master_password(&a, PASSWORD, NEW, "a hint", None)
        .await
        .unwrap();
    assert!(
        login_with(&email, PASSWORD, Arc::clone(&store))
            .await
            .is_err()
    );
    let b = Mutex::new(login_with(&email, NEW, Arc::clone(&store)).await.unwrap());
    account::sync(&b).await.unwrap();
    assert_eq!(password_of(&find(&b, &id).unwrap()), "pw");

    // Weaker settings than the web vault offers are refused before any request.
    assert!(
        account::change_master_password(
            &b,
            NEW,
            NEW,
            "",
            Some(Kdf::Pbkdf2 {
                iterations: 100_000
            })
        )
        .await
        .is_err()
    );
    // KDF change to Argon2id with the same password.
    let argon = Kdf::Argon2id {
        memory_mib: 64,
        iterations: 3,
        parallelism: 4,
    };
    account::change_master_password(&b, NEW, NEW, "", Some(argon))
        .await
        .unwrap();
    let pre = auth::prelogin(&new_api(), &email).await.unwrap();
    assert_eq!(pre.kdf, argon);
    let c = Mutex::new(login_with(&email, NEW, Arc::clone(&store)).await.unwrap());
    account::sync(&c).await.unwrap();
    assert_eq!(password_of(&find(&c, &id).unwrap()), "pw");

    // Ending every session: this one stops working.
    account::deauthorize_sessions(&c, NEW).await.unwrap();
    assert!(account::sync(&c).await.is_err());

    // Deleting the account.
    let d = Mutex::new(login_with(&email, NEW, Arc::clone(&store)).await.unwrap());
    assert!(account::delete_account(&d, b"wrong").await.is_err());
    account::delete_account(&d, NEW).await.unwrap();
    assert!(login_with(&email, NEW, store).await.is_err());
}

/// A site without an icon: Vaultwarden sends its grey globe with status 200, Bitwarden a 404.
/// Neither is the site's icon.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test server: set PASSW0RD_E2E_SERVER"]
async fn website_without_an_icon() {
    let icons = env().icons.to_string();
    // `.invalid` never resolves (RFC 2606), so the server finds nothing.
    let icon = passw0rd_bitwarden::public::icon(&icons, "passw0rd-e2e.invalid")
        .await
        .unwrap();
    assert_eq!(icon, None);
}
