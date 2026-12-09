//! Single sign-on unlock methods the local test servers do not offer (trusted devices, Key
//! Connector), against a mock Bitwarden server on the loopback interface. The mock answers in the
//! official server's shapes; the flow (device keys, admin approval kept across logins, approval by
//! another device, trusting the device after a master password unlock, Key Connector unlock and
//! enrollment) runs through Passw0rd's own code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use passw0rd_bitwarden::BwError;
use passw0rd_bitwarden::account::{self, Account};
use passw0rd_bitwarden::api::DeviceInfo;
use passw0rd_bitwarden::env::Environment;
use passw0rd_bitwarden::login::{PendingLogin, Step, TrustChoice};
use passw0rd_bitwarden::store::{Presence, Store};
use passw0rd_crypto::bitwarden::{Kdf, derive_master_key, stretch_master_key};
use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{Zeroizing, b64};
use passw0rd_vault::local_unlock::{DeviceProtector, GuardError, PinGuard};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Plain;

impl DeviceProtector for Plain {
    fn protect(&self, data: &[u8]) -> passw0rd_vault::Result<Vec<u8>> {
        Ok(data.to_vec())
    }
    fn unprotect(&self, data: &[u8]) -> passw0rd_vault::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(data.to_vec()))
    }
}

const EMAIL: &str = "tde@example.com";
const USER_ID: &str = "11111111-2222-3333-4444-555555555555";
const PASSWORD: &[u8] = b"correct horse battery staple";
const KDF: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    TrustedDevices,
    KeyConnector,
    /// A new member of a Key Connector organization.
    KeyConnectorNew,
}

/// What the mock server knows.
struct Server {
    mode: Mode,
    user_key: SymmetricKey,
    master_password: bool,
    /// The master-key-protected user key ("Key").
    protected_user_key: Option<String>,
    protected_private_key: Option<String>,
    /// Trusted devices: device identifier → keys.
    devices: HashMap<String, Value>,
    /// Login requests: id → (public key, admin, approved).
    requests: HashMap<String, (Vec<u8>, bool, bool)>,
    /// Key Connector: the master key it keeps.
    kc_key: Option<String>,
    kc_enrolled: Option<Value>,
    base: String,
}

impl Server {
    fn new(mode: Mode, master_password: bool) -> Self {
        let user_key = SymmetricKey::generate().unwrap();
        let (_, pkcs8) = RsaPrivateKey::generate().unwrap();
        let master_key = derive_master_key(PASSWORD, EMAIL, &KDF).unwrap();
        let mut s = Self {
            mode,
            protected_user_key: None,
            protected_private_key: Some(user_key.encrypt(&pkcs8).unwrap().to_string()),
            user_key,
            master_password,
            devices: HashMap::new(),
            requests: HashMap::new(),
            kc_key: None,
            kc_enrolled: None,
            base: String::new(),
        };
        if master_password || mode == Mode::KeyConnector {
            s.protected_user_key = Some(
                stretch_master_key(&master_key)
                    .unwrap()
                    .encrypt(&s.user_key.to_bytes())
                    .unwrap()
                    .to_string(),
            );
        }
        if mode == Mode::KeyConnector {
            s.kc_key = Some(master_key.expose(|k| b64::encode(k)));
        }
        if mode == Mode::KeyConnectorNew {
            s.protected_private_key = None;
        }
        s
    }

    /// The key a login request's public key receives on approval.
    fn approval(&self, public_key: &[u8]) -> String {
        RsaPublicKey::from_spki(public_key)
            .unwrap()
            .encrypt_sha1(&self.user_key.to_bytes())
            .unwrap()
            .to_string()
    }

    fn token(&self, device: &str) -> Value {
        let claims = json!({ "sub": USER_ID, "email": EMAIL, "name": "TDE User" });
        let jwt = format!(
            "e30.{}.sig",
            b64::encode_url_unpadded(claims.to_string().as_bytes())
        );
        let mut options = json!({ "HasMasterPassword": self.master_password });
        match self.mode {
            Mode::TrustedDevices => {
                let keys = self.devices.get(device);
                options["TrustedDeviceOption"] = json!({
                    "HasAdminApproval": true,
                    "HasLoginApprovingDevice": true,
                    "HasManageResetPasswordPermission": false,
                    "IsTdeOffboarding": false,
                    "EncryptedPrivateKey": keys.map(|k| k["encryptedPrivateKey"].clone()),
                    "EncryptedUserKey": keys.map(|k| k["encryptedUserKey"].clone()),
                });
            }
            Mode::KeyConnector | Mode::KeyConnectorNew => {
                options["KeyConnectorOption"] =
                    json!({ "KeyConnectorUrl": format!("{}/kc", self.base) });
            }
        }
        json!({
            "access_token": jwt, "refresh_token": "refresh", "expires_in": 3600,
            "token_type": "Bearer", "scope": "api offline_access",
            "Key": self.protected_user_key, "PrivateKey": self.protected_private_key,
            "Kdf": 0, "KdfIterations": 600_000,
            "UserDecryptionOptions": options,
            "MasterPasswordPolicy": { "Object": "masterPasswordPolicy" },
        })
    }

    fn handle(&mut self, method: &str, target: &str, body: &[u8]) -> (u16, Value) {
        let url = url::Url::parse(&format!("http://mock{target}")).unwrap();
        let path = url.path().to_owned();
        let json_body = || serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
        match (method, path.as_str()) {
            ("GET", "/identity/sso/prevalidate") => (200, json!({ "token": "sso-token" })),
            ("POST", "/identity/connect/token") => {
                let form: HashMap<String, String> =
                    url::form_urlencoded::parse(body).into_owned().collect();
                if form["grant_type"] == "refresh_token" {
                    assert_eq!(form["refresh_token"], "refresh");
                    return (200, self.token(""));
                }
                assert_eq!(form["grant_type"], "authorization_code");
                assert_eq!(form["code"], "the-code");
                assert_eq!(form["code_verifier"].len(), 64);
                assert!(form["redirect_uri"].starts_with("http://localhost:80"));
                (200, self.token(&form["deviceIdentifier"]))
            }
            ("PUT", p) if p.starts_with("/api/devices/") && p.ends_with("/keys") => {
                let device = p
                    .trim_start_matches("/api/devices/")
                    .trim_end_matches("/keys");
                self.devices.insert(device.to_owned(), json_body());
                (200, json!({ "id": device }))
            }
            ("POST", "/api/auth-requests" | "/api/auth-requests/admin-request") => {
                let b = json_body();
                let admin = path.ends_with("admin-request");
                assert_eq!(b["type"], if admin { 2 } else { 0 });
                assert_eq!(b["email"], EMAIL);
                let id = passw0rd_crypto::uuid_v4().unwrap();
                let public_key = b64::decode(b["publicKey"].as_str().unwrap()).unwrap();
                self.requests
                    .insert(id.clone(), (public_key.to_vec(), admin, false));
                (200, json!({ "id": id }))
            }
            ("GET", p) if p.starts_with("/api/auth-requests/") => {
                let id = p
                    .trim_start_matches("/api/auth-requests/")
                    .trim_end_matches("/response")
                    .to_owned();
                let Some((public_key, admin, approved)) = self.requests.get(&id).cloned() else {
                    return (404, json!({ "message": "not found" }));
                };
                // Another device of the user's approves at once; admins take their time.
                let approved = approved || !admin;
                if !approved {
                    return (
                        200,
                        json!({ "id": id, "requestApproved": false, "responseDate": null }),
                    );
                }
                (
                    200,
                    json!({
                        "id": id, "requestApproved": true, "responseDate": "2026-11-09T12:00:00Z",
                        "key": self.approval(&public_key), "masterPasswordHash": null,
                    }),
                )
            }
            ("GET", "/api/sync") => (
                200,
                json!({
                    "object": "sync",
                    "profile": {
                        "id": USER_ID, "email": EMAIL, "name": "TDE User",
                        "key": self.protected_user_key, "privateKey": self.protected_private_key,
                        "emailVerified": true, "premium": false, "organizations": [],
                    },
                    "folders": [], "collections": [], "ciphers": [], "sends": [], "policies": [],
                    "domains": null,
                }),
            ),
            ("GET", "/kc/user-keys") => match &self.kc_key {
                Some(k) => (200, json!({ "key": k })),
                None => (404, json!({ "message": "no key" })),
            },
            ("POST", "/kc/user-keys") => {
                self.kc_key = json_body()["key"].as_str().map(str::to_owned);
                (200, Value::Null)
            }
            ("POST", "/api/accounts/set-key-connector-key") => {
                let b = json_body();
                assert_eq!(b["orgIdentifier"], "mock-org");
                assert_eq!(b["kdfIterations"], 600_000);
                self.protected_user_key = b["key"].as_str().map(str::to_owned);
                self.protected_private_key =
                    b["keys"]["encryptedPrivateKey"].as_str().map(str::to_owned);
                self.kc_enrolled = Some(b);
                (200, Value::Null)
            }
            _ => (
                404,
                json!({ "message": format!("mock: no {method} {path}") }),
            ),
        }
    }
}

/// Serves the mock over HTTP on a loopback port; returns its base URL.
async fn serve(server: Arc<Mutex<Server>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    server.lock().unwrap().base.clone_from(&base);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let length = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + length {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let mut first = head.lines().next().unwrap_or_default().split(' ');
                let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or("/"));
                let (status, body) = server.lock().unwrap().handle(
                    method,
                    target,
                    &buf[head_end..head_end + length],
                );
                let body = if body.is_null() {
                    String::new()
                } else {
                    body.to_string()
                };
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    base
}

/// An SSO login up to the server's token response (the test brings the browser back).
async fn sso(base: &str, store: &Arc<Store>, device: &DeviceInfo) -> (PendingLogin, Step) {
    let env = Environment::self_hosted(base).unwrap();
    let (mut login, step) =
        PendingLogin::begin_sso(env, device.clone(), Arc::clone(store), "mock-org", "")
            .await
            .unwrap();
    let Step::Sso(url) = step else {
        panic!("{step:?}")
    };
    let url = url::Url::parse(&url).unwrap();
    let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(q["client_id"], "desktop");
    assert_eq!(q["domain_hint"], "mock-org");
    assert_eq!(q["ssoToken"], "sso-token");
    let back = format!(
        "{}/?code=the-code&state={}",
        q["redirect_uri"],
        url::form_urlencoded::byte_serialize(q["state"].as_bytes()).collect::<String>()
    );
    let browser = tokio::spawn(async move { reqwest::get(back).await.unwrap().status() });
    let step = login.wait_for_sso(|| false).await.unwrap();
    assert!(browser.await.unwrap().is_success());
    (login, step)
}

fn done(step: Step) -> Account {
    match step {
        Step::Done(a) => *a,
        other => panic!("expected a finished login, got {other:?}"),
    }
}

/// Unlocked with the right user key: a wrong one cannot decrypt the account's private key, so
/// the login would have failed.
fn assert_unlocked(a: &Account) {
    assert!(a.is_unlocked());
    assert_eq!(a.email(), EMAIL);
}

#[tokio::test(flavor = "multi_thread")]
async fn trusted_devices() {
    let dir = std::env::temp_dir().join(format!("p0-tde-{}", passw0rd_crypto::uuid_v4().unwrap()));
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let server = Arc::new(Mutex::new(Server::new(Mode::TrustedDevices, true)));
    let base = serve(Arc::clone(&server)).await;
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let host = Environment::self_hosted(&base).unwrap().display_host();

    // An untrusted device: the user chooses. Asking an admin keeps the request.
    let (mut login, step) = sso(&base, &store, &device).await;
    let Step::DeviceTrust(choices) = step else {
        panic!("{step:?}")
    };
    assert!(choices.admin && choices.other_device && choices.master_password);
    let step = login
        .answer_device_trust(TrustChoice::Admin, true)
        .await
        .unwrap();
    let Step::AdminApproval(fingerprint) = step else {
        panic!("{step:?}")
    };
    assert_eq!(fingerprint.len(), 5);
    assert!(store.admin_request(&host, USER_ID).is_some());
    drop(login); // The user closes the app; an admin approves later.
    {
        let mut s = server.lock().unwrap();
        let id = s.requests.keys().next().unwrap().clone();
        s.requests.get_mut(&id).unwrap().2 = true;
    }

    // The next login picks up the approval and trusts the device.
    let (_, step) = sso(&base, &store, &device).await;
    let a = done(step);
    assert_unlocked(&a);
    assert!(store.admin_request(&host, USER_ID).is_none());
    assert!(store.device_key(&host, USER_ID).is_some());
    assert!(
        server
            .lock()
            .unwrap()
            .devices
            .contains_key(&device.identifier)
    );

    // A trusted device unlocks by itself.
    let (_, step) = sso(&base, &store, &device).await;
    assert_unlocked(&done(step));

    // The server stopped trusting the device: the key is forgotten and the user chooses again.
    // Another device approves; the device is trusted again.
    server.lock().unwrap().devices.clear();
    let (mut login, step) = sso(&base, &store, &device).await;
    assert!(matches!(step, Step::DeviceTrust(_)), "{step:?}");
    assert!(store.device_key(&host, USER_ID).is_none());
    let step = login
        .answer_device_trust(TrustChoice::OtherDevice, true)
        .await
        .unwrap();
    assert!(matches!(step, Step::Approval(_)), "{step:?}");
    let step = login.wait_for_approval(|| false).await.unwrap();
    assert_unlocked(&done(step));
    assert!(store.device_key(&host, USER_ID).is_some());

    // The master password, remembering the device: trusted after the unlock.
    server.lock().unwrap().devices.clear();
    let other = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let other_store = Arc::new(Store::new(dir.join("other"), Arc::new(Plain)));
    let (mut login, _) = sso(&base, &other_store, &other).await;
    let step = login
        .answer_device_trust(TrustChoice::MasterPassword, true)
        .await
        .unwrap();
    let a = done(step);
    assert!(!a.is_unlocked());
    let h = Mutex::new(a);
    let (kdf, salt) = h.lock().unwrap().kdf();
    let mk = derive_master_key(PASSWORD, &salt, &kdf).unwrap();
    h.lock().unwrap().unlock_with_master_key(&mk).unwrap();
    account::trust_device_if_requested(&h).await.unwrap();
    assert!(other_store.device_key(&host, USER_ID).is_some());
    assert!(
        server
            .lock()
            .unwrap()
            .devices
            .contains_key(&other.identifier)
    );
    // Only once.
    server.lock().unwrap().devices.clear();
    account::trust_device_if_requested(&h).await.unwrap();
    assert!(server.lock().unwrap().devices.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_connector() {
    let dir = std::env::temp_dir().join(format!("p0-kc-{}", passw0rd_crypto::uuid_v4().unwrap()));
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());

    // A member: Key Connector holds the master key.
    let server = Arc::new(Mutex::new(Server::new(Mode::KeyConnector, false)));
    let base = serve(Arc::clone(&server)).await;
    let (_, step) = sso(&base, &store, &device).await;
    let a = done(step);
    assert!(a.is_unlocked());

    // A new member confirms the Key Connector, then enrolls.
    let server = Arc::new(Mutex::new(Server::new(Mode::KeyConnectorNew, false)));
    let base = serve(Arc::clone(&server)).await;
    let (mut login, step) = sso(&base, &store, &device).await;
    let Step::KeyConnector(host) = step else {
        panic!("{step:?}")
    };
    assert_eq!(host, "127.0.0.1");
    let a = done(login.confirm_key_connector().await.unwrap());
    assert!(a.is_unlocked());
    let s = server.lock().unwrap();
    let enrolled = s.kc_enrolled.clone().unwrap();
    // The key Key Connector keeps opens the account's new user key.
    let master = b64::decode(s.kc_key.as_deref().unwrap()).unwrap();
    let master = passw0rd_crypto::ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&master));
    passw0rd_bitwarden::keys::unlock_user_key(&master, enrolled["key"].as_str().unwrap()).unwrap();
    drop(s);
    let _ = std::fs::remove_dir_all(dir);
}

/// The refresh token and the sync cache are sealed in the account record, so a program that
/// reads the record (DPAPI doesn't stop one running as the same user) gets neither, and a
/// reloaded account has no session until it is unlocked. A record from before the seal moves
/// into it at the next unlock.
#[tokio::test(flavor = "multi_thread")]
async fn session_is_sealed_at_rest() {
    let dir = std::env::temp_dir().join(format!(
        "p0-session-{}",
        passw0rd_crypto::uuid_v4().unwrap()
    ));
    let store = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let server = Arc::new(Mutex::new(Server::new(Mode::KeyConnector, false)));
    let base = serve(Arc::clone(&server)).await;
    let (_, step) = sso(&base, &store, &device).await;
    let mut a = done(step);
    assert!(a.is_unlocked());
    // What PIN or Windows Hello would release.
    let local = a.local_key().unwrap();
    drop(a);

    let path = dir.join("accounts").join(format!("{USER_ID}.bin"));
    let raw = std::fs::read_to_string(&path).unwrap();
    let stored: Value = serde_json::from_str(&raw).unwrap();
    assert!(stored.get("refresh_token").is_none(), "{raw}");
    assert!(stored.get("sync").is_none(), "{raw}");
    assert!(stored["session"].is_string() && stored["session_key"].is_string());
    // The mock's refresh token is "refresh".
    assert!(!raw.contains("\"refresh\""), "{raw}");

    let reload = || {
        Account::from_record(
            store.load_all().remove(0),
            Arc::clone(&store),
            device.clone(),
        )
        .unwrap()
    };
    let token = |a: &Account| a.api().refresh_token().map(|t| t.to_string());

    // Reloaded: no session while locked, and a sync says so instead of logging out.
    let h = Mutex::new(reload());
    assert!(!h.lock().unwrap().has_session());
    assert!(matches!(account::sync(&h).await, Err(BwError::Locked)));
    let mut a = h.into_inner().unwrap();
    a.unlock_with_local_key(&local).unwrap();
    assert_eq!(token(&a).as_deref(), Some("refresh"));
    drop(a);

    // A record from before the seal: token and cache in the clear.
    let mut legacy = store.load_all().remove(0);
    legacy.session = None;
    legacy.session_key = None;
    legacy.refresh_token = Some("legacy-refresh".into());
    legacy.sync = Some(json!({
        "domains": { "equivalentDomains": [["a.example", "b.example"]] }
    }));
    store.save(&legacy).unwrap();
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("legacy-refresh")
    );
    let mut a = reload();
    assert!(!a.has_session());
    a.unlock_with_local_key(&local).unwrap();
    assert_eq!(token(&a).as_deref(), Some("legacy-refresh"));
    let domains = vec![vec!["a.example".to_owned(), "b.example".to_owned()]];
    assert_eq!(a.equivalent_domains(), domains);
    drop(a);
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(
        !raw.contains("legacy-refresh") && !raw.contains("a.example"),
        "{raw}"
    );

    // Sealed, it still opens.
    let mut a = reload();
    a.unlock_with_local_key(&local).unwrap();
    assert_eq!(token(&a).as_deref(), Some("legacy-refresh"));
    assert_eq!(a.equivalent_domains(), domains);
    let _ = std::fs::remove_dir_all(dir);
}

/// Key name → (auth value, sealed secret).
type FakeTpmKeys = HashMap<String, (Vec<u8>, Vec<u8>)>;

/// A stand-in TPM (as in passw0rd-vault's tests): (auth, secret) per key name; counts wrong
/// values and every unseal, and can be put into lockout.
#[derive(Default)]
struct FakeTpm {
    keys: Mutex<FakeTpmKeys>,
    wrong: AtomicU32,
    unseals: AtomicU32,
    locked: AtomicBool,
}

struct SharedTpm(Arc<FakeTpm>);

impl PinGuard for SharedTpm {
    fn seal(&self, name: &str, auth: &[u8; 32], secret: &[u8; 32]) -> Result<Vec<u8>, GuardError> {
        let mut keys = self.0.keys.lock().unwrap();
        assert!(!keys.contains_key(name), "key names are unique");
        keys.insert(name.to_owned(), (auth.to_vec(), secret.to_vec()));
        Ok(b"sealed".to_vec())
    }

    fn unseal(
        &self,
        name: &str,
        auth: &[u8; 32],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, GuardError> {
        assert_eq!(sealed, b"sealed");
        self.0.unseals.fetch_add(1, Ordering::SeqCst);
        if self.0.locked.load(Ordering::SeqCst) {
            return Err(GuardError::LockedOut);
        }
        let keys = self.0.keys.lock().unwrap();
        let (good, secret) = keys.get(name).ok_or(GuardError::KeyMissing)?;
        if good.as_slice() != auth {
            self.0.wrong.fetch_add(1, Ordering::SeqCst);
            return Err(GuardError::WrongPin);
        }
        Ok(Zeroizing::new(secret.clone()))
    }

    fn delete(&self, name: &str) {
        self.0.keys.lock().unwrap().remove(name);
    }
}

/// A stand-in for Windows Hello: a deterministic "signature" from a per-enrolment secret.
#[derive(Default)]
struct FakeHello {
    enrolment: Mutex<u8>,
    cancel: AtomicBool,
    prompts: AtomicU32,
}

struct SharedHello(Arc<FakeHello>);

impl Presence for SharedHello {
    fn available(&self) -> bool {
        true
    }

    fn sign(&self, data: &[u8]) -> passw0rd_bitwarden::Result<Zeroizing<Vec<u8>>> {
        self.0.prompts.fetch_add(1, Ordering::SeqCst);
        if self.0.cancel.load(Ordering::SeqCst) {
            return Err(BwError::Cancelled("cancelled".into()));
        }
        let enrolment = *self.0.enrolment.lock().unwrap();
        Ok(Zeroizing::new(
            passw0rd_crypto::sha256(&[&[enrolment][..], data].concat()).to_vec(),
        ))
    }
}

/// The one value in a sign-in secrets file (JSON maps; the test store doesn't encrypt them).
fn only_value(path: &std::path::Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let map: HashMap<String, String> = serde_json::from_str(&raw).ok()?;
    map.into_values().next()
}

/// "Remember me" tokens, trusted-device keys and pending admin requests are sealed with a key
/// only a Windows Hello signature gives: a program that reads the files gets nothing, and one
/// login asks Hello once.
#[tokio::test(flavor = "multi_thread")]
async fn sign_in_secrets_need_windows_hello() {
    let dir = std::env::temp_dir().join(format!(
        "p0-presence-{}",
        passw0rd_crypto::uuid_v4().unwrap()
    ));
    let hello = Arc::new(FakeHello::default());
    let store = Arc::new(
        Store::new(dir.clone(), Arc::new(Plain))
            .with_presence(Arc::new(SharedHello(Arc::clone(&hello)))),
    );
    let server = Arc::new(Mutex::new(Server::new(Mode::TrustedDevices, true)));
    let base = serve(Arc::clone(&server)).await;
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let host = Environment::self_hosted(&base).unwrap().display_host();
    let prompts = || hello.prompts.load(Ordering::SeqCst);
    let device_keys = dir.join("device-keys.bin");

    // Asking an admin: the pending request (its private key) is sealed.
    let (mut login, _) = sso(&base, &store, &device).await;
    let step = login
        .answer_device_trust(TrustChoice::Admin, true)
        .await
        .unwrap();
    assert!(matches!(step, Step::AdminApproval(_)), "{step:?}");
    let pending = only_value(&dir.join("admin-requests.bin")).unwrap();
    assert!(pending.starts_with("p1."), "{pending}");
    drop(login);
    {
        let mut s = server.lock().unwrap();
        let id = s.requests.keys().next().unwrap().clone();
        s.requests.get_mut(&id).unwrap().2 = true;
    }
    let after_request = prompts();
    assert!(after_request >= 1);

    // The next login: Hello once, for reading the request and saving the device key.
    store.forget_presence_key();
    let (_, step) = sso(&base, &store, &device).await;
    assert_unlocked(&done(step));
    assert_eq!(prompts(), after_request + 1);
    let sealed = only_value(&device_keys).unwrap();
    assert!(sealed.starts_with("p1."), "{sealed}");

    // A trusted login reads the key with Hello.
    store.forget_presence_key();
    let (_, step) = sso(&base, &store, &device).await;
    assert_unlocked(&done(step));
    assert_eq!(prompts(), after_request + 2);

    // Cancelling Hello: the device key isn't used, nor lost; the user picks another way.
    store.forget_presence_key();
    hello.cancel.store(true, Ordering::SeqCst);
    let (_, step) = sso(&base, &store, &device).await;
    assert!(matches!(step, Step::DeviceTrust(_)), "{step:?}");
    assert_eq!(only_value(&device_keys).as_deref(), Some(sealed.as_str()));
    hello.cancel.store(false, Ordering::SeqCst);

    // "Remember me" tokens likewise.
    store
        .set_remember_token(&host, EMAIL, Some("remember-token"))
        .unwrap();
    let raw = std::fs::read_to_string(dir.join("remember.bin")).unwrap();
    assert!(!raw.contains("remember-token"), "{raw}");
    assert_eq!(
        store
            .remember_token(&host, EMAIL)
            .as_deref()
            .map(String::as_str),
        Some("remember-token")
    );

    // Saved without Hello (before it was set up, or by an older version): sealed when read.
    let without_hello = Store::new(dir.clone(), Arc::new(Plain));
    without_hello
        .set_device_key(&host, USER_ID, Some("ZGV2aWNlLWtleQ=="))
        .unwrap();
    assert_eq!(
        only_value(&device_keys).as_deref(),
        Some("ZGV2aWNlLWtleQ==")
    );
    assert_eq!(
        store
            .device_key(&host, USER_ID)
            .as_deref()
            .map(String::as_str),
        Some("ZGV2aWNlLWtleQ==")
    );
    assert!(only_value(&device_keys).unwrap().starts_with("p1."));
    // ... and without Hello, a sealed one can't be read.
    assert!(without_hello.device_key(&host, USER_ID).is_none());

    // Hello set up again (another key): what was sealed is unusable, and dropped.
    *hello.enrolment.lock().unwrap() = 1;
    store.forget_presence_key();
    assert!(store.device_key(&host, USER_ID).is_none());
    assert!(only_value(&device_keys).is_none());
    let _ = std::fs::remove_dir_all(dir);
}

/// With a TPM, the account record keeps the master-password-protected user key behind it: a copy
/// of the record is no help guessing the master password, and every wrong one counts towards the
/// TPM's lockout.
#[tokio::test(flavor = "multi_thread")]
async fn master_password_unlock_goes_through_the_tpm() {
    let dir =
        std::env::temp_dir().join(format!("p0-guard-{}", passw0rd_crypto::uuid_v4().unwrap()));
    let tpm = Arc::new(FakeTpm::default());
    let store = Arc::new(
        Store::new(dir.clone(), Arc::new(Plain)).with_guard(Arc::new(SharedTpm(Arc::clone(&tpm)))),
    );
    let server = Arc::new(Mutex::new(Server::new(Mode::TrustedDevices, true)));
    let base = serve(Arc::clone(&server)).await;
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());
    let protected = server.lock().unwrap().protected_user_key.clone().unwrap();

    let (mut login, _) = sso(&base, &store, &device).await;
    let step = login
        .answer_device_trust(TrustChoice::MasterPassword, false)
        .await
        .unwrap();
    let mut a = done(step);
    assert!(!a.is_unlocked() && !a.user_key_guarded());
    let (kdf, salt) = a.kdf();
    let mk = derive_master_key(PASSWORD, &salt, &kdf).unwrap();
    let wrong = derive_master_key(b"not the password", &salt, &kdf).unwrap();
    // A wrong password before the key is guarded doesn't reach the TPM.
    assert!(matches!(
        a.unlock_with_master_key(&wrong),
        Err(BwError::WrongPassword)
    ));
    assert!(tpm.keys.lock().unwrap().is_empty());
    a.unlock_with_master_key(&mk).unwrap();
    assert!(a.user_key_guarded());
    assert_eq!(tpm.keys.lock().unwrap().len(), 1);
    // What PIN or Windows Hello would release.
    let local = a.local_key().unwrap();
    drop(a);

    let path = dir.join("accounts").join(format!("{USER_ID}.bin"));
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(!raw.contains(&protected), "{raw}");
    let record = store.load_all().remove(0);
    assert!(record.protected_user_key.is_empty() && record.guarded_user_key.is_some());

    let reload = |store: &Arc<Store>| {
        Account::from_record(
            store.load_all().remove(0),
            Arc::clone(store),
            device.clone(),
        )
        .unwrap()
    };

    // Elsewhere (no TPM to ask), the copy can't be unlocked, so a guess can't be checked.
    let copied = Arc::new(Store::new(dir.clone(), Arc::new(Plain)));
    let mut a = reload(&copied);
    assert!(a.has_master_password());
    assert!(matches!(
        a.unlock_with_master_key(&mk),
        Err(BwError::Invalid(m)) if m.contains("TPM")
    ));

    // Here, a wrong password is refused by the TPM and counted; the right one unlocks.
    let mut a = reload(&store);
    assert!(matches!(
        a.unlock_with_master_key(&wrong),
        Err(BwError::WrongPassword)
    ));
    assert_eq!(tpm.wrong.load(Ordering::SeqCst), 1);
    a.unlock_with_master_key(&mk).unwrap();
    assert!(a.is_unlocked());
    drop(a);

    // After a PIN / Hello unlock, re-prompts check the password against the session's copy,
    // without the TPM.
    let h = Mutex::new(reload(&store));
    h.lock().unwrap().unlock_with_local_key(&local).unwrap();
    let unseals = tpm.unseals.load(Ordering::SeqCst);
    h.lock().unwrap().verify_master_key(&mk).unwrap();
    assert!(matches!(
        h.lock().unwrap().verify_master_key(&wrong),
        Err(BwError::WrongPassword)
    ));
    assert_eq!(tpm.unseals.load(Ordering::SeqCst), unseals);

    // A sync with the same key keeps it guarded. A new key from the server (the password changed
    // on another device) can't be guarded without the new password, so the record holds it
    // until the next master-password unlock.
    account::sync(&h).await.unwrap();
    assert!(h.lock().unwrap().user_key_guarded());
    let other_master = derive_master_key(b"the new password", EMAIL, &KDF).unwrap();
    let user_key = server.lock().unwrap().user_key.to_bytes();
    let changed = stretch_master_key(&other_master)
        .unwrap()
        .encrypt(&user_key)
        .unwrap()
        .to_string();
    server.lock().unwrap().protected_user_key = Some(changed.clone());
    account::sync(&h).await.unwrap();
    assert!(!h.lock().unwrap().user_key_guarded());
    assert!(tpm.keys.lock().unwrap().is_empty());
    assert_eq!(store.load_all().remove(0).protected_user_key, changed);
    drop(h);
    let mut a = reload(&store);
    a.unlock_with_master_key(&other_master).unwrap();
    assert!(a.user_key_guarded());
    assert!(!std::fs::read_to_string(&path).unwrap().contains(&changed));
    drop(a);

    // Lockout, and a TPM that lost the key: messages that say so.
    tpm.locked.store(true, Ordering::SeqCst);
    let mut a = reload(&store);
    assert!(matches!(
        a.unlock_with_master_key(&other_master),
        Err(BwError::Invalid(m)) if m.contains("too many")
    ));
    tpm.locked.store(false, Ordering::SeqCst);
    let saved = std::mem::take(&mut *tpm.keys.lock().unwrap());
    assert!(matches!(
        a.unlock_with_master_key(&other_master),
        Err(BwError::Invalid(m)) if m.contains("no longer")
    ));
    *tpm.keys.lock().unwrap() = saved;

    // Logging out deletes the TPM key.
    a.unlock_with_master_key(&other_master).unwrap();
    a.forget().unwrap();
    assert!(tpm.keys.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}
