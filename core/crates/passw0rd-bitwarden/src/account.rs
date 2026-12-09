//! A logged-in Bitwarden account: unlock, sync, item operations, offline cache.
//!
//! Locking model: an [`Account`] is owned by the caller's registry behind a mutex. Network calls
//! must not hold that mutex, so every operation is split into *plan* (under the lock: check
//! permissions, encrypt), *send* (no lock) and *apply* (under the lock: decrypt the server's
//! answer, update the document and the cache). [`Handle`] abstracts the lock; the async
//! operation functions at the bottom of this module run the three phases.

use std::collections::HashMap;
use std::sync::Arc;

use passw0rd_crypto::bitwarden::Kdf;
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{ProtectedKey, Zeroizing, aead, b64, random_array};
use passw0rd_proto::v1::{
    Collection, Folder, Item, ItemPermissions, ItemSummary, Organization, VaultDocument,
};
use passw0rd_vault::document;
use reqwest::Method;
use serde_json::{Value, json};

use crate::api::{Api, DeviceInfo, TokenGrant};
use crate::auth::{Credentials, LoginKeys, Proof};
use crate::auth_request::{ApprovedKey, Incoming};
use crate::cipher::{self, CipherMeta};
use crate::env::Environment;
use crate::json::str_field;
use crate::keys::{AccountKeys, decrypt_org_key, decrypt_private_key, enc, unlock_user_key};
use crate::policies::{Policies, kind};
use crate::store::{AccountRecord, Store};
use crate::{BwError, Result, fingerprint, time};
use passw0rd_vault::local_unlock::GuardError;

mod event_log;
mod login_requests;
mod manage;
mod sends;
pub use event_log::upload_events;
pub use login_requests::{
    answer_login_request, login_requests, pending_login_requests, shown_login_request,
};
pub use manage::{change_master_password, deauthorize_sessions, delete_account};
pub use sends::{
    SendFile, delete_send, forget_send, refresh_send, remove_send_password, save_send,
};

const LOCAL_WRAP_AAD: &[u8] = b"passw0rd/bitwarden/local-unlock/v1";
const SESSION_AAD: &[u8] = b"passw0rd/bitwarden/session/v1";

/// What the record keeps sealed with the session key: what lets a program act on the server
/// (the refresh token), and the sync cache, whose metadata (organization names, policies,
/// equivalent domains, dates) isn't encrypted by Bitwarden.
#[derive(serde::Deserialize)]
struct SealedSession {
    refresh_token: Option<String>,
    sync: Option<Value>,
    /// A copy of the protected user key, so a PIN or Windows Hello unlock can check a master
    /// password (re-prompt) without the TPM while the record keeps it behind the TPM.
    #[serde(default)]
    protected_user_key: Option<String>,
}

/// [`SealedSession`] as it is written, borrowing the account's copy of the sync cache.
#[derive(serde::Serialize)]
struct SealingSession<'a> {
    refresh_token: Option<&'a str>,
    sync: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protected_user_key: Option<&'a str>,
}

const GUARD_AUTH_INFO: &[u8] = b"passw0rd/bitwarden/user-key-guard-auth/v1";
const GUARD_KEY_INFO: &[u8] = b"passw0rd/bitwarden/user-key-guard/v1";
const GUARD_AAD: &[u8] = b"passw0rd/bitwarden/user-key-guard/v1";

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    passw0rd_crypto::kdf::hkdf_sha256(ikm, salt, info, &mut *out)?;
    Ok(out)
}

fn user_key_digest(protected: &str) -> String {
    b64::encode(&passw0rd_crypto::sha256(protected.as_bytes()))
}

fn guard_error(e: &GuardError) -> BwError {
    BwError::Invalid(match e {
        GuardError::WrongPin => return BwError::WrongPassword,
        GuardError::LockedOut => {
            "This PC's security chip (TPM) is refusing for a while after too many wrong \
             passwords. Try again later, or log out and log in again."
                .into()
        }
        GuardError::KeyMissing => {
            "This PC's security chip (TPM) no longer has this account's key (it may have \
             been cleared). Log out and log in again."
                .into()
        }
        GuardError::Unavailable => {
            "This PC's security chip (TPM) can't be used right now. Try again, or use your PIN or \
             Windows Hello."
                .into()
        }
        GuardError::Failed(m) => format!("This PC's security chip (TPM) failed: {m}"),
    })
}

/// Bitwarden accepts ciphers in at most this many collections per request; well above real use.
const MAX_COLLECTIONS: usize = 1_000;

struct Unlocked {
    keys: AccountKeys,
    doc: VaultDocument,
    meta: HashMap<String, CipherMeta>,
    organizations: Vec<Organization>,
    collections: Vec<Collection>,
    sends: Vec<sends::SendEntry>,
    /// Login requests shown to the user, by id (their public key is the one whose fingerprint
    /// was shown).
    login_requests: HashMap<String, Incoming>,
}

/// Non-secret connection state shown in the UI.
#[derive(Debug, Clone, Default)]
pub struct Status {
    /// A request to the server failed (and no sync has worked since); cached data is shown.
    pub offline: bool,
    /// When `offline` was set (ms since the epoch).
    pub offline_since: i64,
    pub last_error: Option<String>,
    /// The live-update hub is connected.
    pub live: bool,
}

pub struct Account {
    record: AccountRecord,
    api: Arc<Api>,
    store: Arc<Store>,
    unlocked: Option<Unlocked>,
    /// The last `/sync` response (normalized JSON; vault data still server-encrypted). Known
    /// once the account was unlocked in this run: on disk it is part of the sealed session.
    sync: Option<Value>,
    /// Opens the sealed session on disk (refresh token and sync cache). The first unlock releases
    /// it from the record, where only the user key opens it, and it stays until the account is
    /// dropped, so that a refresh token the server rotates after locking can still be saved. It
    /// protects nothing that isn't in memory anyway while the account is loaded: the refresh
    /// token itself stays there.
    session_key: Option<ProtectedKey<32>>,
    /// The remembered TLS roots as last saved ([`crate::trust`]).
    saved_trust_generation: u64,
    /// Organization events not uploaded yet (see [`crate::events`]).
    events: Vec<crate::events::ClientEvent>,
    pub status: Status,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("user_id", &self.record.user_id)
            .field("unlocked", &self.unlocked.is_some())
            .finish_non_exhaustive()
    }
}

/// Claims read from the access token (not verified: they come over TLS from the server, and are
/// used only for display and the record's identity).
fn token_claims(access_token: &str) -> Value {
    access_token
        .split('.')
        .nth(1)
        .and_then(b64::decode_url)
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or(Value::Null)
}

impl Account {
    /// A persisted account, locked. It has no session until it is unlocked: the refresh token is
    /// sealed with the session key.
    pub fn from_record(
        record: AccountRecord,
        store: Arc<Store>,
        device: DeviceInfo,
    ) -> Result<Self> {
        let env = record.environment.environment()?;
        let api = Arc::new(Api::new(env, device)?);
        api.trust().seed(record.tls_roots.clone());
        Ok(Self {
            saved_trust_generation: api.trust().generation(),
            record,
            api,
            store,
            unlocked: None,
            sync: None,
            session_key: None,
            events: Vec::new(),
            status: Status::default(),
        })
    }

    /// A fresh login: creates the record and unlocks with the login's master key.
    pub fn from_login(
        api: Arc<Api>,
        store: Arc<Store>,
        creds: &Credentials,
        grant: &TokenGrant,
        login: &LoginKeys,
    ) -> Result<Self> {
        let claims = token_claims(&grant.access_token);
        let user_id = str_field(&claims, "sub")
            .ok_or_else(|| BwError::Protocol("the access token has no user id".into()))?
            .to_owned();
        let email = str_field(&claims, "email").map_or_else(|| creds.email.clone(), str::to_owned);
        let mut record = AccountRecord::new(
            user_id,
            email,
            &api.env,
            login.kdf,
            login.salt.clone().unwrap_or_else(|| creds.salt.clone()),
        );
        record.name = str_field(&claims, "name").unwrap_or_default().to_owned();
        record.premium = claims
            .get("premium")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || str_field(&claims, "premium") == Some("true");
        record.email_verified = claims
            .get("email_verified")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        record
            .protected_user_key
            .clone_from(&login.protected_user_key);
        record
            .protected_private_key
            .clone_from(&login.protected_private_key);
        // The refresh token is saved once the account is unlocked (sealed with the session key).
        // A login that leaves it locked keeps the token in memory only, until then.
        api.set_grant(grant);
        // The roots seen while logging in.
        record.tls_roots = api.trust().roots();
        let mut account = Self {
            saved_trust_generation: api.trust().generation(),
            events: Vec::new(),
            record,
            api,
            store,
            unlocked: None,
            sync: None,
            session_key: None,
            status: Status::default(),
        };
        match &creds.proof {
            Proof::Password { master_key, .. } => account.unlock_with_master_key(master_key)?,
            Proof::Device(request) => match &request.key {
                Some(ApprovedKey::Master(master_key)) => {
                    account.unlock_with_master_key(master_key)?;
                }
                Some(ApprovedKey::User(user_key)) => account.install(user_key.duplicate())?,
                None => {
                    return Err(BwError::Protocol(
                        "the login request was not approved".into(),
                    ));
                }
            },
            Proof::Unlocked(Some(user_key)) => account.install(user_key.duplicate())?,
            // Logged in, locked: the master password unlocks it.
            Proof::Unlocked(None) => {}
            Proof::Sso(_) => {
                return Err(BwError::Protocol(
                    "the single sign-on login has not finished".into(),
                ));
            }
        }
        account.persist()?;
        Ok(account)
    }

    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.record.user_id
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.record.email
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.record.name
    }

    #[must_use]
    pub fn environment(&self) -> &Environment {
        &self.api.env
    }

    #[must_use]
    pub fn api(&self) -> Arc<Api> {
        Arc::clone(&self.api)
    }

    #[must_use]
    pub fn last_sync(&self) -> i64 {
        self.record.last_sync
    }

    #[must_use]
    pub fn premium(&self) -> bool {
        self.record.premium
    }

    #[must_use]
    pub fn email_verified(&self) -> bool {
        self.record.email_verified
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    #[must_use]
    pub fn has_session(&self) -> bool {
        self.api.has_session()
    }

    /// Equivalent domain sets from the last sync: the user's own, then the server's global sets
    /// the user did not exclude.
    #[must_use]
    pub fn equivalent_domains(&self) -> Vec<Vec<String>> {
        let Some(domains) = self.sync.as_ref().and_then(|s| s.get("domains")) else {
            return Vec::new();
        };
        let names = |v: &Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut out: Vec<Vec<String>> = domains
            .get("equivalentDomains")
            .and_then(Value::as_array)
            .map(|sets| sets.iter().map(names).collect())
            .unwrap_or_default();
        if let Some(global) = domains
            .get("globalEquivalentDomains")
            .and_then(Value::as_array)
        {
            out.extend(
                global
                    .iter()
                    .filter(|g| g.get("excluded").and_then(Value::as_bool) != Some(true))
                    .filter_map(|g| g.get("domains").map(names)),
            );
        }
        out.retain(|s| s.len() > 1);
        out
    }

    /// KDF settings and salt for deriving the master key (run the KDF without holding locks).
    #[must_use]
    pub fn kdf(&self) -> (Kdf, String) {
        (self.record.kdf.kdf(), self.record.salt.clone())
    }

    /// The KDF is weaker than Bitwarden's current minimum recommendation.
    #[must_use]
    pub fn weak_kdf(&self) -> bool {
        match self.record.kdf.kdf() {
            Kdf::Pbkdf2 { iterations } => iterations < Kdf::PBKDF2_RECOMMENDED,
            Kdf::Argon2id {
                memory_mib,
                iterations,
                ..
            } => memory_mib < 64 || iterations < 3,
        }
    }

    /// Writes the record to disk, with the current refresh token and sync cache sealed. Before
    /// the first unlock (no session key yet) the sealed session on disk stays as it is.
    pub fn persist(&mut self) -> Result<()> {
        let trust_generation = self.api.trust().generation();
        if trust_generation != self.saved_trust_generation {
            self.record.tls_roots = self.api.trust().roots();
        }
        if let Some(key) = &self.session_key {
            let token = self.api.refresh_token();
            let session = SealingSession {
                refresh_token: token.as_deref().map(String::as_str),
                sync: self.sync.as_ref(),
                protected_user_key: Some(self.record.protected_user_key.as_str())
                    .filter(|k| !k.is_empty()),
            };
            let plain = Zeroizing::new(
                serde_json::to_vec(&session)
                    .map_err(|_| BwError::Protocol("session encoding".into()))?,
            );
            let nonce = random_array::<{ aead::NONCE_LEN }>()?;
            let sealed = aead::seal(key, &nonce, &self.session_aad(), &plain)?;
            self.record.session = Some(b64::encode(&[&nonce[..], &sealed].concat()));
            // What older versions kept outside the seal.
            self.record.refresh_token = None;
            self.record.sync = None;
        }
        self.store.save(&self.record)?;
        self.saved_trust_generation = trust_generation;
        Ok(())
    }

    fn session_aad(&self) -> Vec<u8> {
        [SESSION_AAD, self.record.user_id.as_bytes()].concat()
    }

    /// At unlock: the session key from the record (or a new one), and with it the refresh token
    /// and sync cache. Returns whether the record must be saved (a new key, or a record from
    /// before the seal whose token and cache are still in the clear).
    fn open_session(&mut self, user_key: &SymmetricKey) -> Result<bool> {
        if self.session_key.is_some() {
            return Ok(false);
        }
        let stored = self
            .record
            .session_key
            .as_deref()
            .and_then(|s| enc(s).ok())
            .and_then(|e| user_key.decrypt(&e).ok())
            .filter(|raw| raw.len() == 32);
        let (key, new_key) = match stored {
            Some(raw) => (
                ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&raw)),
                false,
            ),
            None => {
                let raw = Zeroizing::new(random_array::<32>()?);
                self.record.session_key = Some(user_key.encrypt(&*raw)?.to_string());
                (
                    ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&*raw)),
                    true,
                )
            }
        };
        // A session sealed with another key (the record's key was unreadable) is lost: the user
        // logs in again.
        let session = if new_key {
            None
        } else {
            self.record
                .session
                .as_deref()
                .and_then(b64::decode)
                .filter(|s| s.len() > aead::NONCE_LEN)
                .and_then(|s| {
                    let (nonce, sealed) = s.split_at(aead::NONCE_LEN);
                    let nonce: [u8; aead::NONCE_LEN] = nonce.try_into().ok()?;
                    aead::open(&key, &nonce, &self.session_aad(), sealed).ok()
                })
                .and_then(|plain| serde_json::from_slice::<SealedSession>(&plain).ok())
        };
        let legacy = self.record.refresh_token.is_some() || self.record.sync.is_some();
        let SealedSession {
            refresh_token,
            sync,
            protected_user_key,
        } = session.unwrap_or_else(|| SealedSession {
            refresh_token: self.record.refresh_token.clone(),
            sync: self.record.sync.clone(),
            protected_user_key: None,
        });
        // The record holds it behind the TPM: the session's copy, if it is the same key.
        if self.record.protected_user_key.is_empty()
            && let (Some(k), Some(g)) = (protected_user_key, &self.record.guarded_user_key)
            && user_key_digest(&k) == g.digest
        {
            self.record.protected_user_key = k;
        }
        // A login in this run already holds a newer token.
        if !self.api.has_session()
            && let Some(t) = refresh_token
        {
            self.api.set_refresh_token(Zeroizing::new(t));
        }
        if self.sync.is_none() {
            self.sync = sync;
        }
        self.session_key = Some(key);
        Ok(new_key || legacy)
    }

    /// A server's certificate chain ended at another root than the one remembered, and was
    /// refused ([`crate::trust`]).
    #[must_use]
    pub fn refused_server_root(&self) -> Option<crate::trust::TrustedRoot> {
        self.api.trust().refused()
    }

    /// The user accepted `confirmed`, the refused root they were shown: it replaces the
    /// remembered one, and is saved. Fails if another root was refused since.
    pub fn trust_refused_server_root(
        &mut self,
        confirmed: &crate::trust::TrustedRoot,
    ) -> Result<()> {
        if self.api.trust().refused().as_ref() != Some(confirmed) {
            return Err(BwError::Invalid(
                "the server presented another certificate meanwhile; look again".into(),
            ));
        }
        self.api.trust().accept_refused();
        self.persist()
    }

    /// Forgets the account on this device.
    pub fn forget(&mut self) -> Result<()> {
        self.lock();
        self.api.clear_tokens();
        self.store.delete(&self.record.user_id)?;
        self.drop_user_key_guard();
        Ok(())
    }

    // ---- lock state -------------------------------------------------------------------------

    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    pub fn unlock_with_master_key(&mut self, master_key: &ProtectedKey<32>) -> Result<()> {
        let protected = self.master_password_key(master_key)?;
        let user_key = unlock_user_key(master_key, &protected)?;
        self.record.protected_user_key = protected.to_string();
        // The password is right: from now on the record keeps the key behind the TPM (if this PC
        // has one). The save happens with the session's below or just after.
        let guarded = self.record.guarded_user_key.is_none() && self.guard_user_key(master_key);
        self.install(user_key)?;
        // A failure leaves the key outside the TPM on disk until the next save. The TPM key stays:
        // a save during `install` may already name it.
        if guarded {
            let _ = self.persist();
        }
        Ok(())
    }

    /// Checks a master password without changing state (re-prompt for protected items).
    pub fn verify_master_key(&self, master_key: &ProtectedKey<32>) -> Result<()> {
        unlock_user_key(master_key, &self.master_password_key(master_key)?).map(|_| ())
    }

    /// Whether the account has a master password (accounts that log in with a passkey or SSO
    /// may not).
    #[must_use]
    pub fn has_master_password(&self) -> bool {
        !self.record.protected_user_key.is_empty() || self.record.guarded_user_key.is_some()
    }

    /// Whether the TPM keeps the protected user key (a copy of the record is no help guessing
    /// the master password).
    #[must_use]
    pub fn user_key_guarded(&self) -> bool {
        self.record.guarded_user_key.is_some()
    }

    /// Puts the protected user key behind the TPM: a new TPM key whose use needs
    /// HKDF(master key), holding a random secret G; the protected key is encrypted with
    /// HKDF(master key || G). Call only once `master_key` is known to be right. Returns whether
    /// the record changed (false without a usable TPM).
    fn guard_user_key(&mut self, master_key: &ProtectedKey<32>) -> bool {
        let Some(guard) = self.store.guard() else {
            return false;
        };
        let protected = self.record.protected_user_key.clone();
        if protected.is_empty() {
            return false;
        }
        let user_id = self.record.user_id.clone();
        let made = (|| -> Result<Option<crate::store::GuardedUserKey>> {
            let name = format!(
                "Passw0rd Bitwarden {}",
                random_array::<16>()?
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            let auth = master_key.expose(|mk| hkdf32(mk, user_id.as_bytes(), GUARD_AUTH_INFO))?;
            let secret = Zeroizing::new(random_array::<32>()?);
            let Ok(sealed) = guard.seal(&name, &auth, &secret) else {
                return Ok(None);
            };
            let wrapped = (|| -> Result<String> {
                let kek = self.guard_kek(master_key, &*secret)?;
                let nonce = random_array::<{ aead::NONCE_LEN }>()?;
                let ct = aead::seal(&kek, &nonce, &self.guard_aad(), protected.as_bytes())?;
                Ok(b64::encode(&[&nonce[..], &ct].concat()))
            })();
            match wrapped {
                Ok(wrapped) => Ok(Some(crate::store::GuardedUserKey {
                    key: name,
                    sealed: b64::encode(&sealed),
                    wrapped,
                    digest: user_key_digest(&protected),
                })),
                Err(e) => {
                    guard.delete(&name);
                    Err(e)
                }
            }
        })();
        match made {
            Ok(Some(new)) => {
                if let Some(old) = self.record.guarded_user_key.replace(new) {
                    guard.delete(&old.key);
                }
                true
            }
            _ => false,
        }
    }

    /// Stops keeping the protected user key behind the TPM (it changed on the server, or the
    /// account is logged out): the record holds it again, until the next master-password unlock
    /// guards the new one.
    fn drop_user_key_guard(&mut self) {
        if let Some(old) = self.record.guarded_user_key.take()
            && let Some(guard) = self.store.guard()
        {
            guard.delete(&old.key);
        }
    }

    fn guard_kek(&self, master_key: &ProtectedKey<32>, secret: &[u8]) -> Result<ProtectedKey<32>> {
        let mut ikm = Zeroizing::new(Vec::with_capacity(32 + secret.len()));
        master_key.expose(|mk| ikm.extend_from_slice(mk));
        ikm.extend_from_slice(secret);
        let kek = hkdf32(&ikm, self.record.user_id.as_bytes(), GUARD_KEY_INFO)?;
        Ok(ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&*kek)))
    }

    fn guard_aad(&self) -> Vec<u8> {
        [GUARD_AAD, self.record.user_id.as_bytes()].concat()
    }

    /// Trusted devices: trust this device after the next unlock (see [`trust_device_if_requested`]).
    pub fn trust_device_on_unlock(&mut self) -> Result<()> {
        self.record.trust_device_on_unlock = true;
        self.persist()
    }

    /// The protected user key a master key should open: the copy in memory, or the one the TPM
    /// releases for this master key. A wrong master key counts once towards the TPM's lockout.
    fn master_password_key(&self, master_key: &ProtectedKey<32>) -> Result<Zeroizing<String>> {
        if !self.record.protected_user_key.is_empty() {
            return Ok(Zeroizing::new(self.record.protected_user_key.clone()));
        }
        let Some(g) = &self.record.guarded_user_key else {
            return Err(BwError::Unsupported(
                "this account has no master password; log out and log in again".into(),
            ));
        };
        let guard = self
            .store
            .guard()
            .ok_or_else(|| guard_error(&GuardError::Unavailable))?;
        let damaged = || BwError::Protocol("damaged account record".into());
        let sealed = b64::decode(&g.sealed).ok_or_else(damaged)?;
        let auth =
            master_key.expose(|mk| hkdf32(mk, self.record.user_id.as_bytes(), GUARD_AUTH_INFO))?;
        let secret = guard
            .unseal(&g.key, &auth, &sealed)
            .map_err(|e| guard_error(&e))?;
        let wrapped = b64::decode(&g.wrapped)
            .filter(|w| w.len() > aead::NONCE_LEN)
            .ok_or_else(damaged)?;
        let (nonce, ct) = wrapped.split_at(aead::NONCE_LEN);
        let nonce: [u8; aead::NONCE_LEN] = nonce.try_into().map_err(|_| damaged())?;
        let kek = self.guard_kek(master_key, &secret)?;
        // The TPM accepted the master key, so a failure here means a damaged record.
        let plain = aead::open(&kek, &nonce, &self.guard_aad(), ct).map_err(|_| damaged())?;
        String::from_utf8(plain.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| damaged())
    }

    /// Unlocks with the device-local key released by PIN or Windows Hello.
    pub fn unlock_with_local_key(&mut self, local_key: &ProtectedKey<32>) -> Result<()> {
        let wrapped = self
            .record
            .local_wrapped_user_key
            .as_deref()
            .and_then(b64::decode)
            .ok_or_else(|| BwError::Invalid("PIN / Windows Hello is not set up".into()))?;
        if wrapped.len() < aead::NONCE_LEN {
            return Err(BwError::Protocol("damaged local unlock record".into()));
        }
        let (nonce, sealed) = wrapped.split_at(aead::NONCE_LEN);
        let nonce: [u8; aead::NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| BwError::Protocol("damaged local unlock record".into()))?;
        let plain = aead::open(local_key, &nonce, &self.local_aad(), sealed)
            .map_err(|_| BwError::WrongPassword)?;
        let user_key = SymmetricKey::from_bytes(&plain)?;
        self.install(user_key)
    }

    fn local_aad(&self) -> Vec<u8> {
        [LOCAL_WRAP_AAD, self.record.user_id.as_bytes()].concat()
    }

    /// The device-local key that PIN / Windows Hello protect (requires unlocked state): the
    /// existing one, or a new one. The caller hands it to the local unlock store.
    pub fn local_key(&mut self) -> Result<ProtectedKey<32>> {
        let keys = self.keys()?;
        if self.record.local_wrapped_user_key.is_some()
            && let Some(stored) = &self.record.local_key
            && let Ok(raw) = keys.user_key.decrypt(&enc(stored)?)
            && raw.len() == 32
        {
            return Ok(ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&raw)));
        }
        let user_key = keys.user_key.to_bytes();
        let raw = Zeroizing::new(random_array::<32>()?);
        let stored = keys.user_key.encrypt(&*raw)?.to_string();
        let local = ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&*raw));
        let nonce = random_array::<{ aead::NONCE_LEN }>()?;
        let sealed = aead::seal(&local, &nonce, &self.local_aad(), &user_key)?;
        self.record.local_wrapped_user_key = Some(b64::encode(&[&nonce[..], &sealed].concat()));
        self.record.local_key = Some(stored);
        self.persist()?;
        Ok(local)
    }

    /// Removes the local key wrap (PIN and Windows Hello both turned off).
    pub fn clear_local_key(&mut self) -> Result<()> {
        self.record.local_key = None;
        if self.record.local_wrapped_user_key.take().is_some() {
            self.persist()?;
        }
        Ok(())
    }

    fn install(&mut self, user_key: SymmetricKey) -> Result<()> {
        let private_key = match &self.record.protected_private_key {
            Some(p) => Some(decrypt_private_key(&user_key, p)?),
            None => None,
        };
        let save = self.open_session(&user_key)?;
        let name = if self.record.email.is_empty() {
            "Bitwarden".to_owned()
        } else {
            self.record.email.clone()
        };
        self.unlocked = Some(Unlocked {
            keys: AccountKeys {
                user_key,
                private_key,
                org_keys: HashMap::new(),
            },
            doc: VaultDocument {
                name,
                ..VaultDocument::default()
            },
            meta: HashMap::new(),
            organizations: Vec::new(),
            collections: Vec::new(),
            sends: Vec::new(),
            login_requests: HashMap::new(),
        });
        // Show the cached vault right away; a sync replaces it.
        if let Some(cached) = self.sync.clone() {
            self.decrypt_sync(&cached)?;
        }
        // Seals a new key's session, or one an older version left in the clear. A failure leaves
        // the record as it was, and the next save tries again.
        if save {
            let _ = self.persist();
        }
        Ok(())
    }

    fn unlocked(&self) -> Result<&Unlocked> {
        self.unlocked.as_ref().ok_or(BwError::Locked)
    }

    fn unlocked_mut(&mut self) -> Result<&mut Unlocked> {
        self.unlocked.as_mut().ok_or(BwError::Locked)
    }

    fn keys(&self) -> Result<&AccountKeys> {
        Ok(&self.unlocked()?.keys)
    }

    pub fn doc(&self) -> Result<&VaultDocument> {
        Ok(&self.unlocked()?.doc)
    }

    pub fn organizations(&self) -> Result<&[Organization]> {
        Ok(&self.unlocked()?.organizations)
    }

    pub fn collections(&self) -> Result<&[Collection]> {
        Ok(&self.unlocked()?.collections)
    }

    /// What the account may do with an item.
    #[must_use]
    pub fn permissions(&self, item_id: &str) -> ItemPermissions {
        self.unlocked
            .as_ref()
            .and_then(|u| u.meta.get(item_id))
            .map_or_else(document::full_permissions, |m| m.permissions)
    }

    /// The fingerprint phrase (needs the private key, so only while unlocked).
    pub fn fingerprint(&self) -> Result<Vec<String>> {
        let keys = self.keys()?;
        let private = keys
            .private_key
            .as_ref()
            .ok_or_else(|| BwError::Unsupported("the account has no key pair".into()))?;
        fingerprint::phrase(&self.record.user_id, private.public_key_spki())
    }

    // ---- sync -------------------------------------------------------------------------------

    /// Applies a full `/sync` response: decrypts it (if unlocked) and caches it.
    pub fn apply_sync(&mut self, sync: Value) -> Result<()> {
        let profile = sync.get("profile").cloned().unwrap_or(Value::Null);
        if let Some(id) = str_field(&profile, "id")
            && !id.eq_ignore_ascii_case(&self.record.user_id)
        {
            return Err(BwError::Protocol(
                "the server returned another account's data".into(),
            ));
        }
        if let Some(e) = str_field(&profile, "email") {
            self.record.email = e.to_owned();
        }
        if let Some(n) = profile.get("name").and_then(Value::as_str) {
            self.record.name = n.to_owned();
        }
        self.record.premium = profile
            .get("premiumPersonally")
            .or_else(|| profile.get("premium"))
            .and_then(Value::as_bool)
            .unwrap_or(self.record.premium)
            || profile
                .get("premiumFromOrganization")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if let Some(v) = profile.get("emailVerified").and_then(Value::as_bool) {
            self.record.email_verified = v;
        }
        // The protected keys change when the master password or KDF changes on another device.
        if let Some(key) = str_field(&profile, "key")
            && key != self.record.protected_user_key
        {
            // The TPM's copy is for the old master password: the record holds the new key until
            // the next master-password unlock guards it.
            if self
                .record
                .guarded_user_key
                .as_ref()
                .is_some_and(|g| g.digest != user_key_digest(key))
            {
                self.drop_user_key_guard();
            }
            self.record.protected_user_key = key.to_owned();
        }
        if let Some(pk) = profile
            .get("accountKeys")
            .and_then(|k| k.get("publicKeyEncryptionKeyPair"))
            .and_then(|p| str_field(p, "wrappedPrivateKey"))
            .or_else(|| str_field(&profile, "privateKey"))
        {
            self.record.protected_private_key = Some(pk.to_owned());
        }
        if let Some(unlock) = sync
            .get("userDecryption")
            .and_then(|d| d.get("masterPasswordUnlock"))
        {
            if let Some(kdf) = unlock
                .get("kdf")
                .and_then(|k| crate::auth::parse_kdf(k).ok())
            {
                self.record.kdf = kdf.into();
            }
            if let Some(salt) = str_field(unlock, "salt") {
                self.record.salt = salt.to_owned();
            }
        }
        if self.unlocked.is_some() {
            self.decrypt_sync(&sync)?;
        }
        self.sync = Some(sync);
        self.record.last_sync = passw0rd_vault::now_ms();
        self.status.offline = false;
        self.status.offline_since = 0;
        self.status.last_error = None;
        self.persist()
    }

    fn decrypt_sync(&mut self, sync: &Value) -> Result<()> {
        let restricted = Policies::from_sync(sync).restricted_types();
        let u = self.unlocked_mut()?;
        let profile = sync.get("profile").cloned().unwrap_or(Value::Null);

        // Organization keys.
        u.keys.org_keys.clear();
        u.organizations.clear();
        for org in profile
            .get("organizations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(id), Some(key)) = (str_field(org, "id"), str_field(org, "key")) else {
                continue;
            };
            // 2 = confirmed; invited / accepted members have no key yet.
            if org.get("status").and_then(Value::as_i64).unwrap_or(2) != 2 {
                continue;
            }
            let Some(private) = &u.keys.private_key else {
                continue;
            };
            match decrypt_org_key(private, key) {
                Ok(k) => {
                    u.keys.org_keys.insert(id.to_owned(), k);
                }
                Err(_) => continue,
            }
            u.organizations.push(Organization {
                id: id.to_owned(),
                name: str_field(org, "name").unwrap_or_default().to_owned(),
                role: org
                    .get("type")
                    .and_then(Value::as_i64)
                    .and_then(|t| i32::try_from(t).ok())
                    .unwrap_or(2),
                enabled: org.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                use_totp: org.get("useTotp").and_then(Value::as_bool).unwrap_or(true),
            });
        }
        u.organizations.sort_by_key(|o| o.name.to_lowercase());

        // Collections.
        u.collections.clear();
        for c in sync
            .get("collections")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(id), Some(org), Some(name)) = (
                str_field(c, "id"),
                str_field(c, "organizationId"),
                str_field(c, "name"),
            ) else {
                continue;
            };
            let Some(key) = u.keys.org_keys.get(org) else {
                continue;
            };
            let Ok(name) = key
                .decrypt(&enc(name)?)
                .map_err(|_| ())
                .and_then(|b| String::from_utf8(b.to_vec()).map_err(|_| ()))
            else {
                continue;
            };
            let flag = |k: &str| c.get(k).and_then(Value::as_bool).unwrap_or(false);
            u.collections.push(Collection {
                id: id.to_owned(),
                organization_id: org.to_owned(),
                name,
                read_only: flag("readOnly"),
                hide_passwords: flag("hidePasswords"),
                manage: flag("manage"),
            });
        }
        u.collections.sort_by_key(|c| c.name.to_lowercase());

        // Folders.
        u.doc.folders.clear();
        for f in sync
            .get("folders")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(folder) = decrypt_folder(&u.keys.user_key, f) {
                u.doc.folders.push(folder);
            }
        }

        // Ciphers. Types an organization restricts are left out (they stay in the cache, so they
        // come back if the policy is lifted).
        u.doc.items.clear();
        u.meta.clear();
        for raw in sync
            .get("ciphers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (item, meta) = cipher::decrypt(raw.clone(), &u.keys);
            if item.id.is_empty()
                || restricted.hides(document::item_type(&item) as i32, &item.organization_id)
            {
                continue;
            }
            u.meta.insert(item.id.clone(), meta);
            u.doc.items.push(item);
        }
        sends::decrypt_all(u, sync);
        Ok(())
    }

    /// The organization policies that bind this user (from the last sync; also while locked).
    #[must_use]
    pub fn policies(&self) -> Policies {
        self.sync
            .as_ref()
            .map(Policies::from_sync)
            .unwrap_or_default()
    }

    /// A list in the cached sync response (created if an older cache lacks it).
    fn cache_list(&mut self, key: &str) -> Option<&mut Vec<Value>> {
        let sync = self.sync.as_mut()?.as_object_mut()?;
        sync.entry(key)
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
    }

    fn cache_ciphers(&mut self) -> Option<&mut Vec<Value>> {
        self.sync
            .as_mut()
            .and_then(|s| s.get_mut("ciphers"))
            .and_then(Value::as_array_mut)
    }

    fn cache_folders(&mut self) -> Option<&mut Vec<Value>> {
        self.sync
            .as_mut()
            .and_then(|s| s.get_mut("folders"))
            .and_then(Value::as_array_mut)
    }

    /// Stores one cipher from a server response (create / update / restore / share). Returns its
    /// summary.
    pub fn apply_cipher(&mut self, raw: Value) -> Result<ItemSummary> {
        // Responses that wrap the cipher: {cipherResponse} / {cipher}.
        let raw = match raw.get("cipher").or_else(|| raw.get("cipherResponse")) {
            Some(inner) if inner.get("id").is_some() => inner.clone(),
            _ => raw,
        };
        let restricted = self.policies().restricted_types();
        let u = self.unlocked_mut()?;
        let (mut item, meta) = cipher::decrypt(raw.clone(), &u.keys);
        if item.id.is_empty() {
            return Err(BwError::Protocol("the server's cipher has no id".into()));
        }
        let hidden = restricted.hides(document::item_type(&item) as i32, &item.organization_id);
        // Responses without collection ids (plain cipher responses) keep the known ones.
        if raw.get("collectionIds").is_none()
            && let Some(existing) = u.doc.items.iter().find(|i| i.id == item.id)
        {
            item.collection_ids.clone_from(&existing.collection_ids);
        }
        let id = item.id.clone();
        let collection_ids = item.collection_ids.clone();
        let mut summary = document::summary(&item);
        summary.permissions = Some(meta.permissions);
        if hidden {
            // An organization policy hides this type (kept in the cache only).
            u.doc.items.retain(|i| i.id != id);
            u.meta.remove(&id);
        } else {
            u.meta.insert(id.clone(), meta);
            match u.doc.items.iter_mut().find(|i| i.id == id) {
                Some(slot) => *slot = item,
                None => u.doc.items.push(item),
            }
        }
        let mut cached = raw;
        if cached.get("collectionIds").is_none() {
            cached["collectionIds"] = json!(collection_ids);
        }
        if let Some(list) = self.cache_ciphers() {
            match list
                .iter_mut()
                .find(|c| str_field(c, "id") == Some(id.as_str()))
            {
                Some(slot) => *slot = cached,
                None => list.push(cached),
            }
        }
        self.persist()?;
        Ok(summary)
    }

    fn remove_cipher(&mut self, id: &str) -> Result<()> {
        let u = self.unlocked_mut()?;
        u.doc.items.retain(|i| i.id != id);
        u.meta.remove(id);
        if let Some(list) = self.cache_ciphers() {
            list.retain(|c| str_field(c, "id") != Some(id));
        }
        self.persist()
    }

    fn mark_trashed(&mut self, id: &str, deleted: i64) -> Result<()> {
        let u = self.unlocked_mut()?;
        if let Some(item) = u.doc.items.iter_mut().find(|i| i.id == id) {
            item.deleted_date = deleted;
        }
        let stamp = if deleted == 0 {
            Value::Null
        } else {
            json!(time::format(deleted))
        };
        if let Some(list) = self.cache_ciphers()
            && let Some(c) = list.iter_mut().find(|c| str_field(c, "id") == Some(id))
        {
            c["deletedDate"] = stamp;
        }
        self.persist()
    }

    fn apply_folder(&mut self, raw: Value) -> Result<Folder> {
        let u = self.unlocked_mut()?;
        let folder = decrypt_folder(&u.keys.user_key, &raw)
            .ok_or_else(|| BwError::Protocol("the server's folder could not be read".into()))?;
        match u.doc.folders.iter_mut().find(|f| f.id == folder.id) {
            Some(slot) => *slot = folder.clone(),
            None => u.doc.folders.push(folder.clone()),
        }
        let id = folder.id.clone();
        if let Some(list) = self.cache_folders() {
            match list
                .iter_mut()
                .find(|f| str_field(f, "id") == Some(id.as_str()))
            {
                Some(slot) => *slot = raw,
                None => list.push(raw),
            }
        }
        self.persist()?;
        Ok(folder)
    }

    fn remove_folder(&mut self, id: &str) -> Result<()> {
        let u = self.unlocked_mut()?;
        u.doc.folders.retain(|f| f.id != id);
        for i in u.doc.items.iter_mut().filter(|i| i.folder_id == id) {
            i.folder_id.clear();
        }
        if let Some(list) = self.cache_folders() {
            list.retain(|f| str_field(f, "id") != Some(id));
        }
        if let Some(list) = self.cache_ciphers() {
            for c in list.iter_mut() {
                if str_field(c, "folderId") == Some(id) {
                    c["folderId"] = Value::Null;
                }
            }
        }
        self.persist()
    }

    // ---- plans ------------------------------------------------------------------------------

    fn meta(&self, item_id: &str) -> Result<&CipherMeta> {
        self.unlocked()?.meta.get(item_id).ok_or(BwError::NotFound)
    }

    fn writable(&self, item_id: &str) -> Result<&CipherMeta> {
        let meta = self.meta(item_id)?;
        if let Some(reason) = &meta.broken {
            return Err(BwError::Invalid(format!(
                "this item cannot be changed: {reason}"
            )));
        }
        Ok(meta)
    }

    fn check_collections(&self, organization_id: &str, collection_ids: &[String]) -> Result<()> {
        let u = self.unlocked()?;
        if !u.keys.org_keys.contains_key(organization_id) {
            return Err(BwError::Invalid(
                "choose an organization you belong to".into(),
            ));
        }
        if collection_ids.is_empty() {
            return Err(BwError::Invalid(
                "choose at least one collection for an organization item".into(),
            ));
        }
        if collection_ids.len() > MAX_COLLECTIONS {
            return Err(BwError::Invalid("too many collections".into()));
        }
        for id in collection_ids {
            let c = u
                .collections
                .iter()
                .find(|c| &c.id == id && c.organization_id == organization_id)
                .ok_or_else(|| BwError::Invalid("a chosen collection does not exist".into()))?;
            if c.read_only {
                return Err(BwError::Forbidden("add items to a read-only collection"));
            }
        }
        Ok(())
    }

    /// Adds the encrypting user to a cipher request (required by Vaultwarden; Bitwarden checks it).
    fn stamp(&self, mut body: Value) -> Value {
        body["encryptedFor"] = json!(self.record.user_id);
        body
    }

    /// Plans a create or update of an item edited in the UI.
    pub fn plan_save(&self, incoming: Item, keep_blank_secrets: bool) -> Result<Plan> {
        let u = self.unlocked()?;
        let is_new = incoming.id.is_empty();
        let prepared = document::prepare_item(&u.doc, incoming, keep_blank_secrets, false)?;
        let item = prepared.item;
        if is_new {
            let policies = self.policies();
            if item.organization_id.is_empty() && policies.any(kind::PERSONAL_OWNERSHIP) {
                return Err(BwError::Forbidden(
                    "save new items outside your organization (an organization policy requires \
                     them to belong to it)",
                ));
            }
            if policies
                .restricted_types()
                .hides(document::item_type(&item) as i32, &item.organization_id)
            {
                return Err(BwError::Forbidden(
                    "create items of this type (an organization policy removed it)",
                ));
            }
            if !item.organization_id.is_empty() {
                self.check_collections(&item.organization_id, &item.collection_ids)?;
            }
            let key = u.keys.owner_key(&item.organization_id)?;
            let body = self.stamp(cipher::to_request(&item, key, None, None, None)?);
            return Ok(if item.organization_id.is_empty() {
                Plan::new(Method::POST, "/ciphers", body)
            } else {
                Plan::new(
                    Method::POST,
                    "/ciphers/create",
                    json!({ "cipher": body, "collectionIds": item.collection_ids }),
                )
            });
        }
        let meta = self.writable(&item.id)?;
        if !meta.permissions.edit {
            // Read-only items: only the folder and favorite may change.
            return Ok(Plan::new(
                Method::PUT,
                &format!("/ciphers/{}/partial", item.id),
                json!({ "folderId": id_or_null(&item.folder_id), "favorite": item.favorite }),
            ));
        }
        if !meta.permissions.view_password {
            return Err(BwError::Forbidden(
                "edit an item whose password is hidden from you",
            ));
        }
        let base = u.keys.owner_key(&item.organization_id)?;
        let protected = meta
            .raw
            .get("key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty());
        let key = cipher::cipher_key(base, protected)?;
        let body = self.stamp(cipher::to_request(
            &item,
            &key,
            protected,
            Some(meta),
            None,
        )?);
        let mut plan = Plan::new(Method::PUT, &format!("/ciphers/{}", item.id), body);
        plan.removed_attachments = prepared.removed_attachments;
        Ok(plan)
    }

    pub fn plan_favorite(&self, item_id: &str, favorite: bool) -> Result<Plan> {
        let meta = self.meta(item_id)?;
        let item = document::find(self.doc()?, item_id)?;
        // Like the official clients: a full update for editable items, the partial endpoint (folder
        // and favorite only) for read-only ones.
        if meta.broken.is_none() && meta.permissions.edit && meta.permissions.view_password {
            let mut edited = item.clone();
            edited.favorite = favorite;
            return self.plan_save(edited, false);
        }
        Ok(Plan::new(
            Method::PUT,
            &format!("/ciphers/{item_id}/partial"),
            json!({ "folderId": id_or_null(&item.folder_id), "favorite": favorite }),
        ))
    }

    pub fn plan_trash(&self, item_id: &str, permanent: bool) -> Result<Plan> {
        let meta = self.meta(item_id)?;
        if !meta.permissions.delete {
            return Err(BwError::Forbidden("delete this item"));
        }
        Ok(if permanent {
            Plan::new(Method::DELETE, &format!("/ciphers/{item_id}"), Value::Null)
        } else {
            Plan::new(
                Method::PUT,
                &format!("/ciphers/{item_id}/delete"),
                Value::Null,
            )
        })
    }

    pub fn plan_restore(&self, item_id: &str) -> Result<Plan> {
        let meta = self.meta(item_id)?;
        if !meta.permissions.restore {
            return Err(BwError::Forbidden("restore this item"));
        }
        Ok(Plan::new(
            Method::PUT,
            &format!("/ciphers/{item_id}/restore"),
            Value::Null,
        ))
    }

    /// Ids in the trash that this account may delete.
    pub fn trash_ids(&self) -> Result<Vec<String>> {
        let u = self.unlocked()?;
        Ok(u.doc
            .items
            .iter()
            .filter(|i| i.deleted_date != 0)
            .filter(|i| u.meta.get(&i.id).is_some_and(|m| m.permissions.delete))
            .map(|i| i.id.clone())
            .collect())
    }

    pub fn plan_archive(&self, item_id: &str, archive: bool) -> Result<Plan> {
        self.writable(item_id)?;
        let action = if archive { "archive" } else { "unarchive" };
        Ok(Plan::new(
            Method::PUT,
            &format!("/ciphers/{item_id}/{action}"),
            Value::Null,
        ))
    }

    pub fn plan_folder(&self, folder: &Folder) -> Result<Plan> {
        let name = folder.name.trim().trim_matches('/').to_owned();
        if name.is_empty() || name.split('/').any(|p| p.trim().is_empty()) {
            return Err(BwError::Invalid("enter a folder name".into()));
        }
        let doc = self.doc()?;
        if doc
            .folders
            .iter()
            .any(|f| f.id != folder.id && f.name.eq_ignore_ascii_case(&name))
        {
            return Err(BwError::Invalid("a folder with that name exists".into()));
        }
        let body = json!({ "name": self.keys()?.user_key.encrypt(name.as_bytes())?.to_string() });
        Ok(if folder.id.is_empty() {
            Plan::new(Method::POST, "/folders", body)
        } else {
            if !doc.folders.iter().any(|f| f.id == folder.id) {
                return Err(BwError::NotFound);
            }
            Plan::new(Method::PUT, &format!("/folders/{}", folder.id), body)
        })
    }

    /// Moves a personal item into an organization, re-encrypting it with the organization key.
    pub fn plan_share(
        &self,
        item_id: &str,
        organization_id: &str,
        collection_ids: &[String],
    ) -> Result<Plan> {
        let meta = self.writable(item_id)?;
        let u = self.unlocked()?;
        let mut item = document::find(&u.doc, item_id)?.clone();
        if !item.organization_id.is_empty() {
            return Err(BwError::Invalid(
                "the item already belongs to an organization".into(),
            ));
        }
        self.check_collections(organization_id, collection_ids)?;
        let org_key = u.keys.owner_key(organization_id)?;
        let old_protected = meta
            .raw
            .get("key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty());
        let old_key = cipher::cipher_key(&u.keys.user_key, old_protected)?;
        // A per-cipher key lets attachments move without re-uploading: only the cipher key is
        // re-wrapped (attachment keys are wrapped with the cipher key).
        let (cipher_key, attachment_keys) = if let Some(p) = old_protected {
            let ck = crate::keys::unwrap_symmetric(&u.keys.user_key, p)?;
            (ck, None)
        } else {
            let ck = SymmetricKey::generate()?;
            let mut map = serde_json::Map::new();
            for a in &meta.attachments {
                let Some(pk) = &a.protected_key else {
                    return Err(BwError::Unsupported(
                        "the item has an old-style attachment; download and re-add it before \
                         moving the item"
                            .into(),
                    ));
                };
                let akey = crate::keys::unwrap_symmetric(&old_key, pk)?;
                let name = item
                    .attachments
                    .iter()
                    .find(|x| x.id == a.id)
                    .map(|x| x.file_name.clone())
                    .unwrap_or_default();
                map.insert(
                    a.id.clone(),
                    json!({
                        "fileName": ck.encrypt(name.as_bytes())?.to_string(),
                        "key": crate::keys::wrap_symmetric(&ck, &akey)?,
                    }),
                );
            }
            (ck, Some(Value::Object(map)))
        };
        let protected = crate::keys::wrap_symmetric(org_key, &cipher_key)?;
        organization_id.clone_into(&mut item.organization_id);
        item.collection_ids = collection_ids.to_vec();
        let body = self.stamp(cipher::to_request(
            &item,
            &cipher_key,
            Some(&protected),
            Some(meta),
            attachment_keys.as_ref(),
        )?);
        Ok(Plan::new(
            Method::PUT,
            &format!("/ciphers/{item_id}/share"),
            json!({ "cipher": body, "collectionIds": collection_ids }),
        ))
    }

    pub fn plan_collections(&self, item_id: &str, collection_ids: &[String]) -> Result<Plan> {
        self.writable(item_id)?;
        let item = document::find(self.doc()?, item_id)?;
        if item.organization_id.is_empty() {
            return Err(BwError::Invalid(
                "only organization items are in collections".into(),
            ));
        }
        self.check_collections(&item.organization_id, collection_ids)?;
        Ok(Plan::new(
            Method::PUT,
            &format!("/ciphers/{item_id}/collections_v2"),
            json!({ "collectionIds": collection_ids }),
        ))
    }

    /// Plans an attachment upload: the encrypted file and the v2 request.
    pub fn plan_attachment(
        &self,
        item_id: &str,
        file_name: &str,
        data: &[u8],
    ) -> Result<AttachmentPlan> {
        let meta = self.writable(item_id)?;
        if !meta.permissions.edit {
            return Err(BwError::Forbidden("add attachments to this item"));
        }
        let u = self.unlocked()?;
        let item = document::find(&u.doc, item_id)?;
        let base = u.keys.owner_key(&item.organization_id)?;
        let protected = meta
            .raw
            .get("key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty());
        let key = cipher::cipher_key(base, protected)?;
        let attachment_key = SymmetricKey::generate()?;
        let blob = attachment_key.encrypt_buffer(data)?;
        let protected_name = key.encrypt(file_name.as_bytes())?.to_string();
        let body = json!({
            "key": crate::keys::wrap_symmetric(&key, &attachment_key)?,
            "fileName": protected_name,
            "fileSize": blob.len(),
            "adminRequest": false,
            "lastKnownRevisionDate": meta.revision,
        });
        Ok(AttachmentPlan {
            request: Plan::new(
                Method::POST,
                &format!("/ciphers/{item_id}/attachment/v2"),
                body,
            ),
            blob,
            protected_name,
            item_id: item_id.to_owned(),
        })
    }

    /// The key that decrypts a downloaded attachment.
    pub fn attachment_key(
        &self,
        item_id: &str,
        attachment_id: &str,
        protected_key: Option<&str>,
    ) -> Result<SymmetricKey> {
        let meta = self.meta(item_id)?;
        let u = self.unlocked()?;
        let item = document::find(&u.doc, item_id)?;
        let base = u.keys.owner_key(&item.organization_id)?;
        let protected = meta
            .raw
            .get("key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty());
        let key = cipher::cipher_key(base, protected)?;
        let stored = meta
            .attachments
            .iter()
            .find(|a| a.id == attachment_id)
            .ok_or(BwError::NotFound)?;
        match protected_key.or(stored.protected_key.as_deref()) {
            Some(k) => crate::keys::unwrap_symmetric(&key, k),
            None => Ok(key),
        }
    }
}

fn id_or_null(s: &str) -> Value {
    if s.is_empty() { Value::Null } else { json!(s) }
}

fn decrypt_folder(user_key: &SymmetricKey, f: &Value) -> Option<Folder> {
    let id = str_field(f, "id")?;
    let name = str_field(f, "name")?;
    let plain = user_key.decrypt(&enc(name).ok()?).ok()?;
    Some(Folder {
        id: id.to_owned(),
        name: String::from_utf8(plain.to_vec()).ok()?,
        revision_date: time::parse_or_zero(str_field(f, "revisionDate")),
    })
}

/// One planned API request.
#[derive(Debug)]
pub struct Plan {
    pub method: Method,
    pub path: String,
    pub body: Value,
    /// Attachments to delete after a successful update.
    pub removed_attachments: Vec<String>,
}

impl Plan {
    fn new(method: Method, path: &str, body: Value) -> Self {
        Self {
            method,
            path: path.to_owned(),
            body,
            removed_attachments: Vec::new(),
        }
    }

    async fn send(&self, api: &Api) -> Result<Value> {
        let body = (!self.body.is_null()).then_some(&self.body);
        api.api(self.method.clone(), &self.path, body).await
    }
}

#[derive(Debug)]
pub struct AttachmentPlan {
    request: Plan,
    blob: Vec<u8>,
    protected_name: String,
    item_id: String,
}

// ---- operations ---------------------------------------------------------------------------------

/// Access to an account held behind the caller's lock.
pub trait Handle: Send + Sync {
    /// Runs `f` with the account locked. Must not be called while already holding the lock.
    fn with<R>(&self, f: impl FnOnce(&mut Account) -> Result<R>) -> Result<R>;
}

impl Handle for std::sync::Mutex<Account> {
    fn with<R>(&self, f: impl FnOnce(&mut Account) -> Result<R>) -> Result<R> {
        let mut guard = self
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    }
}

/// Records a failed network operation in the status (offline indicator) and passes it on.
fn note_failure<H: Handle, T>(h: &H, r: Result<T>) -> Result<T> {
    if let Err(e) = &r
        && matches!(e, BwError::Network(_))
    {
        let message = e.to_string();
        let _ = h.with(|a| {
            if !a.status.offline {
                a.status.offline_since = passw0rd_vault::now_ms();
            }
            a.status.offline = true;
            a.status.last_error = Some(message);
            Ok(())
        });
    }
    r
}

/// Full sync. Returns whether the vault content changed.
/// Trusted devices: trusts this device if the user asked for it at login (then chose to unlock
/// with the master password). Needs the account unlocked; the device key is kept on this device.
pub async fn trust_device_if_requested<H: Handle>(h: &H) -> Result<()> {
    let Some((api, user_key, store, user_id)) = h.with(|a| {
        if !a.record.trust_device_on_unlock {
            return Ok(None);
        }
        Ok(Some((
            a.api(),
            a.keys()?.user_key.duplicate(),
            Arc::clone(&a.store),
            a.record.user_id.clone(),
        )))
    })?
    else {
        return Ok(());
    };
    let device_key = crate::sso::trust_device(&api, &user_key).await?;
    store.set_device_key(
        &api.env.display_host(),
        &user_id,
        Some(&b64::encode(&device_key.to_bytes())),
    )?;
    h.with(|a| {
        a.record.trust_device_on_unlock = false;
        a.persist()
    })
}

pub async fn sync<H: Handle>(h: &H) -> Result<bool> {
    let api = h.with(|a| {
        // Until the first unlock the refresh token is still sealed. No session then is no sign
        // that the server ended it (which would log the account out).
        if !a.is_unlocked() && !a.has_session() {
            return Err(BwError::Locked);
        }
        Ok(a.api())
    })?;
    let response = note_failure(h, api.get("/sync?excludeDomains=false").await)?;
    h.with(|a| {
        let before = a.sync.as_ref().map(|s| {
            (
                s.get("ciphers").cloned(),
                s.get("folders").cloned(),
                s.get("sends").cloned(),
            )
        });
        let after = (
            response.get("ciphers").cloned(),
            response.get("folders").cloned(),
            response.get("sends").cloned(),
        );
        let changed = before != Some(after) || a.status.offline;
        a.apply_sync(response)?;
        Ok(changed)
    })
}

/// Fetches one cipher (after a live update) and stores it.
pub async fn refresh_cipher<H: Handle>(h: &H, id: &str) -> Result<()> {
    let api = h.with(|a| Ok(a.api()))?;
    match api.get(&format!("/ciphers/{id}/details")).await {
        Ok(raw) => h.with(|a| a.apply_cipher(raw).map(|_| ())),
        // Removed, or no longer shared with this account.
        Err(BwError::NotFound) => h.with(|a| a.remove_cipher(id)),
        Err(e) => Err(e),
    }
}

/// Removes a cipher locally (after a live delete notification).
pub fn forget_cipher<H: Handle>(h: &H, id: &str) -> Result<()> {
    h.with(|a| a.remove_cipher(id))
}

pub async fn save_item<H: Handle>(
    h: &H,
    item: Item,
    keep_blank_secrets: bool,
) -> Result<ItemSummary> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_save(item, keep_blank_secrets)?)))?;
    let response = note_failure(h, plan.send(&api).await)?;
    let summary = h.with(|a| a.apply_cipher(response))?;
    for attachment in &plan.removed_attachments {
        delete_attachment(h, &summary.id, attachment).await?;
    }
    Ok(summary)
}

pub async fn set_favorite<H: Handle>(h: &H, item_id: &str, favorite: bool) -> Result<()> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_favorite(item_id, favorite)?)))?;
    let response = note_failure(h, plan.send(&api).await)?;
    h.with(|a| a.apply_cipher(response).map(|_| ()))
}

pub async fn trash_item<H: Handle>(h: &H, item_id: &str, permanent: bool) -> Result<()> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_trash(item_id, permanent)?)))?;
    note_failure(h, plan.send(&api).await)?;
    h.with(|a| {
        if permanent {
            a.remove_cipher(item_id)
        } else {
            a.mark_trashed(item_id, passw0rd_vault::now_ms())
        }
    })
}

pub async fn restore_item<H: Handle>(h: &H, item_id: &str) -> Result<()> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_restore(item_id)?)))?;
    let response = note_failure(h, plan.send(&api).await)?;
    h.with(|a| {
        if response.get("id").is_some() {
            a.apply_cipher(response).map(|_| ())
        } else {
            a.mark_trashed(item_id, 0)
        }
    })
}

pub async fn empty_trash<H: Handle>(h: &H) -> Result<()> {
    let (api, ids) = h.with(|a| Ok((a.api(), a.trash_ids()?)))?;
    if ids.is_empty() {
        return Ok(());
    }
    note_failure(
        h,
        api.api(Method::DELETE, "/ciphers", Some(&json!({ "ids": ids })))
            .await,
    )?;
    h.with(|a| {
        for id in &ids {
            a.remove_cipher(id)?;
        }
        Ok(())
    })
}

pub async fn archive_item<H: Handle>(h: &H, item_id: &str, archive: bool) -> Result<()> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_archive(item_id, archive)?)))?;
    let response = note_failure(h, plan.send(&api).await)?;
    if response.get("id").is_some() {
        h.with(|a| a.apply_cipher(response).map(|_| ()))
    } else {
        refresh_cipher(h, item_id).await
    }
}

pub async fn save_folder<H: Handle>(h: &H, folder: Folder) -> Result<Folder> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_folder(&folder)?)))?;
    let response = note_failure(h, plan.send(&api).await)?;
    h.with(|a| a.apply_folder(response))
}

pub async fn delete_folder<H: Handle>(h: &H, folder_id: &str) -> Result<()> {
    let api = h.with(|a| {
        if !a.doc()?.folders.iter().any(|f| f.id == folder_id) {
            return Err(BwError::NotFound);
        }
        Ok(a.api())
    })?;
    note_failure(
        h,
        api.api(Method::DELETE, &format!("/folders/{folder_id}"), None)
            .await,
    )?;
    h.with(|a| a.remove_folder(folder_id))
}

pub async fn share_item<H: Handle>(
    h: &H,
    item_id: &str,
    organization_id: &str,
    collection_ids: &[String],
) -> Result<ItemSummary> {
    let (api, plan) = h.with(|a| {
        Ok((
            a.api(),
            a.plan_share(item_id, organization_id, collection_ids)?,
        ))
    })?;
    let response = note_failure(h, plan.send(&api).await)?;
    h.with(|a| a.apply_cipher(response))
}

pub async fn set_collections<H: Handle>(
    h: &H,
    item_id: &str,
    collection_ids: &[String],
) -> Result<()> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_collections(item_id, collection_ids)?)))?;
    let response = match plan.send(&api).await {
        // Older servers only know the v1 endpoint.
        Err(BwError::NotFound) => {
            let v1 = Plan::new(
                Method::PUT,
                &format!("/ciphers/{item_id}/collections"),
                plan.body.clone(),
            );
            note_failure(h, v1.send(&api).await)?
        }
        other => note_failure(h, other)?,
    };
    if response.get("unavailable").and_then(Value::as_bool) == Some(true) {
        // The account can no longer see the item.
        return h.with(|a| a.remove_cipher(item_id));
    }
    if response.get("id").is_some() || response.get("cipher").is_some() {
        h.with(|a| a.apply_cipher(response).map(|_| ()))
    } else {
        refresh_cipher(h, item_id).await
    }
}

pub async fn add_attachment<H: Handle>(
    h: &H,
    item_id: &str,
    file_name: &str,
    data: &[u8],
) -> Result<ItemSummary> {
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_attachment(item_id, file_name, data)?)))?;
    let response = note_failure(h, plan.request.send(&api).await)?;
    let attachment_id = str_field(&response, "attachmentId")
        .ok_or_else(|| BwError::Protocol("no attachment id in the response".into()))?
        .to_owned();
    let upload = match response.get("fileUploadType").and_then(Value::as_i64) {
        Some(1) => {
            let url = str_field(&response, "url")
                .ok_or_else(|| BwError::Protocol("no upload URL".into()))?;
            api.upload_azure(url, plan.blob).await
        }
        _ => {
            api.upload_multipart(
                &format!("/ciphers/{}/attachment/{attachment_id}", plan.item_id),
                &plan.protected_name,
                plan.blob,
            )
            .await
        }
    };
    if let Err(e) = upload {
        // Do not leave a pending attachment behind.
        let _ = api
            .api(
                Method::DELETE,
                &format!("/ciphers/{}/attachment/{attachment_id}", plan.item_id),
                None,
            )
            .await;
        return note_failure(h, Err(e));
    }
    match response
        .get("cipherResponse")
        .filter(|c| c.get("id").is_some())
    {
        Some(c) => h.with(|a| a.apply_cipher(c.clone())),
        None => {
            refresh_cipher(h, item_id).await?;
            h.with(|a| {
                let mut s = document::summary(document::find(a.doc()?, item_id)?);
                s.permissions = Some(a.permissions(item_id));
                Ok(s)
            })
        }
    }
}

pub async fn delete_attachment<H: Handle>(h: &H, item_id: &str, attachment_id: &str) -> Result<()> {
    let api = h.with(|a| {
        let meta = a.writable(item_id)?;
        if !meta.permissions.edit {
            return Err(BwError::Forbidden("remove attachments from this item"));
        }
        Ok(a.api())
    })?;
    note_failure(
        h,
        api.api(
            Method::DELETE,
            &format!("/ciphers/{item_id}/attachment/{attachment_id}"),
            None,
        )
        .await,
    )?;
    refresh_cipher(h, item_id).await
}

/// Downloads and decrypts an attachment.
pub async fn download_attachment<H: Handle>(
    h: &H,
    item_id: &str,
    attachment_id: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let api = h.with(|a| {
        a.meta(item_id)?;
        Ok(a.api())
    })?;
    let info = note_failure(
        h,
        api.get(&format!("/ciphers/{item_id}/attachment/{attachment_id}"))
            .await,
    )?;
    let url = str_field(&info, "url")
        .ok_or_else(|| BwError::Protocol("no download URL".into()))?
        .to_owned();
    let blob = note_failure(h, api.download(&url).await)?;
    let key = h.with(|a| a.attachment_key(item_id, attachment_id, str_field(&info, "key")))?;
    key.decrypt_buffer(&blob)
        .map_err(|_| BwError::Protocol("the attachment could not be decrypted".into()))
}
