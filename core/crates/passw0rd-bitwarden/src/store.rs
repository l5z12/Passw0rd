//! Device-local persistence of logged-in accounts.
//!
//! Each account is one file, protected with the device protector (Windows DPAPI, current user).
//! Inside: identity and server, KDF settings, the *protected* user and private keys exactly as the
//! server sent them, and the sealed session: the refresh token and the last sync response,
//! encrypted with a session key that only the user key opens (see `Account`). With a [`PinGuard`]
//! (the TPM), the master-key-protected user key is kept behind it ([`GuardedUserKey`]), so the
//! file can't be used to guess the master password offline. DPAPI keeps other Windows users and a
//! stolen disk out; it doesn't stop programs running as the same user, so nothing in the file is
//! usable without the master password, PIN or Windows Hello.
//!
//! Sign-in secrets that outlive a login ("remember me" tokens, trusted-device keys, pending admin
//! requests) live in small maps beside the accounts. With a [`Presence`] (Windows Hello), each
//! value is sealed with a key derived from a Hello signature, so reading or saving one needs the
//! user.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use passw0rd_crypto::bitwarden::Kdf;
use passw0rd_crypto::{ProtectedKey, Zeroizing, aead, b64, kdf};
use passw0rd_proto::v1::BitwardenEnvironment;
use passw0rd_vault::local_unlock::{DeviceProtector, PinGuard};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::env::Environment;
use crate::{BwError, Result};

const RECORD_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredKdf {
    pub kind: u8,
    pub iterations: u32,
    pub memory: u32,
    pub parallelism: u32,
}

impl From<Kdf> for StoredKdf {
    fn from(k: Kdf) -> Self {
        match k {
            Kdf::Pbkdf2 { iterations } => Self {
                kind: 0,
                iterations,
                memory: 0,
                parallelism: 0,
            },
            Kdf::Argon2id {
                memory_mib,
                iterations,
                parallelism,
            } => Self {
                kind: 1,
                iterations,
                memory: memory_mib,
                parallelism,
            },
        }
    }
}

impl StoredKdf {
    #[must_use]
    pub fn kdf(&self) -> Kdf {
        if self.kind == 1 {
            Kdf::Argon2id {
                memory_mib: self.memory,
                iterations: self.iterations,
                parallelism: self.parallelism,
            }
        } else {
            Kdf::Pbkdf2 {
                iterations: self.iterations,
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct StoredEnv {
    pub region: i32,
    pub base_url: String,
    pub web_vault_url: String,
    pub api_url: String,
    pub identity_url: String,
    pub icons_url: String,
    pub notifications_url: String,
    pub events_url: String,
}

impl StoredEnv {
    #[must_use]
    pub fn from_env(env: &Environment) -> Self {
        let p = env.to_proto();
        Self {
            region: p.region,
            base_url: p.base_url,
            web_vault_url: p.web_vault_url,
            api_url: p.api_url,
            identity_url: p.identity_url,
            icons_url: p.icons_url,
            notifications_url: p.notifications_url,
            events_url: p.events_url,
        }
    }

    pub fn environment(&self) -> Result<Environment> {
        Environment::from_proto(&BitwardenEnvironment {
            region: self.region,
            base_url: self.base_url.clone(),
            web_vault_url: self.web_vault_url.clone(),
            api_url: self.api_url.clone(),
            identity_url: self.identity_url.clone(),
            icons_url: self.icons_url.clone(),
            notifications_url: self.notifications_url.clone(),
            events_url: self.events_url.clone(),
        })
    }
}

/// One logged-in account on this device.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub version: u32,
    pub user_id: String,
    pub email: String,
    pub name: String,
    pub environment: StoredEnv,
    pub kdf: StoredKdf,
    pub salt: String,
    /// The user key protected by the master key, as the server sent it. Left empty on disk
    /// while [`Self::guarded_user_key`] holds it.
    pub protected_user_key: String,
    /// The protected user key behind this PC's TPM, so a copy of the record can't be used to
    /// guess the master password offline (see `Account`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guarded_user_key: Option<GuardedUserKey>,
    pub protected_private_key: Option<String>,
    /// Records written before the session was sealed kept the refresh token here, readable by
    /// any program of the user. The first unlock moves it into [`Self::session`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// The session key (32 random bytes) encrypted with the user key (EncString).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    /// The refresh token and the last sync, sealed with the session key
    /// (nonce || ChaCha20-Poly1305 ciphertext, base64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The user key wrapped with the device-local key behind PIN / Windows Hello
    /// (nonce || ChaCha20-Poly1305 ciphertext, base64).
    pub local_wrapped_user_key: Option<String>,
    /// The same device-local key, encrypted with the user key, so enabling a second method (PIN
    /// after Windows Hello) reuses it instead of invalidating the first.
    #[serde(default)]
    pub local_key: Option<String>,
    pub last_sync: i64,
    /// Records written before the session was sealed kept the last `/sync` response here; the
    /// first unlock moves it into [`Self::session`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<Value>,
    pub premium: bool,
    pub email_verified: bool,
    /// Trusted devices: the user chose to trust this device and unlock with the master password;
    /// the next unlock trusts it.
    #[serde(default)]
    pub trust_device_on_unlock: bool,
    /// The root each self-hosted server's TLS chain ended at when first seen (`crate::trust`).
    #[serde(default)]
    pub tls_roots: Vec<crate::trust::TrustedRoot>,
}

/// The protected user key, encrypted with a key that needs both the master key and a secret
/// the TPM releases only for a value derived from the master key. The TPM counts every wrong
/// value towards its dictionary-attack lockout, so each master-password guess has to go through
/// this PC's TPM, at its pace.
#[derive(Clone, Serialize, Deserialize)]
pub struct GuardedUserKey {
    /// The TPM key's name.
    pub key: String,
    /// The 32-byte secret sealed to the TPM key (base64).
    pub sealed: String,
    /// nonce || ChaCha20-Poly1305 ciphertext of the protected user key (base64).
    pub wrapped: String,
    /// SHA-256 of the protected user key (base64), to notice that the server's key changed
    /// without opening the guard. The protected key is ciphertext; its hash reveals nothing.
    pub digest: String,
}

impl std::fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRecord")
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

impl AccountRecord {
    #[must_use]
    pub fn new(user_id: String, email: String, env: &Environment, kdf: Kdf, salt: String) -> Self {
        Self {
            version: RECORD_VERSION,
            user_id,
            email,
            name: String::new(),
            environment: StoredEnv::from_env(env),
            kdf: kdf.into(),
            salt,
            protected_user_key: String::new(),
            guarded_user_key: None,
            protected_private_key: None,
            refresh_token: None,
            session_key: None,
            session: None,
            local_wrapped_user_key: None,
            local_key: None,
            last_sync: 0,
            sync: None,
            premium: false,
            email_verified: false,
            trust_device_on_unlock: false,
            tls_roots: Vec::new(),
        }
    }
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Writes `data` to `path` atomically (temp file + rename, which replaces on Windows).
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Asks the user to be present (Windows Hello) before the secrets that outlive a login are used:
/// "remember me" tokens, trusted-device keys and pending admin requests.
pub trait Presence: Send + Sync {
    /// Whether the user can be asked on this device (Windows Hello is set up).
    fn available(&self) -> bool;
    /// Signs `data` once the user passes Windows Hello. The same data always gives the same
    /// signature (RSASSA-PKCS1-v1_5). Fails with [`BwError::Cancelled`] if the user cancels.
    fn sign(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

const PRESENCE_FILE: &str = "presence.bin";
const PRESENCE_SIGN_PREFIX: &[u8] = b"passw0rd-bitwarden-sign-in-secrets-v1\0";
const PRESENCE_KEY_INFO: &[u8] = b"passw0rd/bitwarden/sign-in-secrets/v1";
/// Values sealed with the presence key start with this; others are DPAPI-only (no Windows
/// Hello when they were saved, or saved by an older version).
const SEALED_PREFIX: &str = "p1.";
/// One login asks Windows Hello once: the key is kept this long after the prompt.
const PRESENCE_KEY_TTL: Duration = Duration::from_secs(120);

pub struct Store {
    dir: PathBuf,
    protector: Arc<dyn DeviceProtector>,
    guard: Option<Arc<dyn PinGuard>>,
    presence: Option<Arc<dyn Presence>>,
    presence_key: Mutex<Option<(Instant, ProtectedKey<32>)>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("dir", &self.dir).finish()
    }
}

impl Store {
    #[must_use]
    pub fn new(dir: PathBuf, protector: Arc<dyn DeviceProtector>) -> Self {
        Self {
            dir,
            protector,
            guard: None,
            presence: None,
            presence_key: Mutex::new(None),
        }
    }

    /// Seals "remember me" tokens, trusted-device keys and pending admin requests with a key
    /// that only a Windows Hello signature gives (when Hello is set up).
    #[must_use]
    pub fn with_presence(mut self, presence: Arc<dyn Presence>) -> Self {
        self.presence = Some(presence);
        self
    }

    /// Keeps the accounts' protected user keys behind `guard` (the TPM) from the next
    /// master-password unlock on.
    #[must_use]
    pub fn with_guard(mut self, guard: Arc<dyn PinGuard>) -> Self {
        self.guard = Some(guard);
        self
    }

    pub(crate) fn guard(&self) -> Option<&dyn PinGuard> {
        self.guard.as_deref()
    }

    fn accounts_dir(&self) -> PathBuf {
        self.dir.join("accounts")
    }

    fn account_path(&self, user_id: &str) -> Result<PathBuf> {
        if !is_safe_id(user_id) {
            return Err(BwError::Protocol("unexpected user id".into()));
        }
        Ok(self.accounts_dir().join(format!("{user_id}.bin")))
    }

    /// The installation's device identifier (created on first use).
    pub fn device_id(&self) -> Result<String> {
        let path = self.dir.join("device-id");
        if let Ok(id) = fs::read_to_string(&path) {
            let id = id.trim().to_owned();
            if is_safe_id(&id) {
                return Ok(id);
            }
        }
        fs::create_dir_all(&self.dir)?;
        let id = passw0rd_crypto::uuid_v4()?;
        write_atomic(&path, id.as_bytes())?;
        Ok(id)
    }

    /// Every readable account record. Records this user/device cannot decrypt are skipped.
    #[must_use]
    pub fn load_all(&self) -> Vec<AccountRecord> {
        let Ok(entries) = fs::read_dir(self.accounts_dir()) else {
            return Vec::new();
        };
        let mut out: Vec<AccountRecord> = entries
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "bin"))
            .filter_map(|e| self.read(&e.path()).ok())
            .collect();
        out.sort_by(|a, b| a.email.cmp(&b.email));
        out
    }

    fn read(&self, path: &Path) -> Result<AccountRecord> {
        let sealed = fs::read(path)?;
        let plain = self.protector.unprotect(&sealed)?;
        let record: AccountRecord = serde_json::from_slice(&plain)
            .map_err(|_| BwError::Protocol("unreadable account record".into()))?;
        if record.version != RECORD_VERSION {
            return Err(BwError::Unsupported("account record version".into()));
        }
        Ok(record)
    }

    pub fn save(&self, record: &AccountRecord) -> Result<()> {
        let path = self.account_path(&record.user_id)?;
        fs::create_dir_all(self.accounts_dir())?;
        // While the TPM holds the protected user key, the file doesn't.
        let on_disk;
        let record = if record.guarded_user_key.is_some() && !record.protected_user_key.is_empty() {
            let mut copy = record.clone();
            copy.protected_user_key.clear();
            on_disk = copy;
            &on_disk
        } else {
            record
        };
        let plain = Zeroizing::new(
            serde_json::to_vec(record)
                .map_err(|_| BwError::Protocol("account record encoding".into()))?,
        );
        let sealed = self.protector.protect(&plain)?;
        write_atomic(&path, &sealed)
    }

    pub fn delete(&self, user_id: &str) -> Result<()> {
        let path = self.account_path(user_id)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// A small map of secrets that outlive an account's login (sealed by the device protector).
    fn sealed_map(&self, file: &str) -> BTreeMap<String, String> {
        fs::read(self.dir.join(file))
            .ok()
            .and_then(|sealed| self.protector.unprotect(&sealed).ok())
            .and_then(|plain| serde_json::from_slice(&plain).ok())
            .unwrap_or_default()
    }

    fn write_map(&self, file: &str, map: &BTreeMap<String, String>) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        let plain = Zeroizing::new(
            serde_json::to_vec(map).map_err(|_| BwError::Protocol("sealed store".into()))?,
        );
        let sealed = self.protector.protect(&plain)?;
        write_atomic(&self.dir.join(file), &sealed)
    }

    /// The Windows Hello presence check, when Hello is set up.
    fn presence(&self) -> Option<&dyn Presence> {
        self.presence.as_deref().filter(|p| p.available())
    }

    /// The key the sign-in secrets are sealed with: HKDF of the Hello signature over this
    /// device's random challenge. Asks Windows Hello, unless it did moments ago.
    fn presence_key(&self, presence: &dyn Presence) -> Result<ProtectedKey<32>> {
        let mut cached = self
            .presence_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, key)) = cached.as_ref()
            && at.elapsed() < PRESENCE_KEY_TTL
        {
            return Ok(key.duplicate());
        }
        let path = self.dir.join(PRESENCE_FILE);
        let challenge = fs::read(&path)
            .ok()
            .and_then(|sealed| self.protector.unprotect(&sealed).ok())
            .filter(|c| c.len() == 32)
            .map(|c| c.to_vec());
        let challenge = match challenge {
            Some(c) => c,
            None => {
                let c = passw0rd_crypto::random_array::<32>()?.to_vec();
                fs::create_dir_all(&self.dir)?;
                write_atomic(&path, &self.protector.protect(&c)?)?;
                c
            }
        };
        let signature = presence.sign(&[PRESENCE_SIGN_PREFIX, &challenge].concat())?;
        let mut err = None;
        let key = ProtectedKey::from_fn(|out| {
            err = kdf::hkdf_sha256(&signature, &challenge, PRESENCE_KEY_INFO, out).err();
        });
        if let Some(e) = err {
            return Err(e.into());
        }
        *cached = Some((Instant::now(), key.duplicate()));
        Ok(key)
    }

    /// Forgets the presence key at once (tests).
    pub fn forget_presence_key(&self) {
        *self
            .presence_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    fn seal_value(key: &ProtectedKey<32>, aad: &[u8], value: &str) -> Result<String> {
        let nonce = passw0rd_crypto::random_array::<{ aead::NONCE_LEN }>()?;
        let sealed = aead::seal(key, &nonce, aad, value.as_bytes())?;
        Ok(format!(
            "{SEALED_PREFIX}{}",
            b64::encode(&[&nonce[..], &sealed].concat())
        ))
    }

    fn open_value(key: &ProtectedKey<32>, aad: &[u8], stored: &str) -> Option<Zeroizing<String>> {
        let raw = b64::decode(stored.strip_prefix(SEALED_PREFIX)?)?;
        if raw.len() <= aead::NONCE_LEN {
            return None;
        }
        let (nonce, sealed) = raw.split_at(aead::NONCE_LEN);
        let nonce: [u8; aead::NONCE_LEN] = nonce.try_into().ok()?;
        let plain = aead::open(key, &nonce, aad, sealed).ok()?;
        String::from_utf8(plain.to_vec()).ok().map(Zeroizing::new)
    }

    fn value_aad(file: &str, key: &str) -> Vec<u8> {
        [file.as_bytes(), b"\0", key.as_bytes()].concat()
    }

    /// A saved sign-in secret. With Windows Hello set up, reading one asks Hello (once per
    /// login); if the user cancels, there is none. Secrets saved before Hello (DPAPI only) are
    /// sealed now.
    fn sealed_value(&self, file: &str, key: &str) -> Option<Zeroizing<String>> {
        let mut map = self.sealed_map(file);
        let stored = Zeroizing::new(map.get(key)?.clone());
        let aad = Self::value_aad(file, key);
        if stored.starts_with(SEALED_PREFIX) {
            let presence = self.presence()?;
            let k = self.presence_key(presence).ok()?;
            let value = Self::open_value(&k, &aad, &stored);
            if value.is_none() {
                // Sealed with another Hello key (Hello was set up again) or damaged: unusable.
                map.remove(key);
                let _ = self.write_map(file, &map);
            }
            return value;
        }
        if let Some(presence) = self.presence()
            && let Ok(k) = self.presence_key(presence)
            && let Ok(sealed) = Self::seal_value(&k, &aad, &stored)
        {
            map.insert(key.to_owned(), sealed);
            let _ = self.write_map(file, &map);
        }
        Some(Zeroizing::new(stored.to_string()))
    }

    /// Saves (Some) or forgets (None) a sign-in secret. With Windows Hello set up, saving asks
    /// Hello (once per login); if the user cancels, nothing is saved.
    fn set_sealed_value(&self, file: &str, key: String, value: Option<&str>) -> Result<()> {
        let mut map = self.sealed_map(file);
        match value {
            Some(v) => {
                let stored = match self.presence() {
                    Some(presence) => match self.presence_key(presence) {
                        Ok(k) => Self::seal_value(&k, &Self::value_aad(file, &key), v)?,
                        Err(BwError::Cancelled(_)) => return Ok(()),
                        Err(e) => return Err(e),
                    },
                    None => v.to_owned(),
                };
                map.insert(key, stored);
            }
            None => {
                if map.remove(&key).is_none() {
                    return Ok(());
                }
            }
        }
        self.write_map(file, &map)
    }

    fn scoped(host: &str, who: &str) -> String {
        format!("{}|{}", host.to_lowercase(), who.to_lowercase())
    }

    /// The "remember me" two-step token for an account on a server, if one was saved.
    #[must_use]
    pub fn remember_token(&self, host: &str, email: &str) -> Option<Zeroizing<String>> {
        self.sealed_value(REMEMBER_FILE, &Self::scoped(host, email))
    }

    /// Saves (Some) or forgets (None) the "remember me" token.
    pub fn set_remember_token(&self, host: &str, email: &str, token: Option<&str>) -> Result<()> {
        self.set_sealed_value(REMEMBER_FILE, Self::scoped(host, email), token)
    }

    /// The trusted-device key of an account on this device (base64), if the device is trusted.
    /// It outlives logging out, like Bitwarden's.
    #[must_use]
    pub fn device_key(&self, host: &str, user_id: &str) -> Option<Zeroizing<String>> {
        self.sealed_value(DEVICE_KEY_FILE, &Self::scoped(host, user_id))
    }

    pub fn set_device_key(&self, host: &str, user_id: &str, key: Option<&str>) -> Result<()> {
        self.set_sealed_value(DEVICE_KEY_FILE, Self::scoped(host, user_id), key)
    }

    /// A request for an admin's approval this device made for an account, waiting (the admin
    /// may answer days later).
    #[must_use]
    pub fn admin_request(&self, host: &str, user_id: &str) -> Option<Zeroizing<String>> {
        self.sealed_value(ADMIN_REQUEST_FILE, &Self::scoped(host, user_id))
    }

    pub fn set_admin_request(&self, host: &str, user_id: &str, saved: Option<&str>) -> Result<()> {
        self.set_sealed_value(ADMIN_REQUEST_FILE, Self::scoped(host, user_id), saved)
    }
}

const REMEMBER_FILE: &str = "remember.bin";
const DEVICE_KEY_FILE: &str = "device-keys.bin";
const ADMIN_REQUEST_FILE: &str = "admin-requests.bin";
