//! Device-local unlock methods (PIN, Windows Hello, hardware key).
//!
//! Each wraps the vault key under a KEK that only this device can reproduce, and the resulting
//! record is additionally sealed with a [`DeviceProtector`] (DPAPI, bound to the Windows logon).
//! Nothing here is written into the vault file, so the file stays portable and these methods can
//! never weaken it.
//!
//! * PIN: S = Argon2id(PIN, 64 MiB, t=3, p=4). With a [`PinGuard`] (the TPM on Windows) a random
//!   32-byte secret G is sealed by the guard behind auth = HKDF(S, "…/pin-guard-auth"), and
//!   KEK = HKDF(S ‖ G, salt = vault id). The guard checks every guess itself and counts wrong ones
//!   towards its own lockout, so a copied record cannot be attacked offline. Without a guard
//!   KEK = HKDF(S, salt = vault id). After [`PIN_MAX_ATTEMPTS`] wrong PINs the record (and
//!   its guard key) is deleted. With `persist = false` the record lives only in memory (the master
//!   password is required after a restart) and needs no guard. A store given a guard never saves
//!   a PIN without it: if the guard (TPM) can't be used, only a memory-only PIN can be set, and a
//!   software record made before the guard existed moves into the guard at the next successful
//!   PIN unlock, or into memory if the guard can't take it. Stores without a guard (tests) keep
//!   software records on disk.
//! * Hardware key: KEK = HKDF(the key's answer to a random challenge: YubiKey HMAC-SHA1 or FIDO2
//!   PRF output, salt = vault id). Like Windows Hello, it replaces the master password on this
//!   device only.
//! * Windows Hello: KEK = HKDF(RSA signature over a random challenge by the user's Hello key,
//!   salt = vault id). The signature is deterministic (PKCS#1 v1.5), so the same challenge always
//!   yields the same KEK, and producing it requires Hello user verification.
//!
//! Residual risk (documented): the attempt counter is stored with the record, so malware running
//! as the same user could restore an older copy to reset it. With a guard that only buys more
//! guesses at the guard's pace (its lockout still applies); without one, a short PIN can be
//! brute-forced offline from the record.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use passw0rd_crypto::kdf::{self, Argon2Params};
use passw0rd_crypto::{ProtectedKey, Zeroizing, aead, random_array};
use prost::Message;

use crate::{Result, VaultError};

pub const PIN_MAX_ATTEMPTS: u32 = 5;
const PIN_KDF: Argon2Params = Argon2Params {
    memory_kib: 64 * 1024,
    iterations: 3,
    parallelism: 4,
};

/// Seals small records to this device and user (DPAPI on Windows).
pub trait DeviceProtector: Send + Sync {
    fn protect(&self, data: &[u8]) -> Result<Vec<u8>>;
    fn unprotect(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Why a [`PinGuard`] did not release its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardError {
    /// The guard (TPM) cannot be used on this device right now.
    Unavailable,
    /// The guard refused the value: a wrong PIN (it counted the attempt).
    WrongPin,
    /// The guard is refusing all attempts for a while after too many wrong ones.
    LockedOut,
    /// The guard key is gone (deleted, or the TPM was cleared).
    KeyMissing,
    Failed(String),
}

/// Hardware that limits PIN guesses (the TPM on Windows): it keeps a secret that it releases
/// only for the right PIN-derived value, and counts wrong values towards its own lockout.
pub trait PinGuard: Send + Sync {
    /// Creates the guard key `name` protected by `auth` and returns `secret` sealed to it.
    fn seal(
        &self,
        name: &str,
        auth: &[u8; 32],
        secret: &[u8; 32],
    ) -> std::result::Result<Vec<u8>, GuardError>;
    /// Releases a sealed secret if `auth` is right.
    fn unseal(
        &self,
        name: &str,
        auth: &[u8; 32],
        sealed: &[u8],
    ) -> std::result::Result<Zeroizing<Vec<u8>>, GuardError>;
    /// Deletes a guard key (best effort).
    fn delete(&self, name: &str);
}

/// Where a vault's PIN unlock record is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStorage {
    /// No PIN.
    None,
    /// Only in this process's memory ("require the master password after a restart").
    Memory,
    /// On disk, with its secret in the [`PinGuard`] (TPM).
    Guarded,
    /// On disk, protected only by the PIN's key derivation (no TPM).
    Software,
}

const PIN_GUARD_AUTH_INFO: &[u8] = b"pw0vault/v1/local/pin-guard-auth";
const PIN_GUARD_KEK_INFO: &[u8] = b"pw0vault/v1/local/pin-guard";
const PIN_KEK_INFO: &[u8] = b"pw0vault/v1/local/pin";
/// `Corrupt` detail for a PIN whose guard key no longer exists (the record is then dropped).
const GUARD_KEY_GONE: &str = "PIN record: its TPM key is gone";
const NO_GUARD_FOR_SAVED_PIN: &str = "This PC's security chip (TPM) can't be used, so a program \
     running as you could guess a saved PIN from its file. Turn on \u{201c}Require the master \
     password after a restart\u{201d} to use the PIN until Passw0rd closes.";

#[derive(Clone, PartialEq, prost::Message)]
struct WrappedKey {
    #[prost(bytes = "vec", tag = "1")]
    nonce: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    wrapped: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PinRecord {
    #[prost(bytes = "vec", tag = "1")]
    salt: Vec<u8>,
    #[prost(uint32, tag = "2")]
    memory_kib: u32,
    #[prost(uint32, tag = "3")]
    iterations: u32,
    #[prost(uint32, tag = "4")]
    parallelism: u32,
    #[prost(message, optional, tag = "5")]
    key: Option<WrappedKey>,
    #[prost(uint32, tag = "6")]
    failed_attempts: u32,
    /// The guard (TPM) key holding part of the KEK; empty for software-only records.
    #[prost(string, tag = "7")]
    guard_key: String,
    #[prost(bytes = "vec", tag = "8")]
    guard_sealed: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HelloRecord {
    #[prost(bytes = "vec", tag = "1")]
    challenge: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    key: Option<WrappedKey>,
}

/// What a hardware key is asked to unlock a vault, and how.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HardwareChallenge {
    /// 1: YubiKey HMAC-SHA1 challenge-response; 2: FIDO2 security key (PRF / hmac-secret).
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// 32 random bytes: the YubiKey challenge, or the PRF input.
    #[prost(bytes = "vec", tag = "2")]
    pub challenge: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub yubikey_serial: u32,
    #[prost(uint32, tag = "4")]
    pub yubikey_slot: u32,
    #[prost(bytes = "vec", tag = "5")]
    pub credential_id: Vec<u8>,
    #[prost(string, tag = "6")]
    pub rp_id: String,
}

pub const HARDWARE_YUBIKEY: u32 = 1;
pub const HARDWARE_FIDO2: u32 = 2;

#[derive(Clone, PartialEq, prost::Message)]
struct HardwareRecord {
    #[prost(message, optional, tag = "1")]
    challenge: Option<HardwareChallenge>,
    #[prost(message, optional, tag = "2")]
    key: Option<WrappedKey>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct DeviceRecord {
    #[prost(string, tag = "1")]
    vault_id: String,
    #[prost(message, optional, tag = "2")]
    pin: Option<PinRecord>,
    #[prost(message, optional, tag = "3")]
    hello: Option<HelloRecord>,
    #[prost(message, optional, tag = "4")]
    hardware: Option<HardwareRecord>,
}

pub struct LocalUnlockStore {
    dir: PathBuf,
    protector: Box<dyn DeviceProtector>,
    /// Non-persistent PINs ("require master password after restart").
    ephemeral_pins: HashMap<String, PinRecord>,
    guard: Option<Box<dyn PinGuard>>,
    /// The guard failed to make a key this session: don't retry on every unlock.
    guard_failed: bool,
}

impl std::fmt::Debug for LocalUnlockStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalUnlockStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn wrap(kek: &ProtectedKey<32>, vault_key: &ProtectedKey<32>, aad: &[u8]) -> Result<WrappedKey> {
    let nonce = random_array::<{ aead::NONCE_LEN }>()?;
    let wrapped = vault_key.expose(|vk| aead::seal(kek, &nonce, aad, vk))?;
    Ok(WrappedKey {
        nonce: nonce.to_vec(),
        wrapped,
    })
}

fn unwrap(kek: &ProtectedKey<32>, w: &WrappedKey, aad: &[u8]) -> Result<ProtectedKey<32>> {
    let nonce: [u8; aead::NONCE_LEN] = w
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Corrupt("unlock record"))?;
    let vk = aead::open(kek, &nonce, aad, &w.wrapped)?;
    if vk.len() != 32 {
        return Err(VaultError::Corrupt("unlock record"));
    }
    Ok(ProtectedKey::from_fn(|k| k.copy_from_slice(&vk)))
}

fn hkdf_kek(ikm: &[u8], vault_id: &str, info: &[u8]) -> Result<ProtectedKey<32>> {
    let mut err = None;
    let kek = ProtectedKey::from_fn(|out| {
        err = kdf::hkdf_sha256(ikm, vault_id.as_bytes(), info, out).err();
    });
    err.map_or(Ok(kek), |e| Err(e.into()))
}

/// Argon2id(PIN) with the record's salt and cost.
fn pin_stretch(pin: &[u8], rec: &PinRecord) -> Result<Zeroizing<[u8; 32]>> {
    let params = Argon2Params::new(rec.memory_kib, rec.iterations, rec.parallelism)
        .map_err(|_| VaultError::Corrupt("PIN record"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    kdf::argon2id(pin, &rec.salt, params, &mut *out)?;
    Ok(out)
}

/// The value the guard checks: derived from the stretched PIN, never the PIN itself.
fn guard_auth(stretched: &[u8; 32], vault_id: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut auth = Zeroizing::new([0u8; 32]);
    kdf::hkdf_sha256(
        stretched,
        vault_id.as_bytes(),
        PIN_GUARD_AUTH_INFO,
        &mut *auth,
    )?;
    Ok(auth)
}

fn guarded_kek(stretched: &[u8; 32], secret: &[u8], vault_id: &str) -> Result<ProtectedKey<32>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + secret.len()));
    ikm.extend_from_slice(stretched);
    ikm.extend_from_slice(secret);
    hkdf_kek(&ikm, vault_id, PIN_GUARD_KEK_INFO)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Only plain ASCII identifier characters are allowed in vault IDs so record paths can never
/// escape [`LocalUnlockStore::dir`] via path separators, drive prefixes, or `..`.
fn is_safe_vault_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_hardware_challenge(ch: &HardwareChallenge) -> bool {
    if ch.challenge.len() != 32 {
        return false;
    }
    match ch.kind {
        HARDWARE_YUBIKEY => (1..=2).contains(&ch.yubikey_slot),
        HARDWARE_FIDO2 => !ch.credential_id.is_empty(),
        _ => false,
    }
}

fn guard_message(e: &GuardError) -> VaultError {
    VaultError::Invalid(match e {
        GuardError::LockedOut => {
            "This PC's security chip (TPM) is refusing PIN checks for a while \
            after too many wrong PINs. Use your master password, or try the PIN again later."
                .into()
        }
        GuardError::Unavailable => "This PIN is kept in the PC's security chip (TPM), which \
            Passw0rd can't use right now. Use your master password."
            .into(),
        other => format!(
            "The PC's security chip (TPM) couldn't check the PIN ({other:?}). Use your master \
             password."
        ),
    })
}

impl LocalUnlockStore {
    pub fn new(dir: PathBuf, protector: Box<dyn DeviceProtector>) -> Self {
        Self {
            dir,
            protector,
            ephemeral_pins: HashMap::new(),
            guard: None,
            guard_failed: false,
        }
    }

    /// Keeps saved PINs' secrets in `guard` (the TPM) from now on.
    #[must_use]
    pub fn with_pin_guard(mut self, guard: Box<dyn PinGuard>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// A new PIN record wrapping `vault_key`, in the guard when `guarded` and one is usable.
    fn new_pin_record(
        &mut self,
        vault_id: &str,
        pin: &[u8],
        vault_key: &ProtectedKey<32>,
        guarded: bool,
    ) -> Result<PinRecord> {
        let mut rec = PinRecord {
            salt: random_array::<16>()?.to_vec(),
            memory_kib: PIN_KDF.memory_kib,
            iterations: PIN_KDF.iterations,
            parallelism: PIN_KDF.parallelism,
            ..PinRecord::default()
        };
        let stretched = pin_stretch(pin, &rec)?;
        let mut kek = None;
        if guarded
            && !self.guard_failed
            && let Some(guard) = self.guard.as_ref()
        {
            let name = format!("Passw0rd PIN {}", hex(&random_array::<16>()?));
            let auth = guard_auth(&stretched, vault_id)?;
            let secret = Zeroizing::new(random_array::<32>()?);
            match guard.seal(&name, &auth, &secret) {
                Ok(sealed) => {
                    kek = Some(guarded_kek(&stretched, &*secret, vault_id)?);
                    rec.guard_key = name;
                    rec.guard_sealed = sealed;
                }
                // No usable TPM: keep the PIN in software (the app shows which one it is).
                Err(_) => self.guard_failed = true,
            }
        }
        let kek = match kek {
            Some(k) => k,
            None => hkdf_kek(&*stretched, vault_id, PIN_KEK_INFO)?,
        };
        rec.key = Some(wrap(&kek, vault_key, vault_id.as_bytes())?);
        Ok(rec)
    }

    /// The vault key from a PIN record; `Authentication` for a wrong PIN.
    fn open_pin(&self, vault_id: &str, pin: &[u8], rec: &PinRecord) -> Result<ProtectedKey<32>> {
        let wrapped = rec.key.as_ref().ok_or(VaultError::Corrupt("PIN record"))?;
        let stretched = pin_stretch(pin, rec)?;
        if rec.guard_key.is_empty() {
            let kek = hkdf_kek(&*stretched, vault_id, PIN_KEK_INFO)?;
            return unwrap(&kek, wrapped, vault_id.as_bytes());
        }
        let guard = self
            .guard
            .as_ref()
            .ok_or_else(|| guard_message(&GuardError::Unavailable))?;
        let auth = guard_auth(&stretched, vault_id)?;
        match guard.unseal(&rec.guard_key, &auth, &rec.guard_sealed) {
            Ok(secret) => {
                let kek = guarded_kek(&stretched, &secret, vault_id)?;
                // The guard accepted the PIN, so a failure here means a damaged record.
                unwrap(&kek, wrapped, vault_id.as_bytes())
                    .map_err(|_| VaultError::Corrupt("PIN record"))
            }
            Err(GuardError::WrongPin) => Err(VaultError::Authentication),
            Err(GuardError::KeyMissing) => Err(VaultError::Corrupt(GUARD_KEY_GONE)),
            Err(e) => Err(guard_message(&e)),
        }
    }

    fn drop_guard_key(&self, rec: Option<&PinRecord>) {
        if let (Some(guard), Some(rec)) = (self.guard.as_ref(), rec)
            && !rec.guard_key.is_empty()
        {
            guard.delete(&rec.guard_key);
        }
    }

    /// Where the vault's PIN record is kept.
    #[must_use]
    pub fn pin_storage(&self, vault_id: &str) -> PinStorage {
        if self.ephemeral_pins.contains_key(vault_id) {
            return PinStorage::Memory;
        }
        match self.load(vault_id).ok().and_then(|r| r.pin) {
            None => PinStorage::None,
            Some(p) if p.key.is_none() => PinStorage::None,
            Some(p) if p.guard_key.is_empty() => PinStorage::Software,
            Some(_) => PinStorage::Guarded,
        }
    }

    fn file(&self, vault_id: &str) -> Result<PathBuf> {
        if !is_safe_vault_id(vault_id) {
            return Err(VaultError::Invalid("invalid vault id".into()));
        }
        Ok(self.dir.join(format!("{vault_id}.unlock")))
    }

    fn load(&self, vault_id: &str) -> Result<DeviceRecord> {
        match fs::read(self.file(vault_id)?) {
            Ok(sealed) => {
                let plain = self.protector.unprotect(&sealed)?;
                let rec = DeviceRecord::decode(plain.as_slice())
                    .map_err(|_| VaultError::Corrupt("unlock record"))?;
                if rec.vault_id != vault_id {
                    return Err(VaultError::Corrupt("unlock record"));
                }
                Ok(rec)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DeviceRecord {
                vault_id: vault_id.to_owned(),
                ..DeviceRecord::default()
            }),
            Err(e) => Err(e.into()),
        }
    }

    /// Loads the vault's device record, or starts fresh when the file on disk is unreadable
    /// (sealed for another Windows user/device, or damaged). Status queries already report such
    /// records as disabled, so configuring or turning off a method replaces or removes the
    /// unreadable file instead of failing permanently. Genuine I/O errors still propagate.
    fn load_or_reset(&self, vault_id: &str) -> Result<DeviceRecord> {
        match self.load(vault_id) {
            Ok(rec) => Ok(rec),
            Err(VaultError::Corrupt(_)) => Ok(DeviceRecord {
                vault_id: vault_id.to_owned(),
                ..DeviceRecord::default()
            }),
            Err(e) => Err(e),
        }
    }

    fn store(&self, rec: &DeviceRecord) -> Result<()> {
        let path = self.file(&rec.vault_id)?;
        if rec.pin.is_none() && rec.hello.is_none() && rec.hardware.is_none() {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            };
        }
        fs::create_dir_all(&self.dir)?;
        let plain = Zeroizing::new(rec.encode_to_vec());
        let sealed = self.protector.protect(&plain)?;
        crate::session::write_atomic(&path, &sealed)
    }

    /// (PIN enabled, Hello enabled) for a vault.
    #[must_use]
    pub fn status(&self, vault_id: &str) -> (bool, bool) {
        let rec = self.load(vault_id).unwrap_or_default();
        (
            rec.pin.as_ref().is_some_and(|p| p.key.is_some())
                || self.ephemeral_pins.contains_key(vault_id),
            rec.hello
                .as_ref()
                .is_some_and(|h| h.key.is_some() && h.challenge.len() == 32),
        )
    }

    pub fn set_pin(
        &mut self,
        vault_id: &str,
        pin: &[u8],
        vault_key: &ProtectedKey<32>,
        persist: bool,
    ) -> Result<()> {
        if pin.len() < 4 {
            return Err(VaultError::Invalid(
                "the PIN needs at least 4 characters".into(),
            ));
        }
        let mut stored = self.load_or_reset(vault_id)?;
        // A saved PIN goes into the guard (TPM); a memory-only one doesn't need it.
        let rec = self.new_pin_record(vault_id, pin, vault_key, persist)?;
        if persist && self.guard.is_some() && rec.guard_key.is_empty() {
            return Err(VaultError::Invalid(NO_GUARD_FOR_SAVED_PIN.into()));
        }
        let old = stored.pin.take();
        if persist {
            stored.pin = Some(rec);
            if let Err(e) = self.store(&stored) {
                // Don't leave a TPM key behind for a record that was never saved.
                self.drop_guard_key(stored.pin.as_ref());
                return Err(e);
            }
            self.ephemeral_pins.remove(vault_id);
        } else {
            self.store(&stored)?;
            self.ephemeral_pins.insert(vault_id.to_owned(), rec);
        }
        self.drop_guard_key(old.as_ref());
        Ok(())
    }

    pub fn disable_pin(&mut self, vault_id: &str) -> Result<()> {
        let mut rec = self.load_or_reset(vault_id)?;
        let old = rec.pin.take();
        self.store(&rec)?;
        self.ephemeral_pins.remove(vault_id);
        self.drop_guard_key(old.as_ref());
        Ok(())
    }

    pub fn unlock_pin(&mut self, vault_id: &str, pin: &[u8]) -> Result<ProtectedKey<32>> {
        if let Some(rec) = self.ephemeral_pins.get(vault_id).cloned() {
            let result = self.open_pin(vault_id, pin, &rec);
            return match result {
                Ok(vk) => {
                    if let Some(r) = self.ephemeral_pins.get_mut(vault_id) {
                        r.failed_attempts = 0;
                    }
                    Ok(vk)
                }
                Err(VaultError::Authentication) => {
                    let disabled = self.ephemeral_pins.get_mut(vault_id).is_some_and(|r| {
                        r.failed_attempts += 1;
                        r.failed_attempts >= PIN_MAX_ATTEMPTS
                    });
                    if disabled {
                        self.ephemeral_pins.remove(vault_id);
                        return Err(VaultError::PinDisabled);
                    }
                    Err(VaultError::Authentication)
                }
                Err(e) => Err(e),
            };
        }

        let mut stored = self.load(vault_id)?;
        let rec = stored.pin.clone().ok_or(VaultError::NotFound)?;
        match self.open_pin(vault_id, pin, &rec) {
            Ok(vk) => {
                if rec.guard_key.is_empty() && self.guard.is_some() {
                    // A record from before the TPM guard: move it in now that we have the PIN.
                    let upgraded = if self.guard_failed {
                        None
                    } else {
                        Some(self.new_pin_record(vault_id, pin, &vk, true)?)
                    };
                    match upgraded {
                        Some(upgraded) if !upgraded.guard_key.is_empty() => {
                            stored.pin = Some(upgraded);
                            if self.store(&stored).is_err() {
                                self.drop_guard_key(stored.pin.as_ref());
                            }
                        }
                        // No usable TPM: a short PIN could be guessed from the file, so it stays
                        // only in memory from now on (the master password after a restart).
                        _ => {
                            let mut kept = rec.clone();
                            kept.failed_attempts = 0;
                            stored.pin = None;
                            self.store(&stored)?;
                            self.ephemeral_pins.insert(vault_id.to_owned(), kept);
                        }
                    }
                } else if rec.failed_attempts != 0 {
                    if let Some(p) = stored.pin.as_mut() {
                        p.failed_attempts = 0;
                    }
                    self.store(&stored)?;
                }
                Ok(vk)
            }
            Err(VaultError::Corrupt(GUARD_KEY_GONE)) => {
                // The TPM no longer has the key (it was cleared, or the key deleted): this PIN
                // can never work again.
                stored.pin = None;
                self.store(&stored)?;
                Err(VaultError::Invalid(
                    "PIN unlock was turned off because its key in this PC's security chip (TPM) \
                     is gone. Use your master password, then set the PIN again."
                        .into(),
                ))
            }
            Err(VaultError::Authentication) => {
                let attempts = rec.failed_attempts + 1;
                if attempts >= PIN_MAX_ATTEMPTS {
                    stored.pin = None;
                    self.store(&stored)?;
                    self.drop_guard_key(Some(&rec));
                    return Err(VaultError::PinDisabled);
                }
                if let Some(p) = stored.pin.as_mut() {
                    p.failed_attempts = attempts;
                }
                self.store(&stored)?;
                Err(VaultError::Authentication)
            }
            Err(e) => Err(e),
        }
    }

    /// A fresh challenge for enabling Hello; pass the signature to [`Self::enable_hello`].
    pub fn new_hello_challenge() -> Result<[u8; 32]> {
        Ok(random_array::<32>()?)
    }

    pub fn enable_hello(
        &mut self,
        vault_id: &str,
        challenge: &[u8; 32],
        signature: &[u8],
        vault_key: &ProtectedKey<32>,
    ) -> Result<()> {
        if signature.len() < 128 {
            return Err(VaultError::Invalid(
                "unexpected Windows Hello signature".into(),
            ));
        }
        let kek = hkdf_kek(signature, vault_id, b"pw0vault/v1/local/hello")?;
        let mut rec = self.load_or_reset(vault_id)?;
        rec.hello = Some(HelloRecord {
            challenge: challenge.to_vec(),
            key: Some(wrap(&kek, vault_key, vault_id.as_bytes())?),
        });
        self.store(&rec)
    }

    /// The challenge Hello must sign to unlock this vault, if Hello is enabled.
    pub fn hello_challenge(&self, vault_id: &str) -> Result<Option<[u8; 32]>> {
        let Some(hello) = self.load(vault_id)?.hello else {
            return Ok(None);
        };
        if hello.key.is_none() {
            return Err(VaultError::Corrupt("unlock record"));
        }
        let challenge = <[u8; 32]>::try_from(hello.challenge.as_slice())
            .map_err(|_| VaultError::Corrupt("unlock record"))?;
        Ok(Some(challenge))
    }

    pub fn unlock_hello(&self, vault_id: &str, signature: &[u8]) -> Result<ProtectedKey<32>> {
        let rec = self.load(vault_id)?.hello.ok_or(VaultError::NotFound)?;
        let kek = hkdf_kek(signature, vault_id, b"pw0vault/v1/local/hello")?;
        unwrap(
            &kek,
            rec.key
                .as_ref()
                .ok_or(VaultError::Corrupt("unlock record"))?,
            vault_id.as_bytes(),
        )
    }

    pub fn disable_hello(&mut self, vault_id: &str) -> Result<()> {
        let mut rec = self.load_or_reset(vault_id)?;
        rec.hello = None;
        self.store(&rec)
    }

    /// Whether a hardware key unlocks this vault on this device.
    #[must_use]
    pub fn hardware_enabled(&self, vault_id: &str) -> bool {
        self.hardware_challenge(vault_id).ok().flatten().is_some()
    }

    /// Turns on unlocking with a hardware key. `response` is the key's answer to
    /// `challenge.challenge` (HMAC-SHA1 or PRF output).
    pub fn enable_hardware(
        &mut self,
        vault_id: &str,
        challenge: HardwareChallenge,
        response: &[u8],
        vault_key: &ProtectedKey<32>,
    ) -> Result<()> {
        if response.len() < 20 || !is_valid_hardware_challenge(&challenge) {
            return Err(VaultError::Invalid(
                "unexpected answer from the hardware key".into(),
            ));
        }
        let kek = hkdf_kek(response, vault_id, b"pw0vault/v1/local/hardware")?;
        let mut rec = self.load_or_reset(vault_id)?;
        rec.hardware = Some(HardwareRecord {
            challenge: Some(challenge),
            key: Some(wrap(&kek, vault_key, vault_id.as_bytes())?),
        });
        self.store(&rec)
    }

    /// What the hardware key must answer to unlock this vault, if enabled.
    pub fn hardware_challenge(&self, vault_id: &str) -> Result<Option<HardwareChallenge>> {
        let Some(hw) = self.load(vault_id)?.hardware else {
            return Ok(None);
        };
        let Some(ch) = hw.challenge else {
            return Err(VaultError::Corrupt("hardware key record"));
        };
        if hw.key.is_none() || !is_valid_hardware_challenge(&ch) {
            return Err(VaultError::Corrupt("hardware key record"));
        }
        Ok(Some(ch))
    }

    pub fn unlock_hardware(&self, vault_id: &str, response: &[u8]) -> Result<ProtectedKey<32>> {
        let rec = self.load(vault_id)?.hardware.ok_or(VaultError::NotFound)?;
        let kek = hkdf_kek(response, vault_id, b"pw0vault/v1/local/hardware")?;
        unwrap(
            &kek,
            rec.key
                .as_ref()
                .ok_or(VaultError::Corrupt("hardware key record"))?,
            vault_id.as_bytes(),
        )
    }

    pub fn disable_hardware(&mut self, vault_id: &str) -> Result<()> {
        let mut rec = self.load_or_reset(vault_id)?;
        rec.hardware = None;
        self.store(&rec)
    }

    /// Forget everything for a vault (e.g. after its password changed on another device).
    pub fn forget(&mut self, vault_id: &str) -> Result<()> {
        let _ = self.file(vault_id)?;
        let old = self.load(vault_id).ok().and_then(|r| r.pin);
        self.store(&DeviceRecord {
            vault_id: vault_id.to_owned(),
            ..DeviceRecord::default()
        })?;
        self.ephemeral_pins.remove(vault_id);
        self.drop_guard_key(old.as_ref());
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct IdentityProtector;

    impl DeviceProtector for IdentityProtector {
        fn protect(&self, data: &[u8]) -> Result<Vec<u8>> {
            Ok(data.to_vec())
        }
        fn unprotect(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            Ok(Zeroizing::new(data.to_vec()))
        }
    }

    struct RecordingGuard {
        secrets: Mutex<HashMap<String, Vec<u8>>>,
        deleted: Arc<Mutex<Vec<String>>>,
    }

    impl PinGuard for RecordingGuard {
        fn seal(
            &self,
            name: &str,
            _: &[u8; 32],
            secret: &[u8; 32],
        ) -> std::result::Result<Vec<u8>, GuardError> {
            self.secrets
                .lock()
                .unwrap()
                .insert(name.to_owned(), secret.to_vec());
            Ok(b"sealed".to_vec())
        }
        fn unseal(
            &self,
            name: &str,
            _: &[u8; 32],
            _: &[u8],
        ) -> std::result::Result<Zeroizing<Vec<u8>>, GuardError> {
            self.secrets
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .map(Zeroizing::new)
                .ok_or(GuardError::KeyMissing)
        }
        fn delete(&self, name: &str) {
            self.secrets.lock().unwrap().remove(name);
            self.deleted.lock().unwrap().push(name.to_owned());
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "p0-local-unlock-{name}-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn method_specific_corruption_resets_only_that_method() {
        let dir = temp_dir("partial");
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let mut store = LocalUnlockStore::new(dir.clone(), Box::new(IdentityProtector))
            .with_pin_guard(Box::new(RecordingGuard {
                secrets: Mutex::new(HashMap::new()),
                deleted: Arc::clone(&deleted),
            }));
        let id = "vault-1";
        let key = ProtectedKey::<32>::from_slice(&[9u8; 32]);
        let hello_ch = LocalUnlockStore::new_hello_challenge().unwrap();
        let hello_sig = vec![0x42u8; 256];

        // Valid Hello + malformed hardware (unsupported kind) -> disabling hardware preserves Hello.
        store.enable_hello(id, &hello_ch, &hello_sig, &key).unwrap();
        let mut rec = store.load(id).unwrap();
        rec.hardware = Some(HardwareRecord {
            challenge: Some(HardwareChallenge {
                kind: 99,
                challenge: vec![1u8; 32],
                ..HardwareChallenge::default()
            }),
            key: Some(WrappedKey {
                nonce: vec![0u8; 12],
                wrapped: vec![0u8; 48],
            }),
        });
        store.store(&rec).unwrap();
        assert!(!store.hardware_enabled(id));
        assert!(matches!(
            store.hardware_challenge(id),
            Err(VaultError::Corrupt("hardware key record"))
        ));
        store.disable_hardware(id).unwrap();
        assert_eq!(store.status(id), (false, true));
        assert!(store.unlock_hello(id, &hello_sig).is_ok());

        // Valid Hello + malformed PIN with TPM guard key -> disabling PIN deletes the guard key
        // and preserves Hello.
        let mut rec = store.load(id).unwrap();
        rec.pin = Some(PinRecord {
            salt: vec![1u8; 16],
            memory_kib: 0, // invalid KDF params
            iterations: 0,
            parallelism: 0,
            key: Some(WrappedKey {
                nonce: vec![0u8; 12],
                wrapped: vec![0u8; 48],
            }),
            failed_attempts: 0,
            guard_key: "Passw0rd PIN deadbeef".into(),
            guard_sealed: b"sealed".to_vec(),
        });
        store.store(&rec).unwrap();
        assert!(matches!(
            store.unlock_pin(id, b"1234"),
            Err(VaultError::Corrupt("PIN record"))
        ));
        store.disable_pin(id).unwrap();
        assert_eq!(*deleted.lock().unwrap(), vec!["Passw0rd PIN deadbeef"]);
        assert_eq!(store.status(id), (false, true));
        assert!(store.unlock_hello(id, &hello_sig).is_ok());

        // Valid PIN + malformed Hello (short challenge) -> disabling Hello preserves PIN.
        store.set_pin(id, b"2468", &key, true).unwrap();
        let mut rec = store.load(id).unwrap();
        rec.hello = Some(HelloRecord {
            challenge: vec![0u8; 4],
            key: Some(WrappedKey {
                nonce: vec![0u8; 12],
                wrapped: vec![0u8; 48],
            }),
        });
        store.store(&rec).unwrap();
        assert_eq!(store.status(id), (true, false));
        assert!(matches!(
            store.hello_challenge(id),
            Err(VaultError::Corrupt("unlock record"))
        ));
        store.disable_hello(id).unwrap();
        assert_eq!(store.status(id), (true, false));
        assert!(store.unlock_pin(id, b"2468").is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_hardware_variants_are_rejected_as_corrupt() {
        let dir = temp_dir("bad-hw");
        let store = LocalUnlockStore::new(dir.clone(), Box::new(IdentityProtector));
        let id = "vault-hw";
        let valid_key = Some(WrappedKey {
            nonce: vec![0u8; 12],
            wrapped: vec![0u8; 48],
        });
        let cases = [
            // Missing challenge
            HardwareRecord {
                challenge: None,
                key: valid_key.clone(),
            },
            // Missing wrapped key
            HardwareRecord {
                challenge: Some(HardwareChallenge {
                    kind: HARDWARE_YUBIKEY,
                    challenge: vec![1u8; 32],
                    yubikey_slot: 1,
                    ..HardwareChallenge::default()
                }),
                key: None,
            },
            // Unsupported kind
            HardwareRecord {
                challenge: Some(HardwareChallenge {
                    kind: 42,
                    challenge: vec![1u8; 32],
                    ..HardwareChallenge::default()
                }),
                key: valid_key.clone(),
            },
            // Bad YubiKey slot
            HardwareRecord {
                challenge: Some(HardwareChallenge {
                    kind: HARDWARE_YUBIKEY,
                    challenge: vec![1u8; 32],
                    yubikey_slot: 0,
                    ..HardwareChallenge::default()
                }),
                key: valid_key.clone(),
            },
            // Empty FIDO2 credential ID
            HardwareRecord {
                challenge: Some(HardwareChallenge {
                    kind: HARDWARE_FIDO2,
                    challenge: vec![1u8; 32],
                    credential_id: Vec::new(),
                    ..HardwareChallenge::default()
                }),
                key: valid_key.clone(),
            },
            // Wrong challenge length
            HardwareRecord {
                challenge: Some(HardwareChallenge {
                    kind: HARDWARE_FIDO2,
                    challenge: vec![1u8; 16],
                    credential_id: vec![2u8; 16],
                    ..HardwareChallenge::default()
                }),
                key: valid_key,
            },
        ];

        for hw in cases {
            store
                .store(&DeviceRecord {
                    vault_id: id.to_owned(),
                    hardware: Some(hw),
                    ..DeviceRecord::default()
                })
                .unwrap();
            assert!(!store.hardware_enabled(id));
            assert!(matches!(
                store.hardware_challenge(id),
                Err(VaultError::Corrupt("hardware key record"))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
