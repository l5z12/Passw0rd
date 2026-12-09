//! Bitwarden master-key derivation (see the Bitwarden security whitepaper).
//!
//! * master key = PBKDF2-SHA256(password, salt = email, n, 32) or
//!   Argon2id(password, salt = SHA-256(email), m MiB, t, p, 32)
//! * server (authorization) hash = PBKDF2-SHA256(master key, salt = password, 1)
//! * local (offline unlock) hash = PBKDF2-SHA256(master key, salt = password, 2)
//! * stretched master key = HKDF-Expand(master key, "enc" | "mac") → AES-CBC-HMAC key that
//!   decrypts the protected user key.

use passw0rd_secmem::ProtectedKey;

use crate::kdf::{self, Argon2Params};
use crate::symmetric::SymmetricKey;
use crate::{CryptoError, Result, b64, sha256};

/// KDF configuration of a Bitwarden account (from prelogin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        memory_mib: u32,
        iterations: u32,
        parallelism: u32,
    },
}

impl Kdf {
    /// Bounds accepted from a server. PBKDF2 accounts below Bitwarden's current default (600k) still
    /// exist and must remain usable; the UI warns about them.
    pub const PBKDF2_MIN: u32 = 5_000;
    pub const PBKDF2_MAX: u32 = 2_000_000;
    pub const PBKDF2_RECOMMENDED: u32 = 600_000;

    pub fn validate(&self) -> Result<()> {
        match *self {
            Self::Pbkdf2 { iterations } => {
                if (Self::PBKDF2_MIN..=Self::PBKDF2_MAX).contains(&iterations) {
                    Ok(())
                } else {
                    Err(CryptoError::KdfParams("pbkdf2 iterations"))
                }
            }
            Self::Argon2id {
                memory_mib,
                iterations,
                parallelism,
            } => {
                if !(16..=1024).contains(&memory_mib) {
                    return Err(CryptoError::KdfParams("argon2 memory"));
                }
                Argon2Params::new(memory_mib * 1024, iterations, parallelism).map(|_| ())
            }
        }
    }
}

/// Bitwarden salts with the trimmed, lowercased e-mail address.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

pub fn derive_master_key(password: &[u8], email: &str, kdf: &Kdf) -> Result<ProtectedKey<32>> {
    derive_key_with_salt(password, &normalize_email(email), kdf)
}

/// Bitwarden's password-based key with `salt` used as given (password-protected exports and
/// PIN keys salt with a random base64 string, which must not be lower-cased).
pub fn derive_key_with_salt(password: &[u8], salt: &str, kdf: &Kdf) -> Result<ProtectedKey<32>> {
    kdf.validate()?;
    let email = salt;
    let mut err = None;
    let key = ProtectedKey::from_fn(|out| {
        let r = match *kdf {
            Kdf::Pbkdf2 { iterations } => {
                kdf::pbkdf2_sha256(password, email.as_bytes(), iterations, out)
            }
            Kdf::Argon2id {
                memory_mib,
                iterations,
                parallelism,
            } => Argon2Params::new(memory_mib * 1024, iterations, parallelism)
                .and_then(|p| kdf::argon2id(password, &sha256(email.as_bytes()), p, out)),
        };
        err = r.err();
    });
    match err {
        Some(e) => Err(e),
        None => Ok(key),
    }
}

/// Purpose of a master-password hash (the PBKDF2 iteration count over the master key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashPurpose {
    /// Sent to the server when logging in.
    ServerAuthorization = 1,
    /// Kept locally to verify the password while offline.
    LocalAuthorization = 2,
}

pub fn master_password_hash(
    master_key: &ProtectedKey<32>,
    password: &[u8],
    purpose: HashPurpose,
) -> Result<String> {
    let mut out = [0u8; 32];
    master_key.expose(|k| kdf::pbkdf2_sha256(k, password, purpose as u32, &mut out))?;
    let s = b64::encode(&out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(s)
}

/// HKDF-Expand the master key into the AES-CBC-HMAC key that protects the user key.
pub fn stretch_master_key(master_key: &ProtectedKey<32>) -> Result<SymmetricKey> {
    let mut err = None;
    let mut part = |info: &'static [u8]| {
        ProtectedKey::<32>::from_fn(|out| {
            if let Err(e) = master_key.expose(|k| kdf::hkdf_expand_sha256(k, info, out)) {
                err = Some(e);
            }
        })
    };
    let enc = part(b"enc");
    let mac = part(b"mac");
    match err {
        Some(e) => Err(e),
        None => Ok(SymmetricKey::from_parts(enc, Some(mac))),
    }
}
