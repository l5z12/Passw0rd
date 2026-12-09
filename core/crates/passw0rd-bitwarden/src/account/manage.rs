//! Account settings the web vault offers that a desktop session may change: the master password,
//! the KDF, signing out every session (security stamp) and deleting the account. Each needs the
//! current master password; the KDFs run without the account lock.
//!
//! After a password or KDF change, or a security stamp reset, the server ends every session; the
//! caller logs out and the user logs in again (as the web vault does).

use passw0rd_crypto::ProtectedKey;
use passw0rd_crypto::bitwarden::{
    HashPurpose, Kdf, derive_master_key, master_password_hash, stretch_master_key,
};
use reqwest::Method;
use serde_json::json;

use super::{Account, Handle, note_failure};
use crate::{BwError, Result};

/// What a request needs from the account: who, its KDF, and a check of the current password.
struct Current {
    salt: String,
    kdf: Kdf,
    api: std::sync::Arc<crate::api::Api>,
}

fn current<H: Handle>(h: &H) -> Result<Current> {
    h.with(|a| {
        if !a.is_unlocked() {
            return Err(BwError::Locked);
        }
        let (kdf, salt) = a.kdf();
        Ok(Current {
            salt,
            kdf,
            api: a.api(),
        })
    })
}

/// The server hash of the current password, after checking it unlocks the user key.
fn current_hash<H: Handle>(
    h: &H,
    c: &Current,
    password: &[u8],
) -> Result<(ProtectedKey<32>, String)> {
    let master_key = derive_master_key(password, &c.salt, &c.kdf)?;
    h.with(|a| a.verify_master_key(&master_key))?;
    let hash = master_password_hash(&master_key, password, HashPurpose::ServerAuthorization)?;
    Ok((master_key, hash))
}

impl Account {
    /// The user key encrypted with a new master key (the `key` of password / KDF changes).
    fn wrap_user_key(&self, master_key: &ProtectedKey<32>) -> Result<String> {
        let stretched = stretch_master_key(master_key)?;
        let raw = self.keys()?.user_key.to_bytes();
        Ok(stretched.encrypt(&raw)?.to_string())
    }
}

/// The ranges the web vault offers for new KDF settings (older, weaker accounts still log in).
pub const PBKDF2_ITERATIONS: std::ops::RangeInclusive<u32> = 600_000..=2_000_000;
pub const ARGON2_MEMORY_MIB: std::ops::RangeInclusive<u32> = 16..=1024;
pub const ARGON2_ITERATIONS: std::ops::RangeInclusive<u32> = 2..=10;
pub const ARGON2_PARALLELISM: std::ops::RangeInclusive<u32> = 1..=16;

fn check_new_kdf(kdf: &Kdf) -> Result<()> {
    let ok = match *kdf {
        Kdf::Pbkdf2 { iterations } => PBKDF2_ITERATIONS.contains(&iterations),
        Kdf::Argon2id {
            memory_mib,
            iterations,
            parallelism,
        } => {
            ARGON2_MEMORY_MIB.contains(&memory_mib)
                && ARGON2_ITERATIONS.contains(&iterations)
                && ARGON2_PARALLELISM.contains(&parallelism)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(BwError::Invalid(
            "use PBKDF2 with 600,000 to 2,000,000 iterations, or Argon2id with 16 to 1024 MiB, \
             2 to 10 iterations and parallelism 1 to 16"
                .into(),
        ))
    }
}

/// Changes the master password (and optionally the KDF in the same step).
pub async fn change_master_password<H: Handle>(
    h: &H,
    current_password: &[u8],
    new_password: &[u8],
    hint: &str,
    new_kdf: Option<Kdf>,
) -> Result<()> {
    if new_password.len() < 12 {
        return Err(BwError::Invalid("use at least 12 characters".into()));
    }
    let c = current(h)?;
    let (_, old_hash) = current_hash(h, &c, current_password)?;
    if let Some(k) = new_kdf {
        check_new_kdf(&k)?;
    }
    let kdf = new_kdf.unwrap_or(c.kdf);
    kdf.validate()?;
    let new_key = derive_master_key(new_password, &c.salt, &kdf)?;
    let new_hash = master_password_hash(&new_key, new_password, HashPurpose::ServerAuthorization)?;
    let wrapped = h.with(|a| a.wrap_user_key(&new_key))?;
    let body = if new_kdf.is_some() {
        let (kind, iterations, memory, parallelism) = match kdf {
            Kdf::Pbkdf2 { iterations } => (0, iterations, None, None),
            Kdf::Argon2id {
                memory_mib,
                iterations,
                parallelism,
            } => (1, iterations, Some(memory_mib), Some(parallelism)),
        };
        // Current servers read authenticationData / unlockData; older ones the flat fields.
        let settings = json!({
            "kdfType": kind,
            "iterations": iterations,
            "memory": memory,
            "parallelism": parallelism,
        });
        json!({
            "authenticationData": {
                "salt": c.salt,
                "kdf": settings,
                "masterPasswordAuthenticationHash": new_hash,
            },
            "unlockData": {
                "salt": c.salt,
                "kdf": settings,
                "masterKeyWrappedUserKey": wrapped,
            },
            "masterPasswordHash": old_hash,
            "kdf": kind,
            "kdfIterations": iterations,
            "kdfMemory": memory,
            "kdfParallelism": parallelism,
            "newMasterPasswordHash": new_hash,
            "key": wrapped,
        })
    } else {
        json!({
            "masterPasswordHash": old_hash,
            "newMasterPasswordHash": new_hash,
            "masterPasswordHint": if hint.trim().is_empty() { serde_json::Value::Null } else { json!(hint.trim()) },
            "key": wrapped,
        })
    };
    let path = if new_kdf.is_some() {
        "/accounts/kdf"
    } else {
        "/accounts/password"
    };
    note_failure(h, c.api.api(Method::POST, path, Some(&body)).await)?;
    Ok(())
}

/// Ends every session of the account, this one included.
pub async fn deauthorize_sessions<H: Handle>(h: &H, password: &[u8]) -> Result<()> {
    let c = current(h)?;
    let (_, hash) = current_hash(h, &c, password)?;
    note_failure(
        h,
        c.api
            .api(
                Method::POST,
                "/accounts/security-stamp",
                Some(&json!({ "masterPasswordHash": hash })),
            )
            .await,
    )?;
    Ok(())
}

/// Deletes the account and everything in it on the server.
pub async fn delete_account<H: Handle>(h: &H, password: &[u8]) -> Result<()> {
    let c = current(h)?;
    let (_, hash) = current_hash(h, &c, password)?;
    note_failure(
        h,
        c.api
            .api(
                Method::DELETE,
                "/accounts",
                Some(&json!({ "masterPasswordHash": hash })),
            )
            .await,
    )?;
    Ok(())
}
