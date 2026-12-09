//! The account key hierarchy (Bitwarden security whitepaper):
//!
//! master key (from the master password) → user key (AES-256-CBC-HMAC, 64 bytes) → RSA private
//! key → organization keys (RSA-OAEP wrapped) → optional per-cipher keys.

use std::collections::HashMap;

use passw0rd_crypto::ProtectedKey;
use passw0rd_crypto::bitwarden::stretch_master_key;
use passw0rd_crypto::encstring::EncString;
use passw0rd_crypto::rsa::RsaPrivateKey;
use passw0rd_crypto::symmetric::SymmetricKey;

use crate::{BwError, Result};

pub fn enc(s: &str) -> Result<EncString> {
    s.parse::<EncString>()
        .map_err(|_| BwError::Protocol("malformed encrypted value".into()))
}

/// Bitwarden's newer "v2" accounts wrap a COSE key (CBOR) instead of 64 raw bytes.
fn looks_like_cose(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|b| b >> 5 == 5) // CBOR major type 5 (map)
}

pub(crate) fn symmetric_from(bytes: &[u8]) -> Result<SymmetricKey> {
    if bytes.len() != 64 {
        if looks_like_cose(bytes) {
            return Err(BwError::Unsupported(
                "this account uses Bitwarden's newer (v2) encryption, which Passw0rd does not \
                 support yet"
                    .into(),
            ));
        }
        return Err(BwError::Protocol("unexpected key length".into()));
    }
    Ok(SymmetricKey::from_bytes(bytes)?)
}

/// Decrypts the protected user key with the master key. A wrong master password fails the MAC
/// check and yields [`BwError::WrongPassword`].
pub fn unlock_user_key(master_key: &ProtectedKey<32>, protected: &str) -> Result<SymmetricKey> {
    let enc = enc(protected)?;
    let plain = match &enc {
        // Very old accounts: the user key is encrypted directly with the (MAC-less) master key.
        EncString::AesCbc256 { .. } => {
            let key = master_key.expose(|k| SymmetricKey::from_bytes(k))?;
            key.decrypt(&enc)
        }
        EncString::AesCbc256HmacSha256 { .. } => stretch_master_key(master_key)?.decrypt(&enc),
        _ => return Err(BwError::Protocol("unexpected user key encryption".into())),
    }
    .map_err(|_| BwError::WrongPassword)?;
    symmetric_from(&plain)
}

/// Decrypts a symmetric key (cipher key, attachment key, Send key) wrapped with `wrapping`.
pub fn unwrap_symmetric(wrapping: &SymmetricKey, protected: &str) -> Result<SymmetricKey> {
    let plain = wrapping
        .decrypt(&enc(protected)?)
        .map_err(|_| BwError::Protocol("a key could not be decrypted".into()))?;
    symmetric_from(&plain)
}

pub fn wrap_symmetric(wrapping: &SymmetricKey, key: &SymmetricKey) -> Result<String> {
    Ok(wrapping.encrypt(&key.to_bytes())?.to_string())
}

pub fn decrypt_private_key(user_key: &SymmetricKey, protected: &str) -> Result<RsaPrivateKey> {
    let der = user_key.decrypt(&enc(protected)?).map_err(|_| {
        BwError::Protocol("the account's private key could not be decrypted".into())
    })?;
    Ok(RsaPrivateKey::from_pkcs8(&der)?)
}

/// Decrypts an organization key (RSA-OAEP with the user's private key).
pub fn decrypt_org_key(private_key: &RsaPrivateKey, protected: &str) -> Result<SymmetricKey> {
    let plain = private_key
        .decrypt(&enc(protected)?)
        .map_err(|_| BwError::Protocol("an organization key could not be decrypted".into()))?;
    symmetric_from(&plain)
}

/// Keys of an unlocked account.
pub struct AccountKeys {
    pub user_key: SymmetricKey,
    pub private_key: Option<RsaPrivateKey>,
    /// Organization id → organization key.
    pub org_keys: HashMap<String, SymmetricKey>,
}

impl std::fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountKeys")
            .field("orgs", &self.org_keys.len())
            .finish_non_exhaustive()
    }
}

impl AccountKeys {
    /// The key that protects data owned by `organization_id` (empty = the user's own vault).
    pub fn owner_key(&self, organization_id: &str) -> Result<&SymmetricKey> {
        if organization_id.is_empty() {
            Ok(&self.user_key)
        } else {
            self.org_keys.get(organization_id).ok_or_else(|| {
                BwError::Protocol("the key of an organization is not available".into())
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use passw0rd_crypto::bitwarden::{Kdf, derive_master_key};

    #[test]
    fn user_key_round_trip_and_wrong_password() {
        let kdf = Kdf::Pbkdf2 { iterations: 5000 };
        let mk = derive_master_key(b"correct horse", "user@example.com", &kdf).unwrap();
        let user_key = SymmetricKey::generate().unwrap();
        let protected = stretch_master_key(&mk)
            .unwrap()
            .encrypt(&user_key.to_bytes())
            .unwrap()
            .to_string();
        let unlocked = unlock_user_key(&mk, &protected).unwrap();
        assert_eq!(&unlocked.to_bytes()[..], &user_key.to_bytes()[..]);

        let wrong = derive_master_key(b"wrong", "user@example.com", &kdf).unwrap();
        assert!(matches!(
            unlock_user_key(&wrong, &protected),
            Err(BwError::WrongPassword)
        ));
    }
}
