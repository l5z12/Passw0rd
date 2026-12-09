//! ChaCha20-Poly1305 (RFC 8439) with 96-bit nonces. Callers are responsible for nonce uniqueness
//! per key; the vault format derives a fresh subkey per save and uses counters.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use passw0rd_secmem::ProtectedKey;
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

fn key(k: &[u8; KEY_LEN]) -> Result<LessSafeKey> {
    UnboundKey::new(&CHACHA20_POLY1305, k)
        .map(LessSafeKey::new)
        .map_err(|_| CryptoError::InvalidKey)
}

/// Encrypts `plaintext`; returns `ciphertext || tag`.
pub fn seal(
    k: &ProtectedKey<KEY_LEN>,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
    buf.extend_from_slice(plaintext);
    k.expose(|raw| {
        key(raw)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| CryptoError::InvalidKey)
    })?;
    Ok(buf)
}

/// Decrypts `ciphertext || tag`; any tampering yields [`CryptoError::Decrypt`].
pub fn open(
    k: &ProtectedKey<KEY_LEN>,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < TAG_LEN {
        return Err(CryptoError::Decrypt);
    }
    let mut buf = Zeroizing::new(sealed.to_vec());
    let len = k.expose(|raw| {
        key(raw)?
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut buf,
            )
            .map(|p| p.len())
            .map_err(|_| CryptoError::Decrypt)
    })?;
    buf.truncate(len);
    Ok(buf)
}
