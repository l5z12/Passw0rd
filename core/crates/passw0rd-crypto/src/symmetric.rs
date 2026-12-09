//! AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC) symmetric keys, as used by Bitwarden EncStrings.

use aws_lc_rs::cipher::{
    AES_256, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;
use passw0rd_secmem::ProtectedKey;
use zeroize::Zeroizing;

use crate::encstring::EncString;
use crate::{CryptoError, Result, random_array};

/// A 256-bit AES key with an optional 256-bit HMAC key.
///
/// Keys with a MAC key only accept authenticated (type 2) EncStrings; keys without one only accept
/// legacy type 0. This rule prevents MAC-stripping downgrades.
#[derive(Debug)]
pub struct SymmetricKey {
    enc: ProtectedKey<32>,
    mac: Option<ProtectedKey<32>>,
}

impl SymmetricKey {
    /// From raw bytes: 32 bytes (enc only, legacy) or 64 bytes (enc || mac).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            32 => Ok(Self {
                enc: ProtectedKey::from_fn(|k| k.copy_from_slice(bytes)),
                mac: None,
            }),
            64 => Ok(Self {
                enc: ProtectedKey::from_fn(|k| k.copy_from_slice(&bytes[..32])),
                mac: Some(ProtectedKey::from_fn(|k| k.copy_from_slice(&bytes[32..]))),
            }),
            _ => Err(CryptoError::InvalidKey),
        }
    }

    #[must_use]
    pub fn from_parts(enc: ProtectedKey<32>, mac: Option<ProtectedKey<32>>) -> Self {
        Self { enc, mac }
    }

    /// A fresh random 64-byte key.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new(random_array::<64>()?);
        let key = Self::from_bytes(&bytes[..]);
        zeroize::Zeroize::zeroize(&mut *bytes);
        key
    }

    /// Raw bytes (enc || mac), e.g. to wrap this key under another key.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(64));
        self.enc.expose(|k| out.extend_from_slice(k));
        if let Some(mac) = &self.mac {
            mac.expose(|k| out.extend_from_slice(k));
        }
        out
    }

    #[must_use]
    pub fn has_mac(&self) -> bool {
        self.mac.is_some()
    }

    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            enc: self.enc.duplicate(),
            mac: self.mac.as_ref().map(ProtectedKey::duplicate),
        }
    }

    /// Encrypts with a random IV into a type-2 EncString. Requires a MAC key.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncString> {
        self.encrypt_with_iv(plaintext, random_array::<16>()?)
    }

    pub(crate) fn encrypt_with_iv(&self, plaintext: &[u8], iv: [u8; 16]) -> Result<EncString> {
        let mac_key = self.mac.as_ref().ok_or(CryptoError::Unsupported(
            "unauthenticated encryption (key has no MAC key)",
        ))?;
        let mut data = plaintext.to_vec();
        self.enc.expose(|k| {
            let key = UnboundCipherKey::new(&AES_256, k)
                .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
                .map_err(|_| CryptoError::InvalidKey)?;
            key.less_safe_encrypt(&mut data, EncryptionContext::Iv128(FixedLength::from(iv)))
                .map(|_| ())
                .map_err(|_| CryptoError::InvalidKey)
        })?;
        let mac = mac_key.expose(|k| {
            let tag = hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, k),
                &[&iv[..], &data].concat(),
            );
            let mut out = [0u8; 32];
            out.copy_from_slice(tag.as_ref());
            out
        });
        Ok(EncString::AesCbc256HmacSha256 { iv, data, mac })
    }

    /// Decrypts a type 0 or type 2 EncString (see the downgrade rule on the type).
    pub fn decrypt(&self, enc: &EncString) -> Result<Zeroizing<Vec<u8>>> {
        match (enc, &self.mac) {
            (EncString::AesCbc256HmacSha256 { iv, data, mac }, Some(mac_key)) => {
                let ok = mac_key.expose(|k| {
                    hmac::verify(
                        &hmac::Key::new(hmac::HMAC_SHA256, k),
                        &[&iv[..], data].concat(),
                        mac,
                    )
                    .is_ok()
                });
                if !ok {
                    return Err(CryptoError::Decrypt);
                }
                self.cbc_decrypt(iv, data)
            }
            (EncString::AesCbc256 { iv, data }, None) => self.cbc_decrypt(iv, data),
            _ => Err(CryptoError::Decrypt),
        }
    }

    /// Encrypts a binary blob in Bitwarden's buffer layout (attachments, Send files):
    /// `0x02 || iv (16) || mac (32) || ciphertext`.
    pub fn encrypt_buffer(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        match self.encrypt(plaintext)? {
            EncString::AesCbc256HmacSha256 { iv, data, mac } => {
                let mut out = Vec::with_capacity(1 + iv.len() + mac.len() + data.len());
                out.push(2);
                out.extend_from_slice(&iv);
                out.extend_from_slice(&mac);
                out.extend_from_slice(&data);
                Ok(out)
            }
            _ => Err(CryptoError::InvalidKey),
        }
    }

    /// Decrypts a buffer produced by [`Self::encrypt_buffer`] (or a legacy type 0 buffer,
    /// `0x00 || iv || ciphertext`, with a MAC-less key).
    pub fn decrypt_buffer(&self, buf: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let block_aligned = |d: &[u8]| !d.is_empty() && d.len().is_multiple_of(16);
        let enc = match buf.split_first() {
            Some((2, rest)) if rest.len() > 48 && block_aligned(&rest[48..]) => {
                let mut iv = [0u8; 16];
                let mut mac = [0u8; 32];
                iv.copy_from_slice(&rest[..16]);
                mac.copy_from_slice(&rest[16..48]);
                EncString::AesCbc256HmacSha256 {
                    iv,
                    data: rest[48..].to_vec(),
                    mac,
                }
            }
            Some((0, rest)) if rest.len() > 16 && block_aligned(&rest[16..]) => {
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&rest[..16]);
                EncString::AesCbc256 {
                    iv,
                    data: rest[16..].to_vec(),
                }
            }
            _ => return Err(CryptoError::InvalidEncString),
        };
        self.decrypt(&enc)
    }

    fn cbc_decrypt(&self, iv: &[u8; 16], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(data.to_vec());
        let len = self.enc.expose(|k| {
            let key = UnboundCipherKey::new(&AES_256, k)
                .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
                .map_err(|_| CryptoError::InvalidKey)?;
            key.decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(*iv)))
                .map(|p| p.len())
                .map_err(|_| CryptoError::Decrypt)
        })?;
        buf.truncate(len);
        Ok(buf)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn buffer_round_trip_and_tamper() {
        let key = SymmetricKey::generate().expect("key");
        let blob = key.encrypt_buffer(b"attachment contents").expect("encrypt");
        assert_eq!(blob[0], 2);
        assert_eq!(
            &key.decrypt_buffer(&blob).expect("decrypt")[..],
            b"attachment contents"
        );
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(key.decrypt_buffer(&bad), Err(CryptoError::Decrypt));
        assert_eq!(
            key.decrypt_buffer(&blob[..40]),
            Err(CryptoError::InvalidEncString)
        );
        // A MAC-stripped (type 0) buffer is refused by a key that has a MAC key.
        let mut stripped = vec![0u8];
        stripped.extend_from_slice(&blob[1..17]);
        stripped.extend_from_slice(&blob[49..]);
        assert_eq!(key.decrypt_buffer(&stripped), Err(CryptoError::Decrypt));
    }
}
