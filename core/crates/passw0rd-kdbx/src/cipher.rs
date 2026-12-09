//! Payload ciphers (AES-256-CBC, Twofish-CBC, ChaCha20) and the inner stream that hides
//! protected values (Salsa20 in KDBX 3.1, ChaCha20 in KDBX 4).

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use passw0rd_crypto::Zeroizing;
use passw0rd_crypto::raw::{aes256_cbc_decrypt, aes256_cbc_encrypt, sha256_parts, sha512_parts};
use salsa20::Salsa20;
use twofish::Twofish;

use crate::{Result, VaultError, corrupt};

pub const AES256: [u8; 16] = 0x31c1f2e6_bf71_4350_be58_05216afc5aff_u128.to_be_bytes();
pub const TWOFISH: [u8; 16] = 0xad68f29f_576f_4bb9_a36a_d47af965346c_u128.to_be_bytes();
pub const CHACHA20: [u8; 16] = 0xd6038a2b_8b6f_4cb5_a524_339a31dbb59a_u128.to_be_bytes();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Aes256,
    Twofish,
    ChaCha20,
}

impl Cipher {
    pub fn from_uuid(id: &[u8]) -> Result<Self> {
        if id == AES256 {
            Ok(Self::Aes256)
        } else if id == TWOFISH {
            Ok(Self::Twofish)
        } else if id == CHACHA20 {
            Ok(Self::ChaCha20)
        } else {
            Err(VaultError::Unsupported("this database cipher"))
        }
    }

    #[must_use]
    pub fn uuid(self) -> [u8; 16] {
        match self {
            Self::Aes256 => AES256,
            Self::Twofish => TWOFISH,
            Self::ChaCha20 => CHACHA20,
        }
    }

    #[must_use]
    pub fn iv_len(self) -> usize {
        match self {
            Self::Aes256 | Self::Twofish => 16,
            Self::ChaCha20 => 12,
        }
    }

    /// Decrypts the payload. A padding failure is [`VaultError::Authentication`] (in KDBX 3.1 it
    /// is how a wrong key usually shows).
    pub fn decrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if iv.len() != self.iv_len() {
            return Err(corrupt("encryption IV"));
        }
        match self {
            Self::Aes256 => {
                let iv: [u8; 16] = iv.try_into().map_err(|_| corrupt("encryption IV"))?;
                aes256_cbc_decrypt(key, &iv, data).map_err(|_| VaultError::Authentication)
            }
            Self::Twofish => {
                let mut buf = Zeroizing::new(data.to_vec());
                let dec = cbc::Decryptor::<Twofish>::new_from_slices(key, iv)
                    .map_err(|_| corrupt("encryption IV"))?;
                let len = dec
                    .decrypt_padded::<Pkcs7>(&mut buf)
                    .map_err(|_| VaultError::Authentication)?
                    .len();
                buf.truncate(len);
                Ok(buf)
            }
            Self::ChaCha20 => {
                let mut buf = Zeroizing::new(data.to_vec());
                let mut c =
                    ChaCha20::new_from_slices(key, iv).map_err(|_| corrupt("encryption IV"))?;
                c.apply_keystream(&mut buf);
                Ok(buf)
            }
        }
    }

    pub fn encrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if iv.len() != self.iv_len() {
            return Err(corrupt("encryption IV"));
        }
        match self {
            Self::Aes256 => {
                let iv: [u8; 16] = iv.try_into().map_err(|_| corrupt("encryption IV"))?;
                Ok(aes256_cbc_encrypt(key, &iv, data)?)
            }
            Self::Twofish => {
                let mut buf = data.to_vec();
                let pad = 16 - data.len() % 16;
                buf.resize(data.len() + pad, 0);
                let enc = cbc::Encryptor::<Twofish>::new_from_slices(key, iv)
                    .map_err(|_| corrupt("encryption IV"))?;
                let len = enc
                    .encrypt_padded::<Pkcs7>(&mut buf, data.len())
                    .map_err(|_| corrupt("padding"))?
                    .len();
                buf.truncate(len);
                Ok(buf)
            }
            Self::ChaCha20 => {
                let mut buf = data.to_vec();
                let mut c =
                    ChaCha20::new_from_slices(key, iv).map_err(|_| corrupt("encryption IV"))?;
                c.apply_keystream(&mut buf);
                Ok(buf)
            }
        }
    }
}

/// Inner random stream ids.
pub const STREAM_SALSA20: u32 = 2;
pub const STREAM_CHACHA20: u32 = 3;

const SALSA20_NONCE: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

/// The keystream protected values are XORed with, in document order.
pub enum InnerStream {
    Salsa20(Box<Salsa20>),
    ChaCha20(Box<ChaCha20>),
}

impl InnerStream {
    pub fn new(id: u32, key: &[u8]) -> Result<Self> {
        match id {
            STREAM_SALSA20 => {
                let k = Zeroizing::new(sha256_parts(&[key]));
                Ok(Self::Salsa20(Box::new(
                    Salsa20::new_from_slices(&k[..], &SALSA20_NONCE)
                        .map_err(|_| corrupt("inner stream"))?,
                )))
            }
            STREAM_CHACHA20 => {
                let h = Zeroizing::new(sha512_parts(&[key]));
                Ok(Self::ChaCha20(Box::new(
                    ChaCha20::new_from_slices(&h[..32], &h[32..44])
                        .map_err(|_| corrupt("inner stream"))?,
                )))
            }
            _ => Err(VaultError::Unsupported("this protected-value stream")),
        }
    }

    pub fn apply(&mut self, buf: &mut [u8]) {
        match self {
            Self::Salsa20(c) => c.apply_keystream(buf),
            Self::ChaCha20(c) => c.apply_keystream(buf),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_cipher_round_trips() {
        let key = [4u8; 32];
        for c in [Cipher::Aes256, Cipher::Twofish, Cipher::ChaCha20] {
            let iv = vec![7u8; c.iv_len()];
            for len in [0usize, 1, 15, 16, 17, 1000] {
                let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let ct = c.encrypt(&key, &iv, &msg).unwrap();
                assert_eq!(
                    &c.decrypt(&key, &iv, &ct).unwrap()[..],
                    &msg[..],
                    "{c:?} {len}"
                );
            }
            assert_eq!(Cipher::from_uuid(&c.uuid()).unwrap(), c);
        }
    }

    #[test]
    fn twofish_matches_the_reference_vector() {
        // Twofish paper, 256-bit key, all-zero key and plaintext: one CBC block with a zero IV.
        let ct = Cipher::Twofish
            .encrypt(&[0; 32], &[0; 16], &[0; 16])
            .unwrap();
        assert_eq!(
            ct[..16],
            [
                0x57, 0xFF, 0x73, 0x9D, 0x4D, 0xC9, 0x2C, 0x1B, 0xD7, 0xFC, 0x01, 0x70, 0x0C, 0xC8,
                0x21, 0x6F
            ]
        );
    }
}
