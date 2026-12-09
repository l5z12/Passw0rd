//! Bitwarden "EncString" wire format: `<type>.<b64>|<b64>|<b64>`.
//!
//! | type | meaning | status |
//! |---|---|---|
//! | 0 | AES-256-CBC, no MAC | decrypt only, and only with a MAC-less key |
//! | 1 | AES-128-CBC + HMAC | rejected (obsolete) |
//! | 2 | AES-256-CBC + HMAC-SHA256 | supported |
//! | 3 | RSA-2048-OAEP-SHA256 | supported |
//! | 4 | RSA-2048-OAEP-SHA1 | supported |
//! | 5, 6 | RSA + HMAC (obsolete) | rejected |
//! | 7 | COSE Encrypt0 (XChaCha20-Poly1305) | M2 |

use std::fmt;
use std::str::FromStr;

use crate::{CryptoError, b64};

#[derive(Clone, PartialEq, Eq)]
pub enum EncString {
    AesCbc256 {
        iv: [u8; 16],
        data: Vec<u8>,
    },
    AesCbc256HmacSha256 {
        iv: [u8; 16],
        data: Vec<u8>,
        mac: [u8; 32],
    },
    RsaOaepSha256 {
        data: Vec<u8>,
    },
    RsaOaepSha1 {
        data: Vec<u8>,
    },
}

impl EncString {
    #[must_use]
    pub fn type_id(&self) -> u8 {
        match self {
            Self::AesCbc256 { .. } => 0,
            Self::AesCbc256HmacSha256 { .. } => 2,
            Self::RsaOaepSha256 { .. } => 3,
            Self::RsaOaepSha1 { .. } => 4,
        }
    }
}

fn fixed<const N: usize>(s: &str) -> Result<[u8; N], CryptoError> {
    let v = b64::decode(s).ok_or(CryptoError::InvalidEncString)?;
    <[u8; N]>::try_from(v.as_slice()).map_err(|_| CryptoError::InvalidEncString)
}

fn cbc_data(s: &str) -> Result<Vec<u8>, CryptoError> {
    let v = b64::decode(s).ok_or(CryptoError::InvalidEncString)?;
    if v.is_empty() || v.len() % 16 != 0 {
        return Err(CryptoError::InvalidEncString);
    }
    Ok(v.to_vec())
}

fn rsa_data(s: &str) -> Result<Vec<u8>, CryptoError> {
    let v = b64::decode(s).ok_or(CryptoError::InvalidEncString)?;
    if v.len() < 128 {
        return Err(CryptoError::InvalidEncString);
    }
    Ok(v.to_vec())
}

impl FromStr for EncString {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ty, body) = match s.split_once('.') {
            Some((t, b)) => (
                t.parse::<u8>().map_err(|_| CryptoError::InvalidEncString)?,
                b,
            ),
            // Headerless legacy form: infer from the number of parts.
            None => match s.split('|').count() {
                3 => (2, s),
                2 => (0, s),
                _ => return Err(CryptoError::InvalidEncString),
            },
        };
        let parts: Vec<&str> = body.split('|').collect();
        match (ty, parts.as_slice()) {
            (0, [iv, data]) => Ok(Self::AesCbc256 {
                iv: fixed(iv)?,
                data: cbc_data(data)?,
            }),
            (2, [iv, data, mac]) => Ok(Self::AesCbc256HmacSha256 {
                iv: fixed(iv)?,
                data: cbc_data(data)?,
                mac: fixed(mac)?,
            }),
            (3, [data]) => Ok(Self::RsaOaepSha256 {
                data: rsa_data(data)?,
            }),
            (4, [data]) => Ok(Self::RsaOaepSha1 {
                data: rsa_data(data)?,
            }),
            (1 | 5 | 6, _) => Err(CryptoError::Unsupported("obsolete EncString type")),
            (7, _) => Err(CryptoError::Unsupported("COSE EncString (type 7)")),
            _ => Err(CryptoError::InvalidEncString),
        }
    }
}

impl fmt::Display for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AesCbc256 { iv, data } => {
                write!(f, "0.{}|{}", b64::encode(iv), b64::encode(data))
            }
            Self::AesCbc256HmacSha256 { iv, data, mac } => write!(
                f,
                "2.{}|{}|{}",
                b64::encode(iv),
                b64::encode(data),
                b64::encode(mac)
            ),
            Self::RsaOaepSha256 { data } => write!(f, "3.{}", b64::encode(data)),
            Self::RsaOaepSha1 { data } => write!(f, "4.{}", b64::encode(data)),
        }
    }
}

impl fmt::Debug for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EncString(type {})", self.type_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_shapes() {
        for bad in [
            "",
            "2.",
            "2.AAAA|AAAA",
            "9.AAAA",
            "2.oKGio6SlpqeoqaqrrK2urw==|AAAA|AAAA",
            "x.AAAA|AAAA|AAAA",
            "4.AAAA",
        ] {
            assert!(bad.parse::<EncString>().is_err(), "{bad}");
        }
        assert_eq!(
            "7.AAAA".parse::<EncString>(),
            Err(CryptoError::Unsupported("COSE EncString (type 7)"))
        );
        assert_eq!(
            "1.AAAA|AAAA|AAAA".parse::<EncString>(),
            Err(CryptoError::Unsupported("obsolete EncString type"))
        );
    }
}
