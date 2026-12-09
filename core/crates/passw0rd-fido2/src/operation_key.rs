//! The key Windows signs passkey-provider requests with.
//!
//! Windows hands a provider its "operation signing" public key as a `BCRYPT_PUBLIC_KEY_BLOB`
//! (`WebAuthNPluginGetOperationSigningPublicKey`) and signs every request: the SHA-256 of the
//! encoded request, with RSA-PSS (32-byte salt) or ECDSA (`r || s`). A request whose signature
//! does not check out did not come from Windows' WebAuthn service and is refused.

use passw0rd_crypto::ecdsa::{VerifyingKey, verify_sha256};

use crate::{Error, Result};

const RSA_PUBLIC_MAGIC: u32 = 0x3141_5352; // "RSA1"
const ECDSA_P256_PUBLIC_MAGIC: u32 = 0x3153_4345; // "ECS1"
const ECDSA_P384_PUBLIC_MAGIC: u32 = 0x3353_4345; // "ECS3"
const ECDSA_P521_PUBLIC_MAGIC: u32 = 0x3553_4345; // "ECS5"
const ECDSA_PUBLIC_GENERIC_MAGIC: u32 = 0x5044_4345; // "ECDP"

/// A parsed operation signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationKey {
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
    /// Uncompressed point `0x04 || x || y`.
    Ec(Vec<u8>),
}

fn ulong(blob: &[u8], at: usize) -> Result<u32> {
    let b = blob
        .get(at..at + 4)
        .ok_or(Error::Malformed("key blob too short"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn field(blob: &[u8], at: usize, len: u32) -> Result<&[u8]> {
    let len = usize::try_from(len).map_err(|_| Error::Malformed("key blob field too long"))?;
    blob.get(
        at..at
            .checked_add(len)
            .ok_or(Error::Malformed("key blob field too long"))?,
    )
    .ok_or(Error::Malformed("key blob too short"))
}

/// Parses a `BCRYPT_PUBLIC_KEY_BLOB` (RSA or ECDSA public key).
pub fn parse(blob: &[u8]) -> Result<OperationKey> {
    match ulong(blob, 0)? {
        RSA_PUBLIC_MAGIC => {
            // BCRYPT_RSAKEY_BLOB: Magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2;
            // then the exponent and the modulus, big-endian.
            let exp_len = ulong(blob, 8)?;
            let mod_len = ulong(blob, 12)?;
            let exponent = field(blob, 24, exp_len)?;
            let modulus = field(blob, 24 + exponent.len(), mod_len)?;
            if exponent.is_empty() || modulus.len() < 256 {
                return Err(Error::Unsupported(
                    "RSA operation key smaller than 2048 bits",
                ));
            }
            Ok(OperationKey::Rsa {
                modulus: modulus.to_vec(),
                exponent: exponent.to_vec(),
            })
        }
        magic @ (ECDSA_P256_PUBLIC_MAGIC
        | ECDSA_P384_PUBLIC_MAGIC
        | ECDSA_P521_PUBLIC_MAGIC
        | ECDSA_PUBLIC_GENERIC_MAGIC) => {
            // BCRYPT_ECCKEY_BLOB: Magic, cbKey; then x and y, big-endian.
            let size = ulong(blob, 4)?;
            let expected = match magic {
                ECDSA_P256_PUBLIC_MAGIC => Some(32),
                ECDSA_P384_PUBLIC_MAGIC => Some(48),
                ECDSA_P521_PUBLIC_MAGIC => Some(66),
                _ => None,
            };
            if expected.is_some_and(|e| e != size) || ![32, 48, 66].contains(&size) {
                return Err(Error::Unsupported("operation key curve"));
            }
            let xy = field(blob, 8, size * 2)?;
            let mut point = Vec::with_capacity(1 + xy.len());
            point.push(0x04);
            point.extend_from_slice(xy);
            Ok(OperationKey::Ec(point))
        }
        _ => Err(Error::Unsupported("operation key type")),
    }
}

/// Checks that Windows signed `request` (the encoded request bytes) with the operation key.
pub fn verify(key_blob: &[u8], request: &[u8], signature: &[u8]) -> Result<()> {
    let key = parse(key_blob)?;
    let ok = match &key {
        OperationKey::Rsa { modulus, exponent } => {
            verify_sha256(VerifyingKey::Rsa { modulus, exponent }, request, signature)
        }
        OperationKey::Ec(point) => verify_sha256(VerifyingKey::Ec(point), request, signature),
    };
    if ok { Ok(()) } else { Err(Error::BadSignature) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    fn ec_blob(magic: u32, point: &[u8]) -> Vec<u8> {
        let size = ((point.len() - 1) / 2) as u32;
        [&magic.to_le_bytes()[..], &size.to_le_bytes(), &point[1..]].concat()
    }

    #[test]
    fn ecdsa_requests() {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
        let point = key.public_key().as_ref();
        let sig = key.sign(&rng, b"encoded request").unwrap();
        for magic in [ECDSA_P256_PUBLIC_MAGIC, ECDSA_PUBLIC_GENERIC_MAGIC] {
            let blob = ec_blob(magic, point);
            assert_eq!(parse(&blob).unwrap(), OperationKey::Ec(point.to_vec()));
            verify(&blob, b"encoded request", sig.as_ref()).unwrap();
            assert_eq!(
                verify(&blob, b"forged request", sig.as_ref()),
                Err(Error::BadSignature)
            );
            assert_eq!(
                verify(&blob, b"encoded request", &[]),
                Err(Error::BadSignature)
            );
        }
        // The curve must match the magic.
        assert!(parse(&ec_blob(ECDSA_P384_PUBLIC_MAGIC, point)).is_err());
    }

    #[test]
    fn rsa_blob_layout() {
        let modulus = vec![0xc5; 256];
        let blob = [
            &RSA_PUBLIC_MAGIC.to_le_bytes()[..],
            &2048u32.to_le_bytes(),
            &3u32.to_le_bytes(),
            &256u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &[0x01, 0x00, 0x01],
            &modulus,
        ]
        .concat();
        assert_eq!(
            parse(&blob).unwrap(),
            OperationKey::Rsa {
                modulus,
                exponent: vec![1, 0, 1]
            }
        );
        assert!(parse(&blob[..blob.len() - 1]).is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(&[]).is_err());
        assert!(parse(&[0; 8]).is_err());
        assert!(parse(&[0x45, 0x43, 0x53, 0x31, 0xff, 0xff, 0xff, 0xff]).is_err());
    }
}
