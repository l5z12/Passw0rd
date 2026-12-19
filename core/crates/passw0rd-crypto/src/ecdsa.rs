//! Signatures for passkeys (ES256/ES384/ES512, EdDSA, RS256), and checking the signatures
//! Windows puts on the requests it sends to a passkey provider (RSA-PSS or ECDSA over SHA-256).

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
    ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
    RsaKeyPair, RsaPublicKeyComponents, UnparsedPublicKey,
};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// A new P-256 key pair: the private key as PKCS#8 (DER), and the public key as an uncompressed
/// point (`0x04 || x || y`, 65 bytes).
pub fn generate_p256() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let document =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
            .map_err(|_| CryptoError::Rng)?;
    let pkcs8 = Zeroizing::new(document.as_ref().to_vec());
    let public = p256_public_point(&pkcs8)?;
    Ok((pkcs8, public))
}

fn p256_key(pkcs8: &[u8]) -> Result<EcdsaKeyPair> {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
        .map_err(|_| CryptoError::InvalidKey)
}

/// The public point (`0x04 || x || y`) of a P-256 private key in PKCS#8.
pub fn p256_public_point(pkcs8: &[u8]) -> Result<Vec<u8>> {
    let point = p256_key(pkcs8)?.public_key().as_ref().to_vec();
    if point.len() != 65 || point[0] != 0x04 {
        return Err(CryptoError::InvalidKey);
    }
    Ok(point)
}

/// Signs `message` with a P-256 private key (PKCS#8) using SHA-256; the signature is ASN.1 DER,
/// as WebAuthn expects for ES256.
pub fn sign_p256(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let signature = p256_key(pkcs8)?
        .sign(&SystemRandom::new(), message)
        .map_err(|_| CryptoError::Rng)?;
    Ok(signature.as_ref().to_vec())
}

/// Signs `message` with a P-384 private key (PKCS#8) using SHA-384; the signature is ASN.1 DER
/// (ES384).
pub fn sign_p384(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8)
        .map_err(|_| CryptoError::InvalidKey)?;
    let signature = key
        .sign(&SystemRandom::new(), message)
        .map_err(|_| CryptoError::Rng)?;
    Ok(signature.as_ref().to_vec())
}

/// Signs `message` with a P-521 private key (PKCS#8) using SHA-512; the signature is ASN.1 DER
/// (ES512).
pub fn sign_p521(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, pkcs8)
        .map_err(|_| CryptoError::InvalidKey)?;
    let signature = key
        .sign(&SystemRandom::new(), message)
        .map_err(|_| CryptoError::Rng)?;
    Ok(signature.as_ref().to_vec())
}

/// Signs `message` with an Ed25519 private key (PKCS#8); returns the 64-byte signature (EdDSA).
pub fn sign_ed25519(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let key = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| CryptoError::InvalidKey)?;
    Ok(key.sign(message).as_ref().to_vec())
}

/// Signs `message` with an RSA private key (PKCS#8) using PKCS#1 v1.5 SHA-256 (RS256).
pub fn sign_rs256(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let key = RsaKeyPair::from_pkcs8(pkcs8).map_err(|_| CryptoError::InvalidKey)?;
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), message, &mut sig)
        .map_err(|_| CryptoError::Rng)?;
    Ok(sig)
}

/// A public key that signs with SHA-256.
#[derive(Debug, Clone, Copy)]
pub enum VerifyingKey<'a> {
    /// RSA (big-endian modulus and exponent); signatures use PSS with a 32-byte salt.
    Rsa {
        modulus: &'a [u8],
        exponent: &'a [u8],
    },
    /// ECDSA on P-256, P-384 or P-521: the uncompressed point (`0x04 || x || y`); signatures are
    /// the fixed-size `r || s` form.
    Ec(&'a [u8]),
}

/// Checks `signature` over `message` (hashed with SHA-256, whatever the key size).
#[must_use]
pub fn verify_sha256<'a>(key: VerifyingKey<'a>, message: &[u8], signature: &[u8]) -> bool {
    match key {
        VerifyingKey::Rsa { modulus, exponent } => {
            // aws-lc-rs rejects integers with leading zero bytes (DER adds one to keep them positive).
            let trim = |v: &'a [u8]| &v[v.iter().position(|&b| b != 0).unwrap_or(v.len())..];
            RsaPublicKeyComponents {
                n: trim(modulus),
                e: trim(exponent),
            }
            .verify(&signature::RSA_PSS_2048_8192_SHA256, message, signature)
            .is_ok()
        }
        VerifyingKey::Ec(point) => match point.len() {
            65 => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            // aws-lc-rs has P-384 with SHA-256 only in the DER form.
            97 => fixed_to_der(signature, 48).is_some_and(|der| {
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA256_ASN1, point)
                    .verify(message, &der)
                    .is_ok()
            }),
            133 => UnparsedPublicKey::new(&signature::ECDSA_P521_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            _ => false,
        },
    }
}

/// Converts a fixed-size ECDSA signature (`r || s`, each `size` bytes) to ASN.1 DER.
fn fixed_to_der(signature: &[u8], size: usize) -> Option<Vec<u8>> {
    if signature.len() != 2 * size {
        return None;
    }
    let integer = |v: &[u8]| {
        let v = &v[v.iter().position(|&b| b != 0).unwrap_or(v.len() - 1)..];
        let mut out = vec![0x02];
        let pad = v[0] & 0x80 != 0;
        out.push(u8::try_from(v.len() + usize::from(pad)).ok()?);
        if pad {
            out.push(0);
        }
        out.extend_from_slice(v);
        Some(out)
    };
    let r = integer(&signature[..size])?;
    let s = integer(&signature[size..])?;
    let body = r.len() + s.len();
    let mut der = vec![0x30];
    if body >= 0x80 {
        der.push(0x81);
    }
    der.push(u8::try_from(body).ok()?);
    der.extend(r);
    der.extend(s);
    Some(der)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING};

    #[test]
    fn p256_sign_and_verify() {
        let (pkcs8, public) = generate_p256().unwrap();
        assert_eq!(public.len(), 65);
        assert_eq!(p256_public_point(&pkcs8).unwrap(), public);
        let sig = sign_p256(&pkcs8, b"authenticator data").unwrap();
        assert_eq!(sig[0], 0x30, "DER sequence");
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &public)
            .verify(b"authenticator data", &sig)
            .unwrap();
        assert!(sign_p256(b"not a key", b"x").is_err());
    }

    #[test]
    fn extra_passkey_algorithms_sign_and_verify() {
        let rng = SystemRandom::new();
        // ES384 (P-384)
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, doc.as_ref()).unwrap();
        let sig = sign_p384(doc.as_ref(), b"auth-384").unwrap();
        UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, kp.public_key().as_ref())
            .verify(b"auth-384", &sig)
            .unwrap();

        // ES512 (P-521)
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, doc.as_ref()).unwrap();
        let sig = sign_p521(doc.as_ref(), b"auth-521").unwrap();
        UnparsedPublicKey::new(&signature::ECDSA_P521_SHA512_ASN1, kp.public_key().as_ref())
            .verify(b"auth-521", &sig)
            .unwrap();

        // EdDSA (Ed25519)
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let sig = sign_ed25519(doc.as_ref(), b"auth-ed25519").unwrap();
        assert_eq!(sig.len(), 64);
        UnparsedPublicKey::new(&signature::ED25519, kp.public_key().as_ref())
            .verify(b"auth-ed25519", &sig)
            .unwrap();

        // RS256 (RSA PKCS#1 v1.5 SHA-256)
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
        let rsa_key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
        let pkcs8 = rsa_key.as_der().unwrap();
        let kp = RsaKeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let sig = sign_rs256(pkcs8.as_ref(), b"auth-rs256").unwrap();
        UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            kp.public_key().as_ref(),
        )
        .verify(b"auth-rs256", &sig)
        .unwrap();
    }

    #[test]
    fn verifies_windows_style_signatures() {
        let rng = SystemRandom::new();
        // ECDSA P-256, fixed r || s.
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
        let sig = key.sign(&rng, b"request").unwrap();
        let point = key.public_key().as_ref();
        assert!(verify_sha256(
            VerifyingKey::Ec(point),
            b"request",
            sig.as_ref()
        ));
        assert!(!verify_sha256(
            VerifyingKey::Ec(point),
            b"other",
            sig.as_ref()
        ));

        // P-384 keys still hash with SHA-256: check the DER conversion against a P-384 signer
        // by verifying its own (SHA-384) signature after converting.
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, doc.as_ref()).unwrap();
        let sig = key.sign(&rng, b"request").unwrap();
        let der = fixed_to_der(sig.as_ref(), 48).unwrap();
        UnparsedPublicKey::new(
            &signature::ECDSA_P384_SHA384_ASN1,
            key.public_key().as_ref(),
        )
        .verify(b"request", &der)
        .unwrap();
        assert!(!verify_sha256(
            VerifyingKey::Ec(key.public_key().as_ref()),
            b"request",
            sig.as_ref()
        ));
        assert!(!verify_sha256(
            VerifyingKey::Ec(&[4u8; 10]),
            b"request",
            sig.as_ref()
        ));
    }

    #[test]
    fn verifies_rsa_pss() {
        use aws_lc_rs::rsa::KeySize;
        use aws_lc_rs::signature::{RSA_PSS_SHA256, RsaKeyPair};
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let mut sig = vec![0u8; key.public_modulus_len()];
        key.sign(&RSA_PSS_SHA256, &SystemRandom::new(), b"request", &mut sig)
            .unwrap();
        // The public key is DER: SEQUENCE { INTEGER n, INTEGER e }.
        fn tlv(d: &[u8]) -> (&[u8], &[u8]) {
            let (len, at) = match d[1] {
                l if l < 0x80 => (usize::from(l), 2),
                0x81 => (usize::from(d[2]), 3),
                _ => (usize::from(d[2]) << 8 | usize::from(d[3]), 4),
            };
            (&d[at..at + len], &d[at + len..])
        }
        let (seq, _) = tlv(key.public_key().as_ref());
        let (n, rest) = tlv(seq);
        let (e, _) = tlv(rest);
        let rsa = VerifyingKey::Rsa {
            modulus: n,
            exponent: e,
        };
        assert!(verify_sha256(rsa, b"request", &sig));
        assert!(!verify_sha256(rsa, b"tampered", &sig));
    }

    #[test]
    fn der_conversion() {
        let mut sig = [0u8; 64];
        sig[31] = 1; // r = 1
        sig[32] = 0x80; // s has its top bit set: needs a zero byte
        let der = fixed_to_der(&sig, 32).unwrap();
        assert_eq!(&der[..5], &[0x30, 0x26, 0x02, 0x01, 0x01]);
        assert_eq!(&der[5..8], &[0x02, 0x21, 0x00]);
        assert!(fixed_to_der(&sig, 48).is_none());
    }
}
