//! Cryptographic primitives for Passw0rd.
//!
//! All cryptography goes through this crate so the providers can be audited in one place:
//! aws-lc-rs (AES, HMAC, HKDF, PBKDF2, ChaCha20-Poly1305, RSA-OAEP, ECDSA, RNG) and RustCrypto
//! `argon2`.
//! Long-lived keys are held in [`passw0rd_secmem::ProtectedKey`]; decrypted plaintext is returned
//! as [`Zeroizing`] buffers.

pub mod aead;
pub mod b64;
pub mod bitwarden;
pub mod ecdsa;
pub mod encstring;
pub mod kdf;
pub mod raw;
pub mod rsa;
pub mod symmetric;

use aws_lc_rs::digest;
pub use passw0rd_secmem::ProtectedKey;
pub use zeroize::{Zeroize, Zeroizing};

/// Errors raised by this crate. Messages never include key or plaintext material.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("crypto provider self-test failed: {0}")]
    SelfTest(&'static str),
    #[error("system random number generator failure")]
    Rng,
    #[error("invalid key")]
    InvalidKey,
    /// Authentication or padding failure. Deliberately carries no detail (no oracle).
    #[error("decryption failed")]
    Decrypt,
    #[error("malformed encrypted string")]
    InvalidEncString,
    #[error("key derivation parameters out of range: {0}")]
    KdfParams(&'static str),
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Names of the crypto providers compiled into this build.
#[must_use]
pub fn provider_names() -> Vec<String> {
    vec!["aws-lc-rs".to_owned(), "RustCrypto argon2".to_owned()]
}

/// Runs known-answer tests against the active provider. Called once at core start-up so that a
/// broken or tampered provider fails closed before any vault is touched.
pub fn self_test() -> Result<()> {
    // FIPS 180-2 SHA-256 test vector for "abc".
    const ABC_SHA256: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    if sha256(b"abc") != ABC_SHA256 {
        return Err(CryptoError::SelfTest("sha256"));
    }
    let mut probe = [0u8; 32];
    fill_random(&mut probe)?;
    if probe.iter().all(|&b| b == 0) {
        return Err(CryptoError::SelfTest("rng"));
    }
    // AEAD round trip.
    let key = ProtectedKey::<32>::from_slice(&probe);
    let sealed = aead::seal(&key, &[0u8; 12], b"aad", b"self-test")?;
    if aead::open(&key, &[0u8; 12], b"aad", &sealed)?.as_slice() != b"self-test" {
        return Err(CryptoError::SelfTest("aead"));
    }
    Ok(())
}

/// Fills `buf` from the provider's CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    aws_lc_rs::rand::fill(buf).map_err(|_| CryptoError::Rng)
}

/// `N` random bytes.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
        .map(aws_lc_rs::rand::Random::expose)
        .map_err(|_| CryptoError::Rng)
}

/// Uniform random integer in `0..bound` (rejection sampling, no modulo bias). `bound` must be > 0.
pub fn random_below(bound: u32) -> Result<u32> {
    if bound == 0 {
        return Err(CryptoError::Unsupported("empty range"));
    }
    // Largest multiple of `bound` that fits in u32; values at or above it are rejected.
    let zone = u32::MAX - (u32::MAX % bound);
    loop {
        let v = u32::from_le_bytes(random_array::<4>()?);
        if v < zone {
            return Ok(v % bound);
        }
    }
}

/// A random RFC 4122 version-4 UUID in lowercase hyphenated form.
pub fn uuid_v4() -> Result<String> {
    let mut b = random_array::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = |r: std::ops::Range<usize>| b[r].iter().map(|x| format!("{x:02x}")).collect::<String>();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        h(0..4),
        h(4..6),
        h(6..8),
        h(8..10),
        h(10..16)
    ))
}

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(d.as_ref());
    out
}

/// Constant-time equality.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_passes() {
        assert_eq!(self_test(), Ok(()));
    }

    #[test]
    fn random_is_not_constant() {
        assert_ne!(random_array::<32>(), random_array::<32>());
    }

    #[test]
    fn random_below_stays_in_range_and_covers_it() {
        let mut seen = [false; 7];
        for _ in 0..2000 {
            let v = random_below(7).unwrap_or(99) as usize;
            assert!(v < 7);
            seen[v] = true;
        }
        assert!(seen.iter().all(|&s| s));
        assert!(random_below(0).is_err());
    }

    #[test]
    fn uuid_v4_shape() {
        let u = uuid_v4().unwrap_or_default();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"));
    }
}
