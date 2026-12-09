//! Key derivation: PBKDF2-HMAC-SHA256, Argon2id, HKDF-SHA256.

use std::num::NonZeroU32;

use aws_lc_rs::{hkdf, pbkdf2};

use crate::{CryptoError, Result};

/// Argon2id parameters, validated against hard bounds on construction so that hostile headers or
/// servers can neither weaken the KDF below a floor nor exhaust memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Argon2Params {
    /// Floor: 16 MiB, 2 passes (Bitwarden's minimum for Argon2id accounts).
    pub const MIN_MEMORY_KIB: u32 = 16 * 1024;
    pub const MIN_ITERATIONS: u32 = 2;
    /// Ceiling: 1 GiB, 64 passes, 16 lanes.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
    pub const MAX_ITERATIONS: u32 = 64;
    pub const MAX_PARALLELISM: u32 = 16;

    /// Default for new local vaults: 256 MiB, 3 passes, 4 lanes (~0.5-1 s on a desktop CPU).
    pub const LOCAL_VAULT_DEFAULT: Self = Self {
        memory_kib: 256 * 1024,
        iterations: 3,
        parallelism: 4,
    };

    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self> {
        if !(Self::MIN_MEMORY_KIB..=Self::MAX_MEMORY_KIB).contains(&memory_kib) {
            return Err(CryptoError::KdfParams("argon2 memory"));
        }
        if !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&iterations) {
            return Err(CryptoError::KdfParams("argon2 iterations"));
        }
        if !(1..=Self::MAX_PARALLELISM).contains(&parallelism) {
            return Err(CryptoError::KdfParams("argon2 parallelism"));
        }
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
    }
}

/// Argon2id (v1.3) into `out`. `salt` must be at least 16 bytes.
pub fn argon2id(password: &[u8], salt: &[u8], params: Argon2Params, out: &mut [u8]) -> Result<()> {
    argon2id_with_secret(password, salt, None, params, out)
}

/// Argon2id with an optional secret value (used only by the RFC 9106 known-answer test here).
pub fn argon2id_with_secret(
    password: &[u8],
    salt: &[u8],
    secret: Option<&[u8]>,
    params: Argon2Params,
    out: &mut [u8],
) -> Result<()> {
    if salt.len() < 8 {
        return Err(CryptoError::KdfParams("argon2 salt"));
    }
    raw_argon2id(password, salt, secret, params, out)
}

fn raw_argon2id(
    password: &[u8],
    salt: &[u8],
    secret: Option<&[u8]>,
    params: Argon2Params,
    out: &mut [u8],
) -> Result<()> {
    let p = argon2::Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(out.len()),
    )
    .map_err(|_| CryptoError::KdfParams("argon2"))?;
    let ctx = match secret {
        Some(s) => argon2::Argon2::new_with_secret(
            s,
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            p,
        )
        .map_err(|_| CryptoError::KdfParams("argon2 secret"))?,
        None => argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p),
    };
    ctx.hash_password_into(password, salt, out)
        .map_err(|_| CryptoError::KdfParams("argon2"))
}

/// PBKDF2-HMAC-SHA256 into `out`.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) -> Result<()> {
    let iterations = NonZeroU32::new(iterations).ok_or(CryptoError::KdfParams("iterations"))?;
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iterations, salt, password, out);
    Ok(())
}

struct OutLen(usize);

impl hkdf::KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA256 (extract + expand) into `out`.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(&[info], OutLen(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| CryptoError::InvalidKey)
}

/// HKDF-Expand only, treating `prk` as an already-extracted pseudorandom key (Bitwarden key
/// stretching uses this form).
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk)
        .expand(&[info], OutLen(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| CryptoError::InvalidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_bounds() {
        assert!(Argon2Params::new(8 * 1024, 3, 4).is_err());
        assert!(Argon2Params::new(64 * 1024, 1, 4).is_err());
        assert!(Argon2Params::new(64 * 1024, 3, 0).is_err());
        assert!(Argon2Params::new(4 * 1024 * 1024, 3, 4).is_err());
        assert!(Argon2Params::new(64 * 1024, 3, 4).is_ok());
    }

    /// RFC 9106 §5.3 Argon2id test vector (m=32 KiB, t=3, p=4, with secret and associated data).
    /// The bounded `Argon2Params` constructor refuses m=32 KiB, so the raw form is used here.
    #[test]
    fn rfc9106_argon2id() {
        let p = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[4u8; 12]).unwrap_or_else(|_| unreachable!()))
            .build()
            .unwrap_or_else(|_| unreachable!());
        let ctx = argon2::Argon2::new_with_secret(
            &[3u8; 8],
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            p,
        )
        .unwrap_or_else(|_| unreachable!());
        let mut out = [0u8; 32];
        assert!(
            ctx.hash_password_into(&[1u8; 32], &[2u8; 16], &mut out)
                .is_ok()
        );
        let expected = [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ];
        assert_eq!(out, expected);
    }
}
