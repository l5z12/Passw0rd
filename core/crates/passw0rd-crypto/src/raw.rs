//! Building blocks for file formats other than Passw0rd's own (KeePass KDBX): SHA-256/512 over
//! several parts, HMAC-SHA256, AES-256-CBC without a MAC, and Argon2d/Argon2id with the format's
//! own parameter range.
//!
//! Nothing here authenticates ciphertext. Callers do that themselves (KDBX 4: HMAC-SHA256 blocks;
//! KDBX 3.1: hashed blocks plus the stream start bytes).

use aws_lc_rs::cipher::{
    AES_256, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::{digest, hmac};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// SHA-256 of the concatenation of `parts`.
#[must_use]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// SHA-512 of the concatenation of `parts`.
#[must_use]
pub fn sha512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut ctx = digest::Context::new(&digest::SHA512);
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// HMAC-SHA256 of the concatenation of `parts`.
#[must_use]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// AES-256-CBC with PKCS#7 padding.
pub fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut data = plaintext.to_vec();
    let k = UnboundCipherKey::new(&AES_256, key)
        .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
        .map_err(|_| CryptoError::InvalidKey)?;
    k.less_safe_encrypt(&mut data, EncryptionContext::Iv128(FixedLength::from(*iv)))
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok(data)
}

/// AES-256-CBC decryption with PKCS#7 padding. A padding error is [`CryptoError::Decrypt`].
pub fn aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let k = UnboundCipherKey::new(&AES_256, key)
        .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
        .map_err(|_| CryptoError::InvalidKey)?;
    let len = k
        .decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(*iv)))
        .map(|p| p.len())
        .map_err(|_| CryptoError::Decrypt)?;
    buf.truncate(len);
    Ok(buf)
}

/// Which Argon2 function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    D,
    Id,
}

/// Argon2 parameters as a file states them. Bounded only from above (a hostile file can make
/// unlocking slow, but cannot exhaust memory); the floor is the file's own business.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argon2File {
    pub variant: Argon2Variant,
    /// 0x10 or 0x13.
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub secret: Vec<u8>,
    pub associated_data: Vec<u8>,
}

impl Argon2File {
    /// 2 GiB.
    pub const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024;
    pub const MAX_ITERATIONS: u32 = 1_000_000;
    pub const MAX_PARALLELISM: u32 = 64;
}

/// Argon2d or Argon2id into `out`, with the limits of [`Argon2File`].
pub fn argon2_file(password: &[u8], salt: &[u8], p: &Argon2File, out: &mut [u8]) -> Result<()> {
    if p.memory_kib > Argon2File::MAX_MEMORY_KIB
        || p.iterations == 0
        || p.iterations > Argon2File::MAX_ITERATIONS
        || p.parallelism == 0
        || p.parallelism > Argon2File::MAX_PARALLELISM
        || salt.len() < 8
    {
        return Err(CryptoError::KdfParams("argon2"));
    }
    let version = match p.version {
        0x10 => argon2::Version::V0x10,
        0x13 => argon2::Version::V0x13,
        _ => return Err(CryptoError::KdfParams("argon2 version")),
    };
    let algorithm = match p.variant {
        Argon2Variant::D => argon2::Algorithm::Argon2d,
        Argon2Variant::Id => argon2::Algorithm::Argon2id,
    };
    let mut builder = argon2::ParamsBuilder::new();
    builder
        .m_cost(p.memory_kib)
        .t_cost(p.iterations)
        .p_cost(p.parallelism)
        .output_len(out.len());
    if !p.associated_data.is_empty() {
        builder.data(
            argon2::AssociatedData::new(&p.associated_data)
                .map_err(|_| CryptoError::KdfParams("argon2 associated data"))?,
        );
    }
    let params = builder
        .build()
        .map_err(|_| CryptoError::KdfParams("argon2"))?;
    let ctx = if p.secret.is_empty() {
        argon2::Argon2::new(algorithm, version, params)
    } else {
        argon2::Argon2::new_with_secret(&p.secret, algorithm, version, params)
            .map_err(|_| CryptoError::KdfParams("argon2 secret"))?
    };
    ctx.hash_password_into(password, salt, out)
        .map_err(|_| CryptoError::KdfParams("argon2"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn digests_over_parts_match_one_shot() {
        assert_eq!(sha256_parts(&[b"ab", b"c"]), crate::sha256(b"abc"));
        // FIPS 180-2 "abc".
        assert_eq!(
            sha512_parts(&[b"a", b"bc"]).to_vec(),
            hex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case_2() {
        assert_eq!(
            hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]).to_vec(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    #[test]
    fn cbc_round_trip_and_bad_padding() {
        let key = [7u8; 32];
        let iv = [9u8; 16];
        let ct = aes256_cbc_encrypt(&key, &iv, b"sixteen byte msg plus").unwrap();
        assert_eq!(ct.len(), 32);
        assert_eq!(
            &aes256_cbc_decrypt(&key, &iv, &ct).unwrap()[..],
            b"sixteen byte msg plus"
        );
        assert_eq!(
            aes256_cbc_decrypt(&[8u8; 32], &iv, &ct).map(|_| ()),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn argon2d_rfc9106_vector() {
        // RFC 9106 section 5.1 (Argon2d, v0x13, 32 KiB, 3 passes, 4 lanes, secret + associated data).
        let p = Argon2File {
            variant: Argon2Variant::D,
            version: 0x13,
            memory_kib: 32,
            iterations: 3,
            parallelism: 4,
            secret: vec![3u8; 8],
            associated_data: vec![4u8; 12],
        };
        let mut out = [0u8; 32];
        argon2_file(&[1u8; 32], &[2u8; 16], &p, &mut out).unwrap();
        assert_eq!(
            out.to_vec(),
            hex("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")
        );
    }

    #[test]
    fn argon2_refuses_hostile_parameters() {
        let p = Argon2File {
            variant: Argon2Variant::Id,
            version: 0x13,
            memory_kib: Argon2File::MAX_MEMORY_KIB + 1,
            iterations: 2,
            parallelism: 1,
            secret: Vec::new(),
            associated_data: Vec::new(),
        };
        let mut out = [0u8; 32];
        assert!(argon2_file(b"pw", &[0u8; 16], &p, &mut out).is_err());
    }
}
