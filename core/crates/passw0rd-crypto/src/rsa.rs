//! RSA-OAEP for Bitwarden's asymmetric EncStrings (types 3 and 4). aws-lc's RSA decryption is
//! constant-time (not affected by the Marvin attack on the RustCrypto `rsa` crate).
//!
//! Note: the private key object lives in AWS-LC's own allocations, which the zeroizing allocator
//! does not cover; AWS-LC wipes key material when the `EVP_PKEY` is freed.

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{
    KeySize, OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey,
    OaepPublicEncryptingKey, PrivateDecryptingKey, PublicEncryptingKey,
};
use zeroize::Zeroizing;

use crate::encstring::EncString;
use crate::{CryptoError, Result};

pub struct RsaPrivateKey {
    key: OaepPrivateDecryptingKey,
    /// DER SubjectPublicKeyInfo of the matching public key (fingerprints, sharing).
    spki: Vec<u8>,
}

impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaPrivateKey(<redacted>)")
    }
}

fn spki_of(key: &PrivateDecryptingKey) -> Result<Vec<u8>> {
    let der: PublicKeyX509Der<'static> = key
        .public_key()
        .as_der()
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok(der.as_ref().to_vec())
}

impl RsaPrivateKey {
    /// From a PKCS#8 DER private key (Bitwarden stores the user's private key this way).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let key = PrivateDecryptingKey::from_pkcs8(der).map_err(|_| CryptoError::InvalidKey)?;
        let spki = spki_of(&key)?;
        let key = OaepPrivateDecryptingKey::new(key).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { key, spki })
    }

    /// A new RSA-2048 key pair (account registration). Returns the key and its PKCS#8 DER form,
    /// which the caller encrypts before it leaves the process.
    pub fn generate() -> Result<(Self, Zeroizing<Vec<u8>>)> {
        let key = PrivateDecryptingKey::generate(KeySize::Rsa2048)
            .map_err(|_| CryptoError::InvalidKey)?;
        let der: Pkcs8V1Der<'static> = key.as_der().map_err(|_| CryptoError::InvalidKey)?;
        let pkcs8 = Zeroizing::new(der.as_ref().to_vec());
        drop(der);
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    /// DER SubjectPublicKeyInfo of the public half.
    #[must_use]
    pub fn public_key_spki(&self) -> &[u8] {
        &self.spki
    }

    /// Decrypts a type 3 (OAEP-SHA256) or type 4 (OAEP-SHA1) EncString.
    pub fn decrypt(&self, enc: &EncString) -> Result<Zeroizing<Vec<u8>>> {
        let (alg, data) = match enc {
            EncString::RsaOaepSha256 { data } => (&OAEP_SHA256_MGF1SHA256, data),
            EncString::RsaOaepSha1 { data } => (&OAEP_SHA1_MGF1SHA1, data),
            _ => return Err(CryptoError::Decrypt),
        };
        let mut out = Zeroizing::new(vec![0u8; self.key.min_output_size()]);
        let len = self
            .key
            .decrypt(alg, data, &mut out, None)
            .map(|p| p.len())
            .map_err(|_| CryptoError::Decrypt)?;
        out.truncate(len);
        Ok(out)
    }
}

pub struct RsaPublicKey(OaepPublicEncryptingKey);

impl RsaPublicKey {
    /// From a DER SubjectPublicKeyInfo.
    pub fn from_spki(der: &[u8]) -> Result<Self> {
        let key = PublicEncryptingKey::from_der(der).map_err(|_| CryptoError::InvalidKey)?;
        OaepPublicEncryptingKey::new(key)
            .map(Self)
            .map_err(|_| CryptoError::InvalidKey)
    }

    /// Encrypts into a type 4 (OAEP-SHA1) EncString, the form Bitwarden uses for key sharing.
    pub fn encrypt_sha1(&self, plaintext: &[u8]) -> Result<EncString> {
        let mut out = vec![0u8; self.0.ciphertext_size()];
        let len = self
            .0
            .encrypt(&OAEP_SHA1_MGF1SHA1, plaintext, &mut out, None)
            .map(|c| c.len())
            .map_err(|_| CryptoError::InvalidKey)?;
        out.truncate(len);
        Ok(EncString::RsaOaepSha1 { data: out })
    }
}

/// Checks an RSASSA-PKCS1-v1_5 signature over SHA-256 (what a Windows Hello key credential
/// makes) with a DER PKCS#1 `RSAPublicKey`.
#[must_use]
pub fn verify_pkcs1_sha256(public_pkcs1: &[u8], message: &[u8], signature: &[u8]) -> bool {
    aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
        public_pkcs1,
    )
    .verify(message, signature)
    .is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pkcs1_sha256_signatures() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
        let key = RsaKeyPair::generate(KeySize::Rsa2048).expect("generate");
        let mut sig = vec![0u8; key.public_modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            b"pairing",
            &mut sig,
        )
        .expect("sign");
        let public = key.public_key().as_ref();
        assert!(verify_pkcs1_sha256(public, b"pairing", &sig));
        assert!(!verify_pkcs1_sha256(public, b"pairinG", &sig));
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!verify_pkcs1_sha256(public, b"pairing", &bad));
        assert!(!verify_pkcs1_sha256(b"not a key", b"pairing", &sig));
    }

    #[test]
    fn generate_round_trip() {
        let (key, pkcs8) = RsaPrivateKey::generate().expect("generate");
        let again = RsaPrivateKey::from_pkcs8(&pkcs8).expect("reparse");
        assert_eq!(key.public_key_spki(), again.public_key_spki());
        let public = RsaPublicKey::from_spki(key.public_key_spki()).expect("spki");
        let enc = public.encrypt_sha1(b"org key bytes").expect("encrypt");
        assert_eq!(&key.decrypt(&enc).expect("decrypt")[..], b"org key bytes");
        assert_eq!(&again.decrypt(&enc).expect("decrypt")[..], b"org key bytes");
    }
}
