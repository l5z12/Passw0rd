//! SSH keys for Passw0rd's SSH agent.
//!
//! * Keys are OpenSSH private keys (`-----BEGIN OPENSSH PRIVATE KEY-----`, as Bitwarden stores
//!   them), parsed with the `ssh-key` crate. Passphrase-protected keys are refused (the agent
//!   has nobody to ask for the passphrase), except from KeePass entries set up for KeeAgent
//!   ([`load_file`]), whose password is the passphrase; those can also be PEM RSA keys.
//! * Signing uses aws-lc-rs: Ed25519, ECDSA P-256 / P-384, RSA with SHA-256 / SHA-512 (the
//!   `rsa-sha2-*` algorithms; SHA-1 `ssh-rsa` signatures are refused).
//! * [`agent`] speaks the ssh-agent protocol over any byte stream.

pub mod agent;
mod pem;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as sig, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::public::Ed25519PublicKey;
use ssh_key::{Fingerprint, LineEnding, PrivateKey};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SshError {
    #[error("not an OpenSSH private key: {0}")]
    Invalid(String),
    #[error("the key is protected by a passphrase; store it without one to use it with the agent")]
    Encrypted,
    #[error("the key's passphrase (the entry's password) is missing or wrong")]
    Passphrase,
    #[error("unsupported key type: {0}")]
    Unsupported(&'static str),
    #[error("signing failed")]
    Sign,
}

pub type Result<T> = std::result::Result<T, SshError>;

/// SSH_AGENT_RSA_SHA2_256 / _512 signature flags.
pub const FLAG_RSA_SHA2_256: u32 = 2;
pub const FLAG_RSA_SHA2_512: u32 = 4;

enum Signer {
    Ed25519(Ed25519KeyPair),
    Ecdsa(EcdsaKeyPair, &'static str),
    Rsa(RsaKeyPair),
}

/// A usable key: its public blob (the agent's identifier) and a signer.
pub struct Key {
    pub comment: String,
    pub public_blob: Vec<u8>,
    pub public_openssh: String,
    pub fingerprint: String,
    signer: Signer,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("comment", &self.comment)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

// ---- SSH wire encoding ------------------------------------------------------------------------

pub(crate) fn put_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// An `mpint` from an unsigned big-endian magnitude.
pub(crate) fn put_mpint(out: &mut Vec<u8>, magnitude: &[u8]) {
    let start = magnitude
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(magnitude.len());
    let m = &magnitude[start..];
    if m.first().is_some_and(|&b| b & 0x80 != 0) {
        out.extend_from_slice(&((m.len() + 1) as u32).to_be_bytes());
        out.push(0);
        out.extend_from_slice(m);
    } else {
        put_string(out, m);
    }
}

// ---- RSA private key in PKCS#1 DER (aws-lc-rs wants the CRT values) ---------------------------

/// `a mod m` for big-endian magnitudes (bit-serial long division; run once per key load).
fn modulo(a: &[u8], m: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; m.len()];
    let ge = |r: &[u8]| -> bool {
        for (x, y) in r.iter().zip(m.iter()) {
            if x != y {
                return x > y;
            }
        }
        true
    };
    for byte in a {
        for bit in (0..8).rev() {
            // r = r * 2 + bit; the carry out of the top byte means r >= m.
            let mut carry = (byte >> bit) & 1;
            for x in r.iter_mut().rev() {
                let next = *x >> 7;
                *x = (*x << 1) | carry;
                carry = next;
            }
            if carry == 1 || ge(&r) {
                let mut borrow = 0i16;
                for (x, y) in r.iter_mut().rev().zip(m.iter().rev()) {
                    let v = i16::from(*x) - i16::from(*y) - borrow;
                    borrow = i16::from(v < 0);
                    *x = (v + if v < 0 { 256 } else { 0 }) as u8;
                }
            }
        }
    }
    r
}

fn minus_one(a: &[u8]) -> Vec<u8> {
    let mut v = a.to_vec();
    for x in v.iter_mut().rev() {
        if *x > 0 {
            *x -= 1;
            break;
        }
        *x = 0xFF;
    }
    v
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn der_int(out: &mut Vec<u8>, magnitude: &[u8]) {
    let start = magnitude
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(magnitude.len().saturating_sub(1));
    let m = &magnitude[start.min(magnitude.len())..];
    let pad = m.first().is_none_or(|&b| b & 0x80 != 0);
    out.push(0x02);
    der_len(out, m.len() + usize::from(pad));
    if pad {
        out.push(0);
    }
    out.extend_from_slice(m);
}

fn rsa_der(kp: &ssh_key::private::RsaKeypair) -> Zeroizing<Vec<u8>> {
    let n = kp.public().n().as_bytes();
    let e = kp.public().e().as_bytes();
    let d = kp.private().d().as_bytes();
    let p = kp.private().p().as_bytes();
    let q = kp.private().q().as_bytes();
    let qinv = kp.private().iqmp().as_bytes();
    let dp = Zeroizing::new(modulo(d, &minus_one(p)));
    let dq = Zeroizing::new(modulo(d, &minus_one(q)));
    let mut body = Zeroizing::new(Vec::new());
    der_int(&mut body, &[0]);
    for x in [n, e, d, p, q, &dp[..], &dq[..], qinv] {
        der_int(&mut body, x);
    }
    let mut out = Zeroizing::new(vec![0x30]);
    der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn sha256_fingerprint(key: &PrivateKey) -> Result<String> {
    let blob = key
        .public_key()
        .to_bytes()
        .map_err(|e| SshError::Invalid(e.to_string()))?;
    Ok(Fingerprint::Sha256(passw0rd_crypto::sha256(&blob)).to_string())
}

// ---- Keys ---------------------------------------------------------------------------------------

fn parse_private(private_openssh: &str) -> Result<PrivateKey> {
    let key = PrivateKey::from_openssh(private_openssh.trim())
        .map_err(|e| SshError::Invalid(e.to_string()))?;
    if key.is_encrypted() {
        return Err(SshError::Encrypted);
    }
    Ok(key)
}

/// The public key line (`ssh-ed25519 AAAA… comment`) and SHA-256 fingerprint of a private key.
pub fn describe(private_openssh: &str) -> Result<(String, String)> {
    let key = parse_private(private_openssh)?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|e| SshError::Invalid(e.to_string()))?;
    Ok((public, sha256_fingerprint(&key)?))
}

/// Loads a key for signing.
pub fn load(private_openssh: &str, comment: &str) -> Result<Key> {
    signing_key(&parse_private(private_openssh)?, comment)
}

/// Loads a key file's text as KeeAgent and KeePassXC read one: an OpenSSH private key, or an
/// RSA key in PEM (`BEGIN RSA PRIVATE KEY`). `passphrase` opens a protected one (KeeAgent uses
/// the entry's password). The key's own comment is used if it has one, else `comment`.
pub fn load_file(text: &str, passphrase: Option<&str>, comment: &str) -> Result<Key> {
    let key = if text.contains(pem::BEGIN) {
        pem::rsa_key(text, passphrase.map(str::as_bytes))?
    } else {
        let key =
            PrivateKey::from_openssh(text.trim()).map_err(|e| SshError::Invalid(e.to_string()))?;
        if key.is_encrypted() {
            let passphrase = passphrase.ok_or(SshError::Passphrase)?;
            key.decrypt(passphrase).map_err(|_| SshError::Passphrase)?
        } else {
            key
        }
    };
    let key_comment = key.comment().as_str_lossy();
    let comment = if key_comment.is_empty() {
        comment
    } else {
        key_comment
    };
    signing_key(&key, comment)
}

fn signing_key(key: &PrivateKey, comment: &str) -> Result<Key> {
    let public_blob = key
        .public_key()
        .to_bytes()
        .map_err(|e| SshError::Invalid(e.to_string()))?;
    let signer = match key.key_data() {
        KeypairData::Ed25519(kp) => Signer::Ed25519(
            Ed25519KeyPair::from_seed_and_public_key(&kp.private.to_bytes(), &kp.public.0)
                .map_err(|_| SshError::Invalid("Ed25519 key".into()))?,
        ),
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { public, private }) => Signer::Ecdsa(
            EcdsaKeyPair::from_private_key_and_public_key(
                &sig::ECDSA_P256_SHA256_FIXED_SIGNING,
                private.as_slice(),
                public.as_bytes(),
            )
            .map_err(|_| SshError::Invalid("ECDSA key".into()))?,
            "ecdsa-sha2-nistp256",
        ),
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public, private }) => Signer::Ecdsa(
            EcdsaKeyPair::from_private_key_and_public_key(
                &sig::ECDSA_P384_SHA384_FIXED_SIGNING,
                private.as_slice(),
                public.as_bytes(),
            )
            .map_err(|_| SshError::Invalid("ECDSA key".into()))?,
            "ecdsa-sha2-nistp384",
        ),
        KeypairData::Ecdsa(_) => return Err(SshError::Unsupported("ECDSA P-521")),
        KeypairData::Rsa(kp) => Signer::Rsa(
            RsaKeyPair::from_der(&rsa_der(kp)).map_err(|_| SshError::Invalid("RSA key".into()))?,
        ),
        KeypairData::Dsa(_) => return Err(SshError::Unsupported("DSA")),
        _ => return Err(SshError::Unsupported("this key type")),
    };
    let fingerprint = Fingerprint::Sha256(passw0rd_crypto::sha256(&public_blob)).to_string();
    Ok(Key {
        comment: comment.to_owned(),
        public_openssh: key
            .public_key()
            .to_openssh()
            .map_err(|e| SshError::Invalid(e.to_string()))?,
        fingerprint,
        public_blob,
        signer,
    })
}

impl Key {
    /// The SSH signature blob (`string algorithm, string signature`) over `data`.
    pub fn sign(&self, data: &[u8], flags: u32) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        let mut out = Vec::new();
        match &self.signer {
            Signer::Ed25519(kp) => {
                put_string(&mut out, b"ssh-ed25519");
                put_string(&mut out, kp.sign(data).as_ref());
            }
            Signer::Ecdsa(kp, name) => {
                let s = kp.sign(&rng, data).map_err(|_| SshError::Sign)?;
                let (r, s) = s.as_ref().split_at(s.as_ref().len() / 2);
                let mut inner = Vec::new();
                put_mpint(&mut inner, r);
                put_mpint(&mut inner, s);
                put_string(&mut out, name.as_bytes());
                put_string(&mut out, &inner);
            }
            Signer::Rsa(kp) => {
                let (name, alg): (&[u8], &'static dyn sig::RsaEncoding) =
                    if flags & FLAG_RSA_SHA2_512 != 0 {
                        (b"rsa-sha2-512", &sig::RSA_PKCS1_SHA512)
                    } else if flags & FLAG_RSA_SHA2_256 != 0 {
                        (b"rsa-sha2-256", &sig::RSA_PKCS1_SHA256)
                    } else {
                        return Err(SshError::Unsupported("SHA-1 RSA signatures (ssh-rsa)"));
                    };
                let mut s = vec![0u8; kp.public_modulus_len()];
                kp.sign(alg, &rng, data, &mut s)
                    .map_err(|_| SshError::Sign)?;
                put_string(&mut out, name);
                put_string(&mut out, &s);
            }
        }
        Ok(out)
    }
}

/// A new key, as an SSH key item stores it.
pub struct Generated {
    pub private_openssh: Zeroizing<String>,
    pub public_openssh: String,
    pub fingerprint: String,
}

/// A new Ed25519 key.
pub fn generate_ed25519(comment: &str) -> Result<Generated> {
    let seed = Zeroizing::new(passw0rd_crypto::random_array::<32>().map_err(|_| SshError::Sign)?);
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed[..]).map_err(|_| SshError::Sign)?;
    let mut public = [0u8; 32];
    public.copy_from_slice(kp.public_key().as_ref());
    let data = KeypairData::Ed25519(Ed25519Keypair {
        public: Ed25519PublicKey(public),
        private: Ed25519PrivateKey::from_bytes(&seed),
    });
    let key = PrivateKey::new(data, comment).map_err(|e| SshError::Invalid(e.to_string()))?;
    Ok(Generated {
        private_openssh: key
            .to_openssh(LineEnding::LF)
            .map_err(|e| SshError::Invalid(e.to_string()))?,
        public_openssh: key
            .public_key()
            .to_openssh()
            .map_err(|e| SshError::Invalid(e.to_string()))?,
        fingerprint: sha256_fingerprint(&key)?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use aws_lc_rs::signature::UnparsedPublicKey;

    use super::*;

    #[test]
    fn modulo_matches_small_numbers() {
        assert_eq!(modulo(&[0x01, 0x00], &[0x07]), vec![4]);
        assert_eq!(modulo(&[0xFF, 0xFF, 0xFF], &[0x01, 0x00]), vec![0x00, 0xFF]);
        assert_eq!(
            modulo(&[0x12, 0x34, 0x56], &[0x12, 0x34, 0x56]),
            vec![0, 0, 0]
        );
        assert_eq!(minus_one(&[0x01, 0x00]), vec![0x00, 0xFF]);
    }

    #[test]
    fn generated_ed25519_signs_verifiably() {
        let g = generate_ed25519("me@pc").unwrap();
        assert!(
            g.private_openssh
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert!(g.public_openssh.starts_with("ssh-ed25519 "));
        assert!(g.fingerprint.starts_with("SHA256:"));
        let key = load(&g.private_openssh, "me").unwrap();
        let blob = key.sign(b"data", 0).unwrap();
        // string "ssh-ed25519" (4 + 11), string sig (4 + 64).
        let sig = &blob[4 + 11 + 4..];
        let public = &key.public_blob[key.public_blob.len() - 32..];
        UnparsedPublicKey::new(&sig::ED25519, public)
            .verify(b"data", sig)
            .unwrap();
        assert_eq!(describe(&g.private_openssh).unwrap().1, g.fingerprint);
    }

    /// A 2048-bit RSA key made with `ssh-keygen -t rsa -b 2048 -N ""` (test only).
    const RSA_KEY: &str = include_str!("../tests/rsa_test_key");

    #[test]
    fn rsa_key_loads_and_signs_with_sha2() {
        let key = load(RSA_KEY, "rsa").unwrap();
        let blob = key.sign(b"hello", FLAG_RSA_SHA2_256).unwrap();
        assert!(blob[4..].starts_with(b"rsa-sha2-256"));
        assert!(key.sign(b"hello", 0).is_err());
    }
}
