//! Keys, handshake key derivation, the pairing code and the encrypted channel. The extension's
//! JavaScript (extension/src/crypto.js) mirrors this with WebCrypto; `tests/vectors.rs` pins
//! both to the same test vectors.
//!
//! With static keys E (extension) and D (desktop) and ephemeral keys e and d:
//!
//! ```text
//! transcript = SHA-256("passw0rd-browser-v1" || E || e || D || d)      (65-byte public points)
//! ikm        = ECDH(e, d) || ECDH(e, D) || ECDH(E, d)
//! okm        = HKDF-SHA-256(salt = transcript, ikm, info = "passw0rd-browser-v1 keys", 64)
//! extension → desktop key = okm[0..32], desktop → extension key = okm[32..64]
//! message n  = AES-256-GCM(key, nonce = 0u32 || n as u64 big-endian, aad = "passw0rd-browser-v1")
//! pairing    = Crockford base32 of SHA-256("passw0rd-browser-v1 pairing" || D || E)[0..10]
//! ```

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::{aead, agreement, digest, hkdf};
use zeroize::Zeroizing;

/// Length of an uncompressed P-256 public key.
pub const PUBLIC_KEY_LEN: usize = 65;
const LABEL: &[u8] = b"passw0rd-browser-v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ChannelError {
    #[error("not a valid P-256 key")]
    Key,
    #[error("the message was rejected")]
    Message,
    #[error("cryptographic failure")]
    Crypto,
}

pub type Result<T> = std::result::Result<T, ChannelError>;

/// A P-256 key pair for ECDH (static or ephemeral).
pub struct KeyPair {
    private: agreement::PrivateKey,
    public: Vec<u8>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair").finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn generate() -> Result<Self> {
        let private = agreement::PrivateKey::generate(&agreement::ECDH_P256)
            .map_err(|_| ChannelError::Crypto)?;
        Self::from(private)
    }

    /// From a 32-byte big-endian private scalar.
    pub fn from_private(bytes: &[u8]) -> Result<Self> {
        let private = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, bytes)
            .map_err(|_| ChannelError::Key)?;
        Self::from(private)
    }

    fn from(private: agreement::PrivateKey) -> Result<Self> {
        let public = private
            .compute_public_key()
            .map_err(|_| ChannelError::Crypto)?
            .as_ref()
            .to_vec();
        Ok(Self { private, public })
    }

    /// The private scalar (for storing the desktop's static key).
    pub fn private_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bin: aws_lc_rs::encoding::EcPrivateKeyBin<'static> = self
            .private
            .as_be_bytes()
            .map_err(|_| ChannelError::Crypto)?;
        Ok(Zeroizing::new(bin.as_ref().to_vec()))
    }

    /// Uncompressed public point (65 bytes).
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if peer.len() != PUBLIC_KEY_LEN {
            return Err(ChannelError::Key);
        }
        agreement::agree(
            &self.private,
            agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer),
            ChannelError::Key,
            |secret| Ok(Zeroizing::new(secret.to_vec())),
        )
    }
}

/// The two session keys of one connection.
pub struct Keys {
    extension_to_desktop: Zeroizing<[u8; 32]>,
    desktop_to_extension: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys").finish_non_exhaustive()
    }
}

impl Keys {
    /// Both keys, extension → desktop first (test vectors).
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(self.extension_to_desktop.to_vec());
        out.extend_from_slice(&*self.desktop_to_extension);
        out
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive(
    ee: &[u8],
    e_d: &[u8],
    ed: &[u8],
    publics: [&[u8]; 4], // E, e, D, d
) -> Result<Keys> {
    let mut transcript = digest::Context::new(&digest::SHA256);
    transcript.update(LABEL);
    for p in publics {
        transcript.update(p);
    }
    let salt = transcript.finish();
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ee);
    ikm.extend_from_slice(e_d);
    ikm.extend_from_slice(ed);
    let info: &[&[u8]] = &[LABEL, b" keys"];
    let mut okm = Zeroizing::new([0u8; 64]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt.as_ref())
        .extract(&ikm)
        .expand(info, Len(64))
        .and_then(|k| k.fill(&mut *okm))
        .map_err(|_| ChannelError::Crypto)?;
    let mut keys = Keys {
        extension_to_desktop: Zeroizing::new([0u8; 32]),
        desktop_to_extension: Zeroizing::new([0u8; 32]),
    };
    keys.extension_to_desktop.copy_from_slice(&okm[..32]);
    keys.desktop_to_extension.copy_from_slice(&okm[32..]);
    Ok(keys)
}

/// The desktop's side of the handshake.
pub fn desktop_keys(
    static_key: &KeyPair,
    ephemeral: &KeyPair,
    extension_static: &[u8],
    extension_ephemeral: &[u8],
) -> Result<Keys> {
    let ee = ephemeral.agree(extension_ephemeral)?;
    let e_d = static_key.agree(extension_ephemeral)?;
    let ed = ephemeral.agree(extension_static)?;
    derive(
        &ee,
        &e_d,
        &ed,
        [
            extension_static,
            extension_ephemeral,
            static_key.public(),
            ephemeral.public(),
        ],
    )
}

/// The extension's side of the handshake (the extension does this in JavaScript; tests use it).
pub fn extension_keys(
    static_key: &KeyPair,
    ephemeral: &KeyPair,
    desktop_static: &[u8],
    desktop_ephemeral: &[u8],
) -> Result<Keys> {
    let ee = ephemeral.agree(desktop_ephemeral)?;
    let e_d = ephemeral.agree(desktop_static)?;
    let ed = static_key.agree(desktop_ephemeral)?;
    derive(
        &ee,
        &e_d,
        &ed,
        [
            static_key.public(),
            ephemeral.public(),
            desktop_static,
            desktop_ephemeral,
        ],
    )
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The code both sides show while pairing ("7K2Q-9XWD-M4RT-HP3B": 80 bits).
#[must_use]
pub fn pairing_code(desktop_static: &[u8], extension_static: &[u8]) -> String {
    let mut h = digest::Context::new(&digest::SHA256);
    h.update(LABEL);
    h.update(b" pairing");
    h.update(desktop_static);
    h.update(extension_static);
    let hash = h.finish();
    let bits = hash.as_ref()[..10]
        .iter()
        .fold(0u128, |acc, b| (acc << 8) | u128::from(*b));
    let mut out = String::with_capacity(19);
    for i in 0..16 {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        let shift = 75 - 5 * i;
        out.push(char::from(CROCKFORD[((bits >> shift) & 31) as usize]));
    }
    out
}

/// One direction pair of an open session.
pub struct Channel {
    seal: aead::LessSafeKey,
    open: aead::LessSafeKey,
    sent: u64,
    received: u64,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("sent", &self.sent)
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

fn gcm(key: &[u8; 32]) -> Result<aead::LessSafeKey> {
    aead::UnboundKey::new(&aead::AES_256_GCM, key)
        .map(aead::LessSafeKey::new)
        .map_err(|_| ChannelError::Crypto)
}

fn nonce(n: u64) -> aead::Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&n.to_be_bytes());
    aead::Nonce::assume_unique_for_key(bytes)
}

impl Channel {
    /// The desktop's end: sends desktop → extension, receives extension → desktop.
    pub fn desktop(keys: &Keys) -> Result<Self> {
        Ok(Self {
            seal: gcm(&keys.desktop_to_extension)?,
            open: gcm(&keys.extension_to_desktop)?,
            sent: 0,
            received: 0,
        })
    }

    /// The extension's end.
    pub fn extension(keys: &Keys) -> Result<Self> {
        Ok(Self {
            seal: gcm(&keys.extension_to_desktop)?,
            open: gcm(&keys.desktop_to_extension)?,
            sent: 0,
            received: 0,
        })
    }

    /// Encrypts the next message; returns its number and ciphertext (with tag).
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>)> {
        let n = self.sent;
        self.sent = n.checked_add(1).ok_or(ChannelError::Crypto)?;
        let mut buf = plaintext.to_vec();
        self.seal
            .seal_in_place_append_tag(nonce(n), aead::Aad::from(LABEL), &mut buf)
            .map_err(|_| ChannelError::Crypto)?;
        Ok((n, buf))
    }

    /// Decrypts the next message; it must carry the next number in sequence.
    pub fn open(&mut self, n: u64, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if n != self.received {
            return Err(ChannelError::Message);
        }
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        let len = self
            .open
            .open_in_place(nonce(n), aead::Aad::from(LABEL), &mut buf)
            .map_err(|_| ChannelError::Message)?
            .len();
        buf.truncate(len);
        self.received = n.checked_add(1).ok_or(ChannelError::Message)?;
        Ok(buf)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree_and_messages_flow() {
        let (big_d, d) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let (big_e, e) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let desk = desktop_keys(&big_d, &d, big_e.public(), e.public()).unwrap();
        let ext = extension_keys(&big_e, &e, big_d.public(), d.public()).unwrap();
        assert_eq!(*desk.to_bytes(), *ext.to_bytes());

        let mut a = Channel::extension(&ext).unwrap();
        let mut b = Channel::desktop(&desk).unwrap();
        let (n, c) = a.seal(b"hello").unwrap();
        assert_eq!(&**b.open(n, &c).unwrap(), b"hello");
        // Replay and reordering are refused.
        assert_eq!(b.open(n, &c).unwrap_err(), ChannelError::Message);
        let (n2, mut c2) = a.seal(b"second").unwrap();
        c2[0] ^= 1;
        assert_eq!(b.open(n2, &c2).unwrap_err(), ChannelError::Message);
        let (n, c) = b.seal(b"reply").unwrap();
        assert_eq!(&**a.open(n, &c).unwrap(), b"reply");
    }

    #[test]
    fn an_impostor_without_the_static_key_derives_other_keys() {
        let (big_d, d) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let (big_e, e) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let mallory = KeyPair::generate().unwrap();
        // Mallory claims E's public key but only has her own private key.
        let desk = desktop_keys(&big_d, &d, big_e.public(), e.public()).unwrap();
        let fake = extension_keys(&mallory, &e, big_d.public(), d.public()).unwrap();
        assert_ne!(*desk.to_bytes(), *fake.to_bytes());
        // And a fake desktop without D's private key.
        let real = extension_keys(&big_e, &e, big_d.public(), d.public()).unwrap();
        let fake_desk = desktop_keys(&mallory, &d, big_e.public(), e.public()).unwrap();
        assert_ne!(*real.to_bytes(), *fake_desk.to_bytes());
    }

    #[test]
    fn keys_round_trip_and_bad_keys_fail() {
        let k = KeyPair::generate().unwrap();
        let again = KeyPair::from_private(&k.private_bytes().unwrap()).unwrap();
        assert_eq!(k.public(), again.public());
        assert_eq!(k.public().len(), PUBLIC_KEY_LEN);
        assert!(KeyPair::from_private(&[0u8; 32]).is_err());
        let other = KeyPair::generate().unwrap();
        assert!(desktop_keys(&k, &other, &[4u8; 65], other.public()).is_err());
        assert!(desktop_keys(&k, &other, &[4u8; 10], other.public()).is_err());
    }

    #[test]
    fn pairing_code_format() {
        let code = pairing_code(&[1u8; 65], &[2u8; 65]);
        assert_eq!(code.len(), 19);
        assert_eq!(code.matches('-').count(), 3);
        assert!(
            code.chars()
                .all(|c| c == '-' || CROCKFORD.contains(&(c as u8)))
        );
        assert_ne!(code, pairing_code(&[2u8; 65], &[1u8; 65]));
    }
}
