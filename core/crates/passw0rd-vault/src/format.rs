//! The `.pw0vault` file format, version 1. Normative description: `docs/FORMAT-pw0vault.md`.
//!
//! ```text
//! file   = "PW0VAULT" | version:u16le | header_len:u32le | header | body
//! header = protobuf FileHeader (vault id, Argon2id params, key slots, body salt, generation)
//! body   = chunk*      ChaCha20-Poly1305 STREAM over the protobuf VaultDocument
//!
//! vault_key  = 32 random bytes, fixed for the life of the vault
//! slot KEK   = HKDF(Argon2id(password) | recovery key, salt = vault_id, info = per-kind label)
//! slot       = AEAD(KEK, nonce, vault_key, aad = "PW0VAULT" | vault_id | kind)
//! body_key   = HKDF(vault_key, salt = body_salt (fresh per save), info = "pw0vault/v1/body")
//! chunk i    = AEAD(body_key, nonce = last_flag:u32be | i:u64be, chunk, aad = SHA-256(file[..body]))
//! ```

use passw0rd_crypto::kdf::{self, Argon2Params};
use passw0rd_crypto::{ProtectedKey, Zeroizing, aead, fill_random, random_array, sha256};
use passw0rd_proto::v1::VaultDocument;
use prost::Message;

use crate::{Result, VaultError};

pub const MAGIC: &[u8; 8] = b"PW0VAULT";
pub const FORMAT_VERSION: u16 = 1;
const PREAMBLE_LEN: usize = 8 + 2 + 4;
const MAX_HEADER_LEN: usize = 64 * 1024;
pub const CHUNK_SIZE: u32 = 64 * 1024;
const MAX_BODY_LEN: usize = 1 << 31;
const SALT_LEN: usize = 32;
const WRAPPED_LEN: usize = 32 + aead::TAG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SlotKind {
    Unspecified = 0,
    Password = 1,
    Recovery = 2,
    /// Password and a YubiKey's HMAC-SHA1 answer to the slot's challenge.
    PasswordYubiKey = 3,
    /// Password and a FIDO2 security key's PRF output for the slot's input.
    PasswordFido2 = 4,
    /// Password and a secret that this PC's TPM releases only for a value derived from the
    /// password: the file opens only on this PC (and with the recovery key anywhere), and every
    /// wrong password counts towards the TPM's lockout.
    PasswordDevice = 5,
}

impl SlotKind {
    fn info(self) -> &'static [u8] {
        match self {
            Self::Password => b"pw0vault/v1/slot/password",
            Self::Recovery => b"pw0vault/v1/slot/recovery",
            Self::PasswordYubiKey => b"pw0vault/v1/slot/password+yubikey",
            Self::PasswordFido2 => b"pw0vault/v1/slot/password+fido2",
            Self::PasswordDevice => b"pw0vault/v1/slot/password+device",
            Self::Unspecified => b"pw0vault/v1/slot/unspecified",
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct KdfParams {
    #[prost(uint32, tag = "1")]
    pub memory_kib: u32,
    #[prost(uint32, tag = "2")]
    pub iterations: u32,
    #[prost(uint32, tag = "3")]
    pub parallelism: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub salt: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct KeySlot {
    #[prost(enumeration = "SlotKind", tag = "1")]
    pub kind: i32,
    #[prost(bytes = "vec", tag = "2")]
    pub nonce: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub wrapped: Vec<u8>,
    /// Hardware slots: what the key is asked, and which key.
    #[prost(message, optional, tag = "4")]
    pub hardware: Option<crate::local_unlock::HardwareChallenge>,
    /// [`SlotKind::PasswordDevice`]: the TPM key and the secret sealed to it.
    #[prost(message, optional, tag = "5")]
    pub device: Option<DeviceSeal>,
}

/// A secret sealed to a TPM key of this PC's user (Microsoft Platform Crypto Provider), whose use
/// needs [`device_auth`] of the password.
#[derive(Clone, PartialEq, prost::Message)]
pub struct DeviceSeal {
    #[prost(string, tag = "1")]
    pub key_name: String,
    #[prost(bytes = "vec", tag = "2")]
    pub sealed: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct FileHeader {
    #[prost(string, tag = "1")]
    pub vault_id: String,
    #[prost(message, optional, tag = "2")]
    pub kdf: Option<KdfParams>,
    #[prost(message, repeated, tag = "3")]
    pub slots: Vec<KeySlot>,
    #[prost(bytes = "vec", tag = "4")]
    pub body_salt: Vec<u8>,
    #[prost(uint32, tag = "5")]
    pub chunk_size: u32,
    #[prost(int64, tag = "6")]
    pub saved_at: i64,
    #[prost(uint64, tag = "7")]
    pub generation: u64,
}

impl FileHeader {
    pub fn argon2(&self) -> Result<(Argon2Params, &[u8])> {
        let k = self
            .kdf
            .as_ref()
            .ok_or(VaultError::Corrupt("missing KDF"))?;
        let params = Argon2Params::new(k.memory_kib, k.iterations, k.parallelism)
            .map_err(|_| VaultError::Corrupt("KDF parameters out of range"))?;
        Ok((params, &k.salt))
    }

    fn validate(&self) -> Result<()> {
        let id_ok = self.vault_id.len() == 36
            && self
                .vault_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == '-');
        if !id_ok {
            return Err(VaultError::Corrupt("vault id"));
        }
        let (_, salt) = self.argon2()?;
        if salt.len() != SALT_LEN || self.body_salt.len() != SALT_LEN {
            return Err(VaultError::Corrupt("salt"));
        }
        if self.chunk_size != CHUNK_SIZE {
            return Err(VaultError::Corrupt("chunk size"));
        }
        if self.slots.is_empty() || self.slots.len() > 16 {
            return Err(VaultError::Corrupt("key slots"));
        }
        for s in &self.slots {
            if s.nonce.len() != aead::NONCE_LEN || s.wrapped.len() != WRAPPED_LEN {
                return Err(VaultError::Corrupt("key slot"));
            }
            let hardware = s.kind == SlotKind::PasswordYubiKey as i32
                || s.kind == SlotKind::PasswordFido2 as i32;
            if hardware && !s.hardware.as_ref().is_some_and(|h| h.challenge.len() == 32) {
                return Err(VaultError::Corrupt("hardware key slot"));
            }
            let device_ok = s.device.as_ref().is_some_and(|d| {
                !d.key_name.is_empty()
                    && d.key_name.len() <= 128
                    && !d.sealed.is_empty()
                    && d.sealed.len() <= 4096
            });
            if s.kind == SlotKind::PasswordDevice as i32 && !device_ok {
                return Err(VaultError::Corrupt("device key slot"));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn has_slot(&self, kind: SlotKind) -> bool {
        self.slots.iter().any(|s| s.kind == kind as i32)
    }
}

/// Password → slot KEK. One Argon2id computation; callers try every password slot with it.
pub fn password_kek(header: &FileHeader, password: &[u8]) -> Result<ProtectedKey<32>> {
    let ikm = password_ikm(header, password)?;
    derive_kek(&*ikm, &header.vault_id, SlotKind::Password)
}

/// Argon2id of the password with the file's parameters (shared by password and hardware slots).
pub fn password_ikm(header: &FileHeader, password: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let (params, salt) = header.argon2()?;
    let mut ikm = Zeroizing::new([0u8; 32]);
    kdf::argon2id(password, salt, params, &mut *ikm)?;
    Ok(ikm)
}

/// KEK of a password slot from [`password_ikm`].
pub fn password_kek_from(header: &FileHeader, ikm: &[u8; 32]) -> Result<ProtectedKey<32>> {
    derive_kek(ikm, &header.vault_id, SlotKind::Password)
}

/// KEK of a hardware slot: the password's Argon2id output and the key's answer together.
pub fn hardware_kek(
    header: &FileHeader,
    ikm: &[u8; 32],
    kind: SlotKind,
    response: &[u8],
) -> Result<ProtectedKey<32>> {
    let mut joined = Zeroizing::new(Vec::with_capacity(64));
    joined.extend_from_slice(ikm);
    joined.extend_from_slice(&sha256(response));
    derive_kek(&joined, &header.vault_id, kind)
}

/// The value the TPM key of a [`SlotKind::PasswordDevice`] slot needs before it releases its
/// secret, from the password's Argon2id output.
pub fn device_auth(header: &FileHeader, ikm: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut auth = Zeroizing::new([0u8; 32]);
    kdf::hkdf_sha256(
        ikm,
        header.vault_id.as_bytes(),
        b"pw0vault/v1/slot/device-auth",
        &mut *auth,
    )?;
    Ok(auth)
}

/// KEK of a [`SlotKind::PasswordDevice`] slot: the password's Argon2id output and the secret the
/// TPM released, together.
pub fn device_kek(header: &FileHeader, ikm: &[u8; 32], secret: &[u8]) -> Result<ProtectedKey<32>> {
    hardware_kek(header, ikm, SlotKind::PasswordDevice, secret)
}

pub fn recovery_kek(header: &FileHeader, recovery_key: &[u8; 32]) -> Result<ProtectedKey<32>> {
    derive_kek(recovery_key, &header.vault_id, SlotKind::Recovery)
}

fn derive_kek(ikm: &[u8], vault_id: &str, kind: SlotKind) -> Result<ProtectedKey<32>> {
    let mut err = None;
    let kek = ProtectedKey::from_fn(|out| {
        err = kdf::hkdf_sha256(ikm, vault_id.as_bytes(), kind.info(), out).err();
    });
    err.map_or(Ok(kek), |e| Err(e.into()))
}

fn slot_aad(vault_id: &str, kind: SlotKind) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + vault_id.len() + 1);
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.push(kind as u8);
    aad
}

pub fn wrap_slot(
    kek: &ProtectedKey<32>,
    vault_key: &ProtectedKey<32>,
    vault_id: &str,
    kind: SlotKind,
) -> Result<KeySlot> {
    let nonce = random_array::<{ aead::NONCE_LEN }>()?;
    let wrapped = vault_key.expose(|vk| aead::seal(kek, &nonce, &slot_aad(vault_id, kind), vk))?;
    Ok(KeySlot {
        kind: kind as i32,
        nonce: nonce.to_vec(),
        wrapped,
        hardware: None,
        device: None,
    })
}

/// Tries every slot of `kind` with `kek`.
pub fn unwrap_slots(
    header: &FileHeader,
    kek: &ProtectedKey<32>,
    kind: SlotKind,
) -> Result<ProtectedKey<32>> {
    for slot in header.slots.iter().filter(|s| s.kind == kind as i32) {
        if let Ok(vk) = unwrap_one(header, kek, slot) {
            return Ok(vk);
        }
    }
    Err(VaultError::Authentication)
}

/// Opens one slot with `kek`.
pub fn unwrap_one(
    header: &FileHeader,
    kek: &ProtectedKey<32>,
    slot: &KeySlot,
) -> Result<ProtectedKey<32>> {
    let kind = SlotKind::try_from(slot.kind).map_err(|_| VaultError::Authentication)?;
    let nonce = <[u8; aead::NONCE_LEN]>::try_from(slot.nonce.as_slice())
        .map_err(|_| VaultError::Authentication)?;
    let vk = aead::open(
        kek,
        &nonce,
        &slot_aad(&header.vault_id, kind),
        &slot.wrapped,
    )
    .map_err(|_| VaultError::Authentication)?;
    if vk.len() != 32 {
        return Err(VaultError::Authentication);
    }
    Ok(ProtectedKey::from_fn(|k| k.copy_from_slice(&vk)))
}

fn body_key(vault_key: &ProtectedKey<32>, body_salt: &[u8]) -> Result<ProtectedKey<32>> {
    let mut err = None;
    let key = ProtectedKey::from_fn(|out| {
        err = vault_key
            .expose(|vk| kdf::hkdf_sha256(vk, body_salt, b"pw0vault/v1/body", out))
            .err();
    });
    err.map_or(Ok(key), |e| Err(e.into()))
}

fn chunk_nonce(index: u64, last: bool) -> [u8; aead::NONCE_LEN] {
    let mut n = [0u8; aead::NONCE_LEN];
    n[..4].copy_from_slice(&u32::from(last).to_be_bytes());
    n[4..].copy_from_slice(&index.to_be_bytes());
    n
}

/// A parsed but still encrypted file.
#[derive(Debug, Clone)]
pub struct VaultFile {
    pub header: FileHeader,
    header_hash: [u8; 32],
    body: Vec<u8>,
}

impl VaultFile {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PREAMBLE_LEN || &bytes[..8] != MAGIC {
            return Err(VaultError::Corrupt("not a .pw0vault file"));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let header_len = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        if header_len > MAX_HEADER_LEN || bytes.len() < PREAMBLE_LEN + header_len {
            return Err(VaultError::Corrupt("header length"));
        }
        let header_end = PREAMBLE_LEN + header_len;
        let header = FileHeader::decode(&bytes[PREAMBLE_LEN..header_end])
            .map_err(|_| VaultError::Corrupt("header"))?;
        header.validate()?;
        let body = bytes[header_end..].to_vec();
        if body.len() > MAX_BODY_LEN {
            return Err(VaultError::Corrupt("body too large"));
        }
        Ok(Self {
            header,
            header_hash: sha256(&bytes[..header_end]),
            body,
        })
    }

    /// Decrypts and decodes the body with the vault key.
    pub fn decrypt(&self, vault_key: &ProtectedKey<32>) -> Result<VaultDocument> {
        let key = body_key(vault_key, &self.header.body_salt)?;
        let full = self.header.chunk_size as usize + aead::TAG_LEN;
        let mut plain = Zeroizing::new(Vec::with_capacity(self.body.len()));
        let mut rest = self.body.as_slice();
        let mut index = 0u64;
        loop {
            let last = rest.len() <= full;
            let (chunk, tail) = rest.split_at(if last { rest.len() } else { full });
            let p = aead::open(&key, &chunk_nonce(index, last), &self.header_hash, chunk)?;
            plain.extend_from_slice(&p);
            if last {
                break;
            }
            rest = tail;
            index += 1;
        }
        VaultDocument::decode(plain.as_slice()).map_err(|_| VaultError::Corrupt("document"))
    }
}

/// Serializes and encrypts a complete file.
pub fn encode_file(
    header: &FileHeader,
    vault_key: &ProtectedKey<32>,
    doc: &VaultDocument,
) -> Result<Vec<u8>> {
    header.validate()?;
    let header_bytes = header.encode_to_vec();
    let header_len =
        u32::try_from(header_bytes.len()).map_err(|_| VaultError::Corrupt("header length"))?;
    let mut out = Vec::with_capacity(PREAMBLE_LEN + header_bytes.len() + 1024);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(&header_bytes);
    let header_hash = sha256(&out);

    let plain = Zeroizing::new(doc.encode_to_vec());
    let sealed_len = plain.len() + (plain.len() / CHUNK_SIZE as usize + 1) * aead::TAG_LEN;
    if sealed_len > MAX_BODY_LEN {
        return Err(VaultError::Invalid(
            "the vault is too large (2 GiB limit)".into(),
        ));
    }
    let key = body_key(vault_key, &header.body_salt)?;
    let chunks: Vec<&[u8]> = if plain.is_empty() {
        vec![&[]]
    } else {
        plain.chunks(header.chunk_size as usize).collect()
    };
    let n = chunks.len();
    for (i, chunk) in chunks.into_iter().enumerate() {
        let sealed = aead::seal(
            &key,
            &chunk_nonce(i as u64, i + 1 == n),
            &header_hash,
            chunk,
        )?;
        out.extend_from_slice(&sealed);
    }
    Ok(out)
}

/// A header for a brand-new vault (slots added by the caller).
pub fn new_header(vault_id: String, kdf: Argon2Params) -> Result<FileHeader> {
    let mut salt = vec![0u8; SALT_LEN];
    fill_random(&mut salt)?;
    Ok(FileHeader {
        vault_id,
        kdf: Some(KdfParams {
            memory_kib: kdf.memory_kib,
            iterations: kdf.iterations,
            parallelism: kdf.parallelism,
            salt,
        }),
        slots: Vec::new(),
        body_salt: vec![0u8; SALT_LEN],
        chunk_size: CHUNK_SIZE,
        saved_at: 0,
        generation: 0,
    })
}

/// Prepares `header` for writing: fresh body salt, bumped generation, timestamp.
pub fn next_generation(header: &mut FileHeader, min_generation: u64) -> Result<()> {
    fill_random(&mut header.body_salt)?;
    header.generation = header.generation.max(min_generation) + 1;
    header.saved_at = crate::now_ms();
    Ok(())
}
