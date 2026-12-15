//! The composite key: master password, key file and hardware challenge-response, combined as
//! KeePass and KeePassXC do.
//!
//! * Composite = SHA-256(SHA-256(password) ‖ key-file key [‖ SHA-256(responses)]).
//! * KDBX 4 (KeePassXC): a hardware key is challenged with the KDF seed and its response joins
//!   the composite before the KDF, except with the legacy AES-KDF id, where KeePassXC ignores it.
//! * KDBX 3.1 (KeePassXC): it is challenged with the master seed and its response goes into the
//!   final key instead.
//! * An empty password is first tried as "no password", then as SHA-256("") (KeePassXC asks the
//!   same way).

use passw0rd_crypto::raw::sha256_parts;
use passw0rd_crypto::{Zeroizing, b64, ct_eq, random_array};

use crate::kdf::Kdf;
use crate::xml::{self, Element};
use crate::{Result, VaultError, corrupt};

/// Answers a hardware-key challenge (HMAC-SHA1 of the seed, 20 bytes). The driver pads the
/// challenge the way KeePassXC does.
pub type Responder = Box<dyn FnMut(&[u8]) -> Result<Zeroizing<Vec<u8>>> + Send>;

enum Base {
    Parts {
        password: Option<Zeroizing<[u8; 32]>>,
        key_file: Option<Zeroizing<[u8; 32]>>,
        /// The password was empty: try SHA-256("") if "no password" fails.
        retry_empty: bool,
    },
    /// SHA-256(password ‖ key file), restored from PIN / Windows Hello.
    Raw(Zeroizing<[u8; 32]>),
}

pub struct CompositeKey {
    base: Base,
    responder: Option<Responder>,
    /// Transformed keys by KDF parameters (the newest two).
    cache: Vec<(Kdf, Zeroizing<[u8; 32]>)>,
}

impl std::fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeKey")
            .field("hardware_key", &self.responder.is_some())
            .finish_non_exhaustive()
    }
}

impl CompositeKey {
    /// `key_file` is the content of the key file.
    pub fn new(password: Option<&[u8]>, key_file: Option<&[u8]>) -> Result<Self> {
        let key_file = key_file.map(key_file_key).transpose()?;
        let (password, retry_empty) = match password {
            Some(p) if !p.is_empty() => (Some(Zeroizing::new(sha256_parts(&[p]))), false),
            Some(_) => (None, true),
            None => (None, false),
        };
        if password.is_none() && key_file.is_none() && !retry_empty {
            return Err(VaultError::Invalid(
                "enter the master password or choose a key file".into(),
            ));
        }
        Ok(Self {
            base: Base::Parts {
                password,
                key_file,
                retry_empty,
            },
            responder: None,
            cache: Vec::new(),
        })
    }

    /// A key restored from quick-unlock material ([`Self::quick_unlock_secret`]).
    #[must_use]
    pub fn from_raw(raw: Zeroizing<[u8; 32]>) -> Self {
        Self {
            base: Base::Raw(raw),
            responder: None,
            cache: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_responder(mut self, responder: Responder) -> Self {
        self.responder = Some(responder);
        self.cache.clear();
        self
    }

    #[must_use]
    pub fn has_hardware_key(&self) -> bool {
        self.responder.is_some()
    }

    #[must_use]
    pub fn has_password(&self) -> bool {
        matches!(
            &self.base,
            Base::Parts {
                password: Some(_),
                ..
            } | Base::Raw(_)
        )
    }

    /// Whether this session knows a password part that [`Self::password_matches`] can check.
    #[must_use]
    pub fn can_verify_password(&self) -> bool {
        matches!(
            &self.base,
            Base::Parts {
                password: Some(_),
                ..
            }
        )
    }

    /// What PIN / Windows Hello keep to reopen the database: SHA-256 of the password and key
    /// file parts. `None` with a hardware key (its response depends on each file's seed).
    #[must_use]
    pub fn quick_unlock_secret(&self) -> Option<Zeroizing<[u8; 32]>> {
        if self.responder.is_some() {
            return None;
        }
        Some(self.raw(None))
    }

    /// Whether `password` is this key's password. `None` when the key has no password part
    /// (key file only, or restored from quick unlock).
    #[must_use]
    pub fn password_matches(&self, password: &[u8]) -> Option<bool> {
        match &self.base {
            Base::Parts {
                password: Some(h), ..
            } => Some(ct_eq(&h[..], &sha256_parts(&[password]))),
            Base::Parts {
                retry_empty: true, ..
            } => Some(password.is_empty()),
            _ => None,
        }
    }

    fn raw(&self, response: Option<&[u8; 32]>) -> Zeroizing<[u8; 32]> {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(3);
        match &self.base {
            Base::Raw(r) if response.is_none() => return r.clone(),
            Base::Raw(r) => parts.push(&r[..]),
            Base::Parts {
                password, key_file, ..
            } => {
                if let Some(p) = password {
                    parts.push(&p[..]);
                }
                if let Some(k) = key_file {
                    parts.push(&k[..]);
                }
            }
        }
        if let Some(r) = response {
            parts.push(&r[..]);
        }
        Zeroizing::new(sha256_parts(&parts))
    }

    /// Whether the composite has nothing in it (only an empty password so far).
    fn is_blank(&self) -> bool {
        matches!(
            &self.base,
            Base::Parts {
                password: None,
                key_file: None,
                ..
            }
        ) && self.responder.is_none()
    }

    /// Switches an empty password from "no password" to SHA-256(""). Returns whether it did.
    pub(crate) fn try_empty_password(&mut self) -> bool {
        if let Base::Parts {
            password,
            retry_empty,
            ..
        } = &mut self.base
            && *retry_empty
        {
            *password = Some(Zeroizing::new(sha256_parts(&[b""])));
            *retry_empty = false;
            self.cache.clear();
            return true;
        }
        false
    }

    /// Before the first attempt: a key that is only an empty password goes straight to
    /// SHA-256("") (KeePass needs at least one part).
    pub(crate) fn settle_blank(&mut self) {
        if self.is_blank() {
            self.try_empty_password();
        }
    }

    fn challenge(&mut self, seed: &[u8]) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let Some(r) = self.responder.as_mut() else {
            return Ok(None);
        };
        let response = r(seed)?;
        if response.is_empty() {
            return Err(VaultError::Invalid(
                "the hardware key did not answer".into(),
            ));
        }
        Ok(Some(Zeroizing::new(sha256_parts(&[&response[..]]))))
    }

    /// The KDF output for `kdf` (cached per parameters).
    pub(crate) fn transformed(&mut self, kdf: &Kdf, kdbx4: bool) -> Result<Zeroizing<[u8; 32]>> {
        if let Some((_, t)) = self.cache.iter().find(|(k, _)| k == kdf) {
            return Ok(t.clone());
        }
        let response = if kdbx4 && !kdf.is_legacy_aes() {
            self.challenge(kdf.seed())?
        } else {
            None
        };
        let raw = self.raw(response.as_deref());
        let t = kdf.transform(&raw)?;
        self.cache.retain(|(k, _)| k != kdf);
        self.cache.insert(0, (kdf.clone(), t.clone()));
        self.cache.truncate(2);
        Ok(t)
    }

    /// KDBX 3.1: the hardware key's part of the final key (challenged with the master seed).
    pub(crate) fn kdbx3_response(
        &mut self,
        master_seed: &[u8],
    ) -> Result<Option<Zeroizing<[u8; 32]>>> {
        self.challenge(master_seed)
    }
}

/// How a key change treats the key file.
pub enum KeyFileChange<'a> {
    Keep,
    Remove,
    /// The content of the new key file.
    Set(&'a [u8]),
}

impl CompositeKey {
    /// A key with the password (`Some`) and/or key file replaced, without a hardware key (the
    /// caller moves or sets it). An empty password means none.
    pub fn changed(&self, password: Option<&[u8]>, key_file: KeyFileChange<'_>) -> Result<Self> {
        let (current_password, current_key_file) = match &self.base {
            Base::Parts {
                password,
                key_file,
                retry_empty,
            } => {
                let p = if *retry_empty && password.is_none() {
                    None
                } else {
                    password.clone()
                };
                (Some(p), Some(key_file.clone()))
            }
            Base::Raw(_) => (None, None),
        };
        let password = match password {
            Some(p) if !p.is_empty() => Some(Zeroizing::new(sha256_parts(&[p]))),
            Some(_) => None,
            None => current_password.ok_or_else(|| {
                VaultError::Invalid(
                    "unlock with the master password (not PIN or Windows Hello) to change the key"
                        .into(),
                )
            })?,
        };
        let key_file = match key_file {
            KeyFileChange::Set(data) => Some(key_file_key(data)?),
            KeyFileChange::Remove => None,
            KeyFileChange::Keep => current_key_file.ok_or_else(|| {
                VaultError::Invalid(
                    "unlock with the master password (not PIN or Windows Hello) to change the key"
                        .into(),
                )
            })?,
        };
        Ok(Self {
            base: Base::Parts {
                password,
                key_file,
                retry_empty: false,
            },
            responder: None,
            cache: Vec::new(),
        })
    }

    /// Moves the hardware key out (to put it into a changed key).
    pub fn take_responder(&mut self) -> Option<Responder> {
        self.cache.clear();
        self.responder.take()
    }

    /// Whether the key has at least one part (KeePass needs one).
    #[must_use]
    pub fn has_any_part(&self) -> bool {
        self.responder.is_some()
            || match &self.base {
                Base::Parts {
                    password, key_file, ..
                } => password.is_some() || key_file.is_some(),
                Base::Raw(_) => true,
            }
    }
}

/// The 32-byte key a key file stands for (KeePass 2 rules: XML v1/v2, 32 raw bytes, 64 hex
/// characters, otherwise SHA-256 of the whole file).
pub fn key_file_key(data: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if data.is_empty() {
        return Err(VaultError::Invalid("the key file is empty".into()));
    }
    if let Some(k) = xml_key(data)? {
        return Ok(k);
    }
    if data.len() == 32 {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(data);
        return Ok(k);
    }
    if data.len() == 64
        && let Some(k) = hex32(data)
    {
        return Ok(k);
    }
    Ok(Zeroizing::new(sha256_parts(&[data])))
}

fn hex32(text: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let digits: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if digits.len() != 64 {
        return None;
    }
    let mut k = Zeroizing::new([0u8; 32]);
    for (i, pair) in digits.chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        k[i] = u8::try_from(hi * 16 + lo).ok()?;
    }
    Some(k)
}

/// `Ok(None)`: not a KeePass XML key file (hash it instead). A v2 file whose checksum does not
/// match is an error, as in KeePass.
fn xml_key(data: &[u8]) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let text = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let Ok(text) = std::str::from_utf8(text) else {
        return Ok(None);
    };
    if !text.trim_start().starts_with('<') {
        return Ok(None);
    }
    let Ok(root) = xml::parse_plain(text) else {
        return Ok(None);
    };
    if root.name != "KeyFile" {
        return Ok(None);
    }
    let version = root
        .child("Meta")
        .and_then(|m| m.child("Version"))
        .map(Element::text)
        .unwrap_or_default();
    let Some(data_el) = root.child("Key").and_then(|k| k.child("Data")) else {
        return Ok(None);
    };
    let value = data_el.text();
    if version.starts_with("2.") {
        let key = hex32(value.as_bytes()).ok_or_else(|| corrupt("key file"))?;
        if let Some(hash) = data_el.attr("Hash") {
            let want = hex_bytes(hash).ok_or_else(|| corrupt("key file"))?;
            let have = sha256_parts(&[&key[..]]);
            if want.len() != 4 || want[..] != have[..4] {
                return Err(VaultError::Invalid(
                    "the key file is damaged (its checksum does not match)".into(),
                ));
            }
        }
        return Ok(Some(key));
    }
    if version.starts_with("1.") {
        let raw = b64::decode(value.trim()).ok_or_else(|| corrupt("key file"))?;
        if raw.len() != 32 {
            return Err(corrupt("key file"));
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&raw);
        return Ok(Some(k));
    }
    Ok(None)
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A new random key file in KeePass's XML v2.0 format.
pub fn generate_key_file() -> Result<Zeroizing<Vec<u8>>> {
    let key = Zeroizing::new(random_array::<32>()?);
    let hash = sha256_parts(&[&key[..]]);
    let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02X}")).collect() };
    let groups: Vec<String> = key.chunks(4).map(&hex).collect();
    let text = Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<KeyFile>\r\n\t<Meta>\r\n\t\t<Version>2.0</Version>\r\n\t</Meta>\r\n\t<Key>\r\n\t\t<Data Hash=\"{}\">\r\n\t\t\t{}\r\n\t\t\t{}\r\n\t\t</Data>\r\n\t</Key>\r\n</KeyFile>\r\n",
        hex(&hash[..4]),
        groups[..4].join(" "),
        groups[4..].join(" "),
    ));
    Ok(Zeroizing::new(text.as_bytes().to_vec()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_file_parses_back() {
        let file = generate_key_file().unwrap();
        let k = key_file_key(&file).unwrap();
        // Changing one key digit breaks the checksum.
        let mut text = String::from_utf8(file.to_vec()).unwrap();
        let pos = text.find("\t\t\t").unwrap() + 3;
        let c = if &text[pos..=pos] == "0" { "1" } else { "0" };
        text.replace_range(pos..=pos, c);
        assert!(key_file_key(text.as_bytes()).is_err());
        assert_ne!(*k, [0u8; 32]);
    }

    #[test]
    fn raw_hex_and_hashed_key_files() {
        assert_eq!(*key_file_key(&[7u8; 32]).unwrap(), [7u8; 32]);
        assert_eq!(*key_file_key(&[b'f'; 64]).unwrap(), [0xFF; 32]);
        let other = b"any other file";
        assert_eq!(*key_file_key(other).unwrap(), sha256_parts(&[other]));
        let v1 = format!(
            "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{}</Data></Key></KeyFile>",
            b64::encode(&[3u8; 32])
        );
        assert_eq!(*key_file_key(v1.as_bytes()).unwrap(), [3u8; 32]);
    }

    #[test]
    fn composite_of_password_and_key_file() {
        let k = CompositeKey::new(Some(b"pw"), Some(&[1u8; 32])).unwrap();
        let expect = sha256_parts(&[&sha256_parts(&[b"pw"]), &[1u8; 32]]);
        assert_eq!(*k.raw(None), expect);
        assert_eq!(k.password_matches(b"pw"), Some(true));
        assert_eq!(k.password_matches(b"px"), Some(false));
        assert!(CompositeKey::new(None, None).is_err());
    }
}
