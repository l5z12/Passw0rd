//! KeePass KDBX databases for Passw0rd: KDBX 4.x read and write, KDBX 3.1 read (saved as 4.1).
//!
//! * [`key`]: the composite key (password, key file, KeePassXC-compatible challenge-response).
//! * [`kdf`]: AES-KDF and Argon2d/Argon2id.
//! * [`cipher`]: AES-256, Twofish and ChaCha20 for the payload; Salsa20/ChaCha20 for protected
//!   values.
//! * [`format`]: the outer file (headers, HMAC / hashed blocks, compression, inner header).
//! * [`xml`]: the XML document as a small tree, with protected values decrypted.
//! * [`map`]: the tree to and from Passw0rd's [`VaultDocument`], keeping everything Passw0rd has
//!   no field for (icons, auto-type, history, tags, ...) in `extensions`.
//! * [`placeholders`]: `{REF:…}` field references and placeholders, resolved for what Passw0rd
//!   shows, copies and fills.
//! * [`session`]: an open `.kdbx` file: unlock, save with merge of external changes, backups.
//!
//! Errors are [`passw0rd_vault::VaultError`], so the FFI treats both local formats alike.

pub mod cipher;
pub mod format;
pub mod kdf;
pub mod keeagent;
pub mod key;
pub mod map;
pub mod placeholders;
pub mod session;
pub mod vardict;
pub mod xml;

mod bytes;
mod time;

pub use passw0rd_vault::{Result, VaultDocument, VaultError};
pub use session::KdbxVault;

fn corrupt(what: &'static str) -> VaultError {
    VaultError::Corrupt(what)
}

/// Whether `bytes` start like a KeePass 2 database.
#[must_use]
pub fn is_kdbx(bytes: &[u8]) -> bool {
    bytes.len() >= 12
        && bytes[..4] == format::SIGNATURE_1.to_le_bytes()
        && bytes[4..8] == format::SIGNATURE_2.to_le_bytes()
}

/// A new KDBX 4.1 file (AES-256, Argon2id) holding `doc`'s folders and items (exports).
pub fn write_new(doc: &VaultDocument, key: &mut key::CompositeKey) -> Result<Vec<u8>> {
    let mut out = map::new_document(
        &doc.name,
        if doc.created > 0 {
            doc.created
        } else {
            passw0rd_vault::now_ms()
        },
        passw0rd_crypto::random_array()?,
    );
    out.folders.clone_from(&doc.folders);
    out.items.clone_from(&doc.items);
    let (root, binaries) = map::from_document(&out)?;
    format::write(
        &format::Database {
            settings: format::Settings::new_default()?,
            root,
            binaries,
        },
        key,
    )
}
