//! Local vaults.
//!
//! * [`format`]: the `.pw0vault` file format (see `docs/FORMAT-pw0vault.md`).
//! * [`document`]: operations on a decrypted [`VaultDocument`] (items, folders, trash, search,
//!   redaction, merge).
//! * [`session`]: an open vault file: lock/unlock, atomic save with backups, external-change merge.
//! * [`local_unlock`]: device-bound PIN / Windows Hello unlock material.
//! * [`known`]: per-device record of the newest generation seen per vault (rollback detection).

pub mod document;
pub mod format;
pub mod known;
pub mod local_unlock;
pub mod recovery;
pub mod session;

use passw0rd_crypto::CryptoError;
pub use passw0rd_proto::v1::VaultDocument;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// Wrong password / PIN / recovery key, or the file was modified or corrupted. One error for
    /// all of these on purpose: the format must not act as an oracle.
    #[error("wrong password or key, or the file has been modified")]
    Authentication,
    #[error("the vault is locked")]
    Locked,
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Invalid(String),
    #[error("not a vault file, or the file is damaged ({0})")]
    Corrupt(&'static str),
    #[error("unsupported vault format version {0}; update Passw0rd")]
    UnsupportedVersion(u16),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("the file on disk was replaced or its master key was changed elsewhere; open it again")]
    Conflict,
    #[error("too many wrong PIN attempts; PIN unlock was turned off")]
    PinDisabled,
    #[error("a file already exists at that location")]
    AlreadyExists,
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    #[error("cryptography error: {0}")]
    Crypto(CryptoError),
}

impl From<CryptoError> for VaultError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Decrypt => Self::Authentication,
            other => Self::Crypto(other),
        }
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// Current time in Unix epoch milliseconds.
#[must_use]
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
