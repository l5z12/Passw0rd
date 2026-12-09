//! Bitwarden server client.
//!
//! Implemented from Bitwarden's public security whitepaper and the server's API contracts (the
//! open-source server and Vaultwarden), not from the GPL clients or the Bitwarden SDK.
//!
//! * [`env`]: server environments (US, EU, self-hosted) and URL validation.
//! * [`api`]: the HTTP client: device headers, bearer tokens with refresh, error mapping.
//! * [`auth`]: prelogin, the password grant with two-step login and new-device verification.
//! * [`auth_request`]: login with device (asking another device to approve, approving).
//! * [`keys`]: the account key hierarchy (master key → user key → private key → org keys).
//! * [`cipher`]: Bitwarden ciphers ↔ the unified [`passw0rd_proto::v1::Item`] model.
//! * [`account`]: a logged-in account: unlock, sync, item operations, offline cache.
//! * [`notifications`]: the live-update hub (SignalR over WebSocket, MessagePack).
//! * [`fingerprint`]: the account fingerprint phrase.
//! * [`webauthn`]: security keys and passkeys as a two-step login method.
//! * [`passkey_login`]: log in with a passkey (PRF unlocks the vault).
//! * [`sso`]: single sign-on, trusted devices, Key Connector, setting a first master password.
//! * [`duo`]: the Duo result (callback link) as a two-step login answer.
//! * [`send`]: Bitwarden Send (format, links, opening links shared by others).
//! * [`policies`]: organization policies that bind the account.
//! * [`events`]: organization event logs (items viewed, revealed, copied).

pub mod account;
pub mod api;
pub mod auth;
pub mod auth_request;
pub mod cipher;
pub mod duo;
pub mod env;
pub mod events;
pub mod fingerprint;
pub mod json;
pub mod keys;
pub mod login;
pub mod notifications;
pub mod passkey_login;
pub mod policies;
pub mod public;
pub mod send;
pub mod sso;
pub mod store;
pub mod time;
pub mod trust;
pub mod webauthn;

use passw0rd_crypto::CryptoError;
use passw0rd_vault::VaultError;

/// Version reported in `Bitwarden-Client-Version`. The server gates item types and formats on it;
/// this is the newest client behaviour Passw0rd implements (all item types up to passports).
pub const COMPATIBLE_CLIENT_VERSION: &str = "2026.2.0";

#[derive(Debug, thiserror::Error)]
pub enum BwError {
    /// A message from the server, safe to show (e.g. "Username or password is incorrect").
    #[error("{0}")]
    Server(String),
    #[error("could not reach the server ({0})")]
    Network(String),
    /// A self-hosted server's certificate chain now ends at another root than before
    /// ([`crate::trust`]): someone may be intercepting the connection.
    #[error(
        "the certificate of {} now comes from another root certificate, \u{201c}{}\u{201d}. Someone may be intercepting the connection, or the server changed certificate authority",
        .0.host,
        .0.subject
    )]
    ServerRootChanged(Box<crate::trust::TrustedRoot>),
    #[error("unexpected response from the server ({0})")]
    Protocol(String),
    /// The session is no longer valid; the user has to log in again.
    #[error("you have been logged out; log in again ({0})")]
    LoggedOut(String),
    #[error("wrong master password")]
    WrongPassword,
    #[error("{0}")]
    Invalid(String),
    #[error("not found")]
    NotFound,
    #[error("the account is locked")]
    Locked,
    #[error("you do not have permission to {0}")]
    Forbidden(&'static str),
    #[error("{0}")]
    Unsupported(String),
    /// The user cancelled a system prompt (security key, Windows Hello).
    #[error("{0}")]
    Cancelled(String),
    #[error("cryptography error: {0}")]
    Crypto(CryptoError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl From<CryptoError> for BwError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

pub type Result<T> = std::result::Result<T, BwError>;
