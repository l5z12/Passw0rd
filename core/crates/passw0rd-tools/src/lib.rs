//! Generators and one-time codes.

pub mod generator;
pub mod health;
pub mod icon;
pub mod totp;
pub mod uri_match;
pub mod wordlist;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ToolError {
    #[error("invalid generator options: {0}")]
    Options(&'static str),
    #[error("invalid TOTP configuration: {0}")]
    Totp(&'static str),
    #[error(transparent)]
    Crypto(#[from] passw0rd_crypto::CryptoError),
}

pub type Result<T> = std::result::Result<T, ToolError>;
