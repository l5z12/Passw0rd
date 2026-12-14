//! Windows-specific security primitives.
//!
//! On non-Windows hosts (used only to run portable unit tests and fuzzers) every function is a
//! no-op or reports "unavailable".

#[cfg(windows)]
mod sys;

#[forbid(unsafe_code)]
pub mod accent;
pub mod clipboard;
pub mod clock;
pub mod codeintegrity;
pub mod desktop_prompt;
pub mod dpapi;
pub mod hardening;
pub mod hello;
pub mod pipe;
pub mod plugin;
pub mod shell;
pub mod tls;
pub mod tpm;
pub mod webauthn;
pub mod yubikey;
