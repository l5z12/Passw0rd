//! The channel between Passw0rd's browser extension and the desktop app (docs/BROWSER.md).
//!
//! The browser starts `passw0rd-nmhost.exe` (native messaging) and talks JSON to it over
//! stdin/stdout; the host relays every message unchanged over a per-user named pipe to the
//! desktop. The host never sees anything secret: after the handshake, messages are encrypted
//! end to end between the extension and the desktop.
//!
//! * Both sides have a static P-256 key: the desktop's in a DPAPI-protected file, the
//!   extension's non-extractable in the browser profile. **Pairing** binds them once: both show
//!   a code derived from the two public keys and the user approves in the desktop app.
//! * Every connection does a handshake with fresh ephemeral keys on both sides. The session
//!   keys come from three ECDH results (ephemeral–ephemeral, extension ephemeral–desktop
//!   static, extension static–desktop ephemeral), so only the paired desktop and the paired
//!   extension can read or write the session, and old sessions stay secret if a static key
//!   leaks later.
//! * Messages are AES-256-GCM with a counter per direction; a replayed, reordered or altered
//!   message ends the session.

pub mod channel;
pub mod session;

/// Protocol version in the handshake.
pub const VERSION: u64 = 1;

/// Prefix of the per-user pipe name (`passw0rd-browser-<user SID>`).
pub const PIPE_PREFIX: &str = "passw0rd-browser";

/// Largest message either way. Chrome refuses messages from a host above 1 MiB.
pub const MAX_MESSAGE: usize = 1024 * 1024;
