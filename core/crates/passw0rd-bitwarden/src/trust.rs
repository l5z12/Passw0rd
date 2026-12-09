//! Remembered TLS roots for self-hosted servers (trust on first use).
//!
//! Windows validates a server's certificate against the user's trusted roots. A program running
//! as the user can add to those (the prompt for the user's own root store is an ordinary window
//! it can click), and a TLS-inspecting proxy brings a root of its own. Either can then present a
//! valid-looking certificate for the user's server and read the login. So for self-hosted
//! accounts Passw0rd also remembers which root each server's chain ended at the first time, and
//! refuses a chain that ends at another one until the user accepts it.
//!
//! The root, not the server's own key: certificates are renewed with new keys every few months
//! (Let's Encrypt's default), from the same root. Bitwarden's own cloud servers aren't checked:
//! their certificates come from several authorities.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};

use crate::{BwError, Result};

/// Finds the root of the chain Windows builds for a certificate (DER) and the intermediates the
/// server sent: the root's `SubjectPublicKeyInfo` (DER) and display name.
pub type RootResolver = fn(&[u8], &[&[u8]]) -> Option<(Vec<u8>, String)>;

static RESOLVER: OnceLock<RootResolver> = OnceLock::new();

/// Turns remembering roots on; the FFI passes `passw0rd_win::tls::chain_root`. Without it (tests,
/// other platforms) nothing is remembered or checked.
pub fn set_root_resolver(resolver: RootResolver) {
    let _ = RESOLVER.set(resolver);
}

/// Text in the TLS error that marks a refused root (the error passes through rustls and reqwest
/// as a string).
const ROOT_CHANGED: &str = "passw0rd: the server's certificate root changed";

/// A server's root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedRoot {
    pub host: String,
    /// SHA-256 of the root's `SubjectPublicKeyInfo`, lowercase hex.
    pub spki_sha256: String,
    /// The root's display name.
    pub subject: String,
}

impl TrustedRoot {
    /// The key hash as `AB:CD:…`, for comparing with what an administrator sees.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let upper = self.spki_sha256.to_ascii_uppercase();
        let pairs: Vec<&str> = (0..upper.len() / 2)
            .filter_map(|i| upper.get(i * 2..i * 2 + 2))
            .collect();
        pairs.join(":")
    }
}

/// The roots of one account's servers.
#[derive(Debug, Default)]
pub struct ServerTrust {
    /// Remember and check roots (self-hosted servers only).
    enabled: bool,
    roots: Mutex<HashMap<String, TrustedRoot>>,
    /// Bumped when a root is remembered or accepted, so the owner knows to save them.
    generation: AtomicU64,
    /// The latest chain that ended at another root, for the user to look at and accept.
    refused: Mutex<Option<TrustedRoot>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

impl ServerTrust {
    #[must_use]
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            ..Self::default()
        }
    }

    /// Roots remembered earlier (from the account record).
    pub fn seed(&self, roots: Vec<TrustedRoot>) {
        let mut map = lock(&self.roots);
        for root in roots {
            map.insert(root.host.clone(), root);
        }
    }

    /// Every remembered root, by host.
    #[must_use]
    pub fn roots(&self) -> Vec<TrustedRoot> {
        let mut list: Vec<TrustedRoot> = lock(&self.roots).values().cloned().collect();
        list.sort_by(|a, b| a.host.cmp(&b.host));
        list
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// The root of a chain that was refused, if any since the last [`Self::accept_refused`].
    #[must_use]
    pub fn refused(&self) -> Option<TrustedRoot> {
        lock(&self.refused).clone()
    }

    /// The user accepted the refused root: it replaces the remembered one for its host.
    pub fn accept_refused(&self) -> Option<TrustedRoot> {
        let root = lock(&self.refused).take()?;
        lock(&self.roots).insert(root.host.clone(), root.clone());
        self.generation.fetch_add(1, Ordering::Relaxed);
        Some(root)
    }

    /// Checks (or, the first time for a host, remembers) the root of a chain that Windows has
    /// already validated.
    fn check(&self, host: &str, root_spki: &[u8], subject: String) -> bool {
        let seen = TrustedRoot {
            host: host.to_ascii_lowercase(),
            spki_sha256: hex(&passw0rd_crypto::sha256(root_spki)),
            subject,
        };
        let mut roots = lock(&self.roots);
        match roots.get(&seen.host) {
            Some(known) if known.spki_sha256 == seen.spki_sha256 => true,
            Some(_) => {
                *lock(&self.refused) = Some(seen);
                false
            }
            None => {
                roots.insert(seen.host.clone(), seen);
                self.generation.fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }

    /// The error for a failed request: [`BwError::ServerRootChanged`] when this check refused
    /// the connection, `None` otherwise.
    pub(crate) fn error_for(&self, e: &(dyn std::error::Error + 'static)) -> Option<BwError> {
        let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(e);
        while let Some(c) = cause {
            if c.to_string().contains(ROOT_CHANGED) {
                return Some(BwError::ServerRootChanged(Box::new(self.refused()?)));
            }
            cause = c.source();
        }
        None
    }
}

/// Windows' validation, then the remembered root.
#[derive(Debug)]
struct RootCheckingVerifier {
    platform: rustls_platform_verifier::Verifier,
    trust: Arc<ServerTrust>,
}

impl ServerCertVerifier for RootCheckingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self.platform.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if !self.trust.enabled {
            return Ok(verified);
        }
        let Some(resolve) = RESOLVER.get() else {
            return Ok(verified);
        };
        let chain: Vec<&[u8]> = intermediates.iter().map(|c| c.as_ref()).collect();
        let Some((spki, subject)) = resolve(end_entity.as_ref(), &chain) else {
            return Err(rustls::Error::General(
                "passw0rd: couldn't find the root of the server's certificate".into(),
            ));
        };
        if self.trust.check(&server_name.to_str(), &spki, subject) {
            Ok(verified)
        } else {
            Err(rustls::Error::General(ROOT_CHANGED.into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.platform.supported_verify_schemes()
    }
}

/// TLS 1.2+ with Windows' validation and the remembered roots. `alpn` lists the protocols to
/// offer (reqwest needs `h2` and `http/1.1` set here when it gets a ready-made config).
pub(crate) fn client_config(
    trust: &Arc<ServerTrust>,
    alpn: &[&[u8]],
) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let platform = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
        .map_err(|e| BwError::Network(format!("TLS setup: {e}")))?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| BwError::Network(format!("TLS setup: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RootCheckingVerifier {
            platform,
            trust: Arc::clone(trust),
        }))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::ServerTrust;

    #[test]
    fn first_root_is_remembered_and_another_is_refused_until_accepted() {
        let trust = ServerTrust::new(true);
        assert!(trust.check("Vault.Example.com", b"root A", "Root A".into()));
        assert_eq!(trust.generation(), 1);
        // Renewals from the same root pass without saving anything.
        assert!(trust.check("vault.example.com", b"root A", "Root A".into()));
        assert_eq!(trust.generation(), 1);
        // Another root is refused and kept for the user.
        assert!(!trust.check("vault.example.com", b"root B", "Root B".into()));
        let refused = trust.refused().unwrap_or_else(|| panic!("refused"));
        assert_eq!(refused.subject, "Root B");
        assert_eq!(refused.fingerprint().len(), 32 * 3 - 1);
        // Accepted, it replaces the old one.
        assert_eq!(
            trust.accept_refused().map(|r| r.subject),
            Some("Root B".into())
        );
        assert!(trust.check("vault.example.com", b"root B", "Root B".into()));
        assert!(!trust.check("vault.example.com", b"root A", "Root A".into()));
        assert_eq!(trust.roots().len(), 1);
    }
}
