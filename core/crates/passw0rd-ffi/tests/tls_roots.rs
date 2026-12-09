//! Remembered TLS roots against a real HTTPS server (opt-in: `PASSW0RD_NET_TESTS=1`; it connects
//! to example.com, a domain reserved for examples, and sends a made-up address).
//!
//! Checks the whole path the app uses: reqwest with Passw0rd's own rustls config (HTTP/2 offered),
//! Windows' validation, Windows' chain root, remembering it, and refusing another one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use passw0rd_bitwarden::api::{Api, DeviceInfo};
use passw0rd_bitwarden::env::Environment;
use passw0rd_bitwarden::trust::{TrustedRoot, set_root_resolver};
use passw0rd_bitwarden::{BwError, auth};

#[test]
fn a_server_root_is_remembered_and_another_refused() {
    if std::env::var_os("PASSW0RD_NET_TESTS").is_none() {
        return;
    }
    set_root_resolver(|end_entity, intermediates| {
        passw0rd_win::tls::chain_root(end_entity, intermediates).map(|r| (r.spki, r.subject))
    });
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let env = Environment::self_hosted("https://example.com").unwrap();
    let device = || DeviceInfo::new(passw0rd_crypto::uuid_v4().unwrap());

    // First visit: the root is remembered (the HTTP answer itself doesn't matter).
    let api = Api::new(env.clone(), device()).unwrap();
    let first = runtime.block_on(auth::prelogin(&api, "someone@example.invalid"));
    assert!(
        !matches!(
            first,
            Err(BwError::Network(_) | BwError::ServerRootChanged(_))
        ),
        "{first:?}"
    );
    let roots = api.trust().roots();
    println!("{roots:?}");
    assert_eq!(roots.len(), 1, "{roots:?}");
    assert_eq!(roots[0].host, "example.com");
    assert!(!roots[0].subject.is_empty());

    // Another remembered root for the host: the connection is refused with the new root.
    let api = Api::new(env, device()).unwrap();
    api.trust().seed(vec![TrustedRoot {
        host: "example.com".into(),
        spki_sha256: "00".repeat(32),
        subject: "Some Other Root".into(),
    }]);
    let refused = runtime.block_on(auth::prelogin(&api, "someone@example.invalid"));
    match refused {
        Err(BwError::ServerRootChanged(root)) => {
            assert_eq!(root.subject, roots[0].subject);
            assert_eq!(root.spki_sha256, roots[0].spki_sha256);
        }
        other => panic!("expected a refused root, got {other:?}"),
    }
    // Accepting it lets the next connection through.
    assert!(api.trust().accept_refused().is_some());
    let accepted = runtime.block_on(auth::prelogin(&api, "someone@example.invalid"));
    assert!(
        !matches!(
            accepted,
            Err(BwError::Network(_) | BwError::ServerRootChanged(_))
        ),
        "{accepted:?}"
    );
}
