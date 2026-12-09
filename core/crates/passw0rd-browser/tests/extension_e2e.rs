//! The extension's JavaScript (under Node) → the real native-messaging host → a desktop session
//! on a test pipe. Skipped when Node is not installed.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::process::Command;
use std::sync::{Arc, Mutex};

use passw0rd_browser::channel::{KeyPair, pairing_code};
use passw0rd_browser::session::{Backend, OpError, Peer, Session};
use passw0rd_win::pipe::{self, Client};
use serde_json::{Value, json};

struct Approve {
    desktop: Vec<u8>,
    paired: Mutex<Vec<Vec<u8>>>,
    codes: Mutex<Vec<(String, String)>>,
}

impl Backend for Approve {
    fn is_paired(&self, peer: &Peer) -> bool {
        self.paired.lock().unwrap().contains(&peer.static_key)
    }
    fn still_paired(&self, peer: &Peer) -> bool {
        self.is_paired(peer)
    }
    fn pair(&self, peer: &Peer, code: &str) -> bool {
        let expected = pairing_code(&self.desktop, &peer.static_key);
        self.codes.lock().unwrap().push((code.to_owned(), expected));
        assert_eq!(peer.origin, "chrome-extension://e2e-test/");
        self.paired.lock().unwrap().push(peer.static_key.clone());
        true
    }
    fn call(&self, _peer: &Peer, op: &str, r: &Value) -> Result<Value, OpError> {
        match op {
            "echo" => Ok(json!({ "echo": r.get("x").cloned().unwrap_or(Value::Null) })),
            _ => Err(OpError::new("unknown_op", "no")),
        }
    }
}

#[test]
fn extension_code_through_the_real_host() {
    if Command::new("node").arg("--version").output().is_err() {
        // A note for whoever runs the suite without Node.
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"node not found: skipped\n");
        return;
    }
    let name = format!("passw0rd-test-ext-{}", std::process::id());
    let key = Arc::new(KeyPair::generate().unwrap());
    let backend = Arc::new(Approve {
        desktop: key.public().to_vec(),
        paired: Mutex::new(Vec::new()),
        codes: Mutex::new(Vec::new()),
    });
    let (b, k) = (Arc::clone(&backend), Arc::clone(&key));
    let _server = pipe::serve_sessions(
        &name,
        passw0rd_browser::MAX_MESSAGE,
        Arc::new(move |_c: &Client| {
            let mut s = Session::new(Arc::clone(&b), Arc::clone(&k));
            Some(Box::new(move |f: &[u8]| s.handle(f)) as pipe::Session)
        }),
    )
    .unwrap();
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../extension/test/e2e-node.mjs");
    let out = Command::new("node")
        .arg(script)
        .env(
            "PASSW0RD_TEST_NMHOST",
            env!("CARGO_BIN_EXE_passw0rd-nmhost"),
        )
        .env("PASSW0RD_NMHOST_TEST_PIPE", &name)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "node failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("E2E OK"), "{stdout}");
    // The code the extension showed is the one the desktop asked the user about.
    let shown = stdout
        .lines()
        .find_map(|l| l.strip_prefix("CODE="))
        .unwrap()
        .trim()
        .to_owned();
    let codes = backend.codes.lock().unwrap();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].0, shown);
    assert_eq!(codes[0].0, codes[0].1);
}
