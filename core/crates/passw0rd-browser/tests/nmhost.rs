//! The native-messaging host as the browser runs it: a child process speaking the browser's
//! framing on stdin/stdout, relaying to a desktop session on a test pipe.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use passw0rd_browser::channel::{Channel, KeyPair, extension_keys};
use passw0rd_browser::session::{Backend, OpError, Peer, Session};
use passw0rd_crypto::b64;
use passw0rd_win::pipe::{self, Client};
use serde_json::{Value, json};

#[derive(Default)]
struct Approve {
    origins: Mutex<Vec<String>>,
    paired: Mutex<Vec<Vec<u8>>>,
}

impl Backend for Approve {
    fn is_paired(&self, peer: &Peer) -> bool {
        self.paired.lock().unwrap().contains(&peer.static_key)
    }
    fn still_paired(&self, peer: &Peer) -> bool {
        self.is_paired(peer)
    }
    fn pair(&self, peer: &Peer, _code: &str) -> bool {
        self.origins.lock().unwrap().push(peer.origin.clone());
        self.paired.lock().unwrap().push(peer.static_key.clone());
        true
    }
    fn call(&self, _peer: &Peer, op: &str, _r: &Value) -> Result<Value, OpError> {
        Ok(json!({ "op": op }))
    }
}

fn host(pipe: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_passw0rd-nmhost"))
        .arg("chrome-extension://testextension/")
        .arg("--parent-window=0")
        .env("PASSW0RD_NMHOST_TEST_PIPE", pipe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

fn send(child: &mut Child, msg: &Value) -> Value {
    let body = msg.to_string();
    let stdin = child.stdin.as_mut().unwrap();
    stdin.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
    stdin.write_all(body.as_bytes()).unwrap();
    stdin.flush().unwrap();
    let stdout = child.stdout.as_mut().unwrap();
    let mut len = [0u8; 4];
    stdout.read_exact(&mut len).unwrap();
    let mut reply = vec![0u8; u32::from_le_bytes(len) as usize];
    stdout.read_exact(&mut reply).unwrap();
    serde_json::from_slice(&reply).unwrap()
}

#[test]
fn relays_a_paired_session_end_to_end() {
    let name = format!("passw0rd-test-nmhost-{}", std::process::id());
    let backend = Arc::new(Approve::default());
    let key = Arc::new(KeyPair::generate().unwrap());
    let (b, k) = (Arc::clone(&backend), Arc::clone(&key));
    let _server = pipe::serve_sessions(
        &name,
        passw0rd_browser::MAX_MESSAGE,
        Arc::new(move |_client: &Client| {
            let mut s = Session::new(Arc::clone(&b), Arc::clone(&k));
            Some(Box::new(move |frame: &[u8]| s.handle(frame)) as pipe::Session)
        }),
    )
    .unwrap();

    let mut child = host(&name);
    let ext = KeyPair::generate().unwrap();
    let eph = KeyPair::generate().unwrap();
    let hello = send(
        &mut child,
        &json!({ "t": "hello", "v": 1, "client": "client-test-1", "name": "Test",
                 "static": b64::encode(ext.public()), "eph": b64::encode(eph.public()) }),
    );
    assert_eq!(hello["paired"], false, "{hello}");
    let keys = extension_keys(
        &ext,
        &eph,
        &b64::decode(hello["static"].as_str().unwrap()).unwrap(),
        &b64::decode(hello["eph"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let mut ch = Channel::extension(&keys).unwrap();
    let mut call = |child: &mut Child, req: Value| {
        let (n, c) = ch.seal(req.to_string().as_bytes()).unwrap();
        let r = send(child, &json!({ "t": "msg", "n": n, "c": b64::encode(&c) }));
        let plain = ch
            .open(
                r["n"].as_u64().unwrap(),
                &b64::decode(r["c"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
        serde_json::from_slice::<Value>(&plain).unwrap()
    };
    assert_eq!(
        call(&mut child, json!({ "id": 1, "op": "pair" }))["result"]["paired"],
        true
    );
    assert_eq!(
        call(&mut child, json!({ "id": 2, "op": "status" }))["result"]["op"],
        "status"
    );
    // The browser-given origin reached the desktop.
    assert_eq!(
        backend.origins.lock().unwrap()[0],
        "chrome-extension://testextension/"
    );
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

#[test]
fn says_so_when_passw0rd_is_not_running() {
    let mut child = host("passw0rd-test-nobody-serves-this");
    let r = send(&mut child, &json!({ "t": "hello" }));
    assert_eq!(r["error"], "not_running", "{r}");
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

/// Not a test of its own: with `PASSW0RD_TEST_SERVE_PIPE` set, this test binary serves that
/// pipe (echoing) until it is killed, standing in for the app in a process of its own.
#[test]
fn pipe_server_in_another_process() {
    let Ok(name) = std::env::var("PASSW0RD_TEST_SERVE_PIPE") else {
        return;
    };
    let _server = pipe::serve_sessions(
        &name,
        passw0rd_browser::MAX_MESSAGE,
        Arc::new(|_client: &Client| Some(Box::new(|frame: &[u8]| frame.to_vec()) as pipe::Session)),
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(120));
}

#[test]
fn goes_when_passw0rd_quits() {
    let name = format!("passw0rd-test-nmhost-quit-{}", std::process::id());
    let mut app = Command::new(std::env::current_exe().unwrap())
        .args(["pipe_server_in_another_process", "--exact", "--nocapture"])
        .env("PASSW0RD_TEST_SERVE_PIPE", &name)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while pipe::PipeClient::connect(&name, 1024).is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "the stand-in app didn't start"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let mut child = host(&name);
    // Connected: the stand-in echoes what the host relays.
    assert_eq!(send(&mut child, &json!({ "t": "ping" }))["t"], "ping");
    app.kill().unwrap();
    app.wait().unwrap();

    // The browser still holds the host's stdin open; the host leaves anyway.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("the host outlived Passw0rd");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(status.success());
}

#[test]
fn goes_when_server_stops_and_allows_immediate_toggle() {
    let name = format!("passw0rd-test-nmhost-toggle-{}", std::process::id());
    let server = pipe::serve_sessions(
        &name,
        passw0rd_browser::MAX_MESSAGE,
        Arc::new(|_client: &Client| Some(Box::new(|frame: &[u8]| frame.to_vec()) as pipe::Session)),
    )
    .unwrap();

    let mut child = host(&name);
    assert_eq!(send(&mut child, &json!({ "t": "ping" }))["t"], "ping");

    // Simulate toggling Browser integration OFF while the process stays alive and the host sits
    // idle on stdin.
    drop(server);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("the host did not exit when the pipe server stopped");
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    };
    assert!(status.success());

    // Simulate toggling Browser integration back ON immediately: must not fail with PipeError::InUse.
    let _server2 = pipe::serve_sessions(
        &name,
        passw0rd_browser::MAX_MESSAGE,
        Arc::new(|_client: &Client| Some(Box::new(|frame: &[u8]| frame.to_vec()) as pipe::Session)),
    )
    .unwrap();
    let mut child2 = host(&name);
    assert_eq!(send(&mut child2, &json!({ "t": "ping" }))["t"], "ping");
    drop(child2.stdin.take());
    assert!(child2.wait().unwrap().success());
}
