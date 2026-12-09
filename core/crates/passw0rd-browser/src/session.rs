//! One connection from the extension, as the desktop sees it. Frames are JSON:
//!
//! * `{"t":"host","origin":…}`: sent by the native-messaging host first (which extension the
//!   browser started it for; shown while pairing, not trusted for anything else).
//! * `{"t":"hello","v":1,"client":…,"name":…,"static":…,"eph":…}` → `{"t":"hello","v":1,
//!   "static":…,"eph":…,"paired":…}`: the handshake (keys base64, uncompressed P-256).
//! * `{"t":"msg","n":…,"c":…}` both ways: an encrypted request `{"id":…,"op":…,…}` or its
//!   answer `{"id":…,"ok":true,"result":…}` / `{"id":…,"ok":false,"error":…,"message":…}`.
//! * `{"t":"error","error":…,"message":…}`: a frame that could not be handled. A message that
//!   fails to decrypt ends the session (the extension reconnects and does a new handshake).
//!
//! Until the client is paired only `pair` (and `ping`) are answered.

use std::sync::Arc;

use passw0rd_crypto::b64;
use serde_json::{Value, json};

use crate::channel::{self, Channel, KeyPair};

/// The extension on the other end, as it introduced itself in the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Random id the extension made when it was installed.
    pub client_id: String,
    /// What the extension calls itself ("Chrome", "Firefox", …).
    pub name: String,
    /// What the native-messaging host was told by the browser ("chrome-extension://…/" or the
    /// Firefox extension id).
    pub origin: String,
    /// The extension's static public key.
    pub static_key: Vec<u8>,
}

/// An operation's failure: a stable code for the extension and a sentence for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpError {
    pub code: &'static str,
    pub message: String,
}

impl OpError {
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// What the desktop does for a session.
pub trait Backend: Send + Sync {
    /// The client was paired before with this static key.
    fn is_paired(&self, peer: &Peer) -> bool;
    /// The pairing [`Backend::is_paired`] or [`Backend::pair`] found still stands: the user can
    /// remove it while a connection is open. Checked before every message, so it should be cheap.
    fn still_paired(&self, peer: &Peer) -> bool;
    /// Asks the user to approve pairing (blocks until they answer or it times out).
    fn pair(&self, peer: &Peer, code: &str) -> bool;
    /// Runs an operation for a paired client.
    fn call(&self, peer: &Peer, op: &str, request: &Value) -> Result<Value, OpError>;
}

enum State {
    Waiting,
    Open {
        channel: Channel,
        peer: Peer,
        paired: bool,
        code: String,
    },
    Closed,
}

/// Answers are kept below this so they fit Chrome's limit after base64 and framing.
const MAX_ANSWER: usize = 700 * 1024;

pub struct Session<B: Backend + ?Sized> {
    backend: Arc<B>,
    key: Arc<KeyPair>,
    origin: String,
    state: State,
}

fn error(code: &str, message: &str) -> Vec<u8> {
    json!({ "t": "error", "error": code, "message": message })
        .to_string()
        .into_bytes()
}

fn text(v: &Value, key: &str, max: usize) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

fn valid_client_id(id: &str) -> bool {
    (8..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl<B: Backend + ?Sized> Session<B> {
    pub fn new(backend: Arc<B>, key: Arc<KeyPair>) -> Self {
        Self {
            backend,
            key,
            origin: String::new(),
            state: State::Waiting,
        }
    }

    /// Whether the session ended (a rejected message); the connection should be closed.
    #[must_use]
    pub fn closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    /// Handles one frame and returns the reply frame.
    pub fn handle(&mut self, frame: &[u8]) -> Vec<u8> {
        if self.closed() {
            return error("closed", "The session ended; reconnect.");
        }
        let Ok(msg) = serde_json::from_slice::<Value>(frame) else {
            return error("bad_message", "Not a JSON message.");
        };
        match msg.get("t").and_then(Value::as_str) {
            Some("host") => {
                if matches!(self.state, State::Waiting) && self.origin.is_empty() {
                    self.origin = text(&msg, "origin", 200);
                }
                json!({ "t": "host" }).to_string().into_bytes()
            }
            Some("hello") => self.hello(&msg),
            Some("msg") => self.message(&msg),
            _ => error("bad_message", "Unknown message type."),
        }
    }

    fn hello(&mut self, msg: &Value) -> Vec<u8> {
        if msg.get("v").and_then(Value::as_u64) != Some(crate::VERSION) {
            return error(
                "version",
                "Update the Passw0rd extension or app; their versions don't match.",
            );
        }
        let client_id = text(msg, "client", 64);
        let key_of = |name: &str| {
            msg.get(name)
                .and_then(Value::as_str)
                .and_then(b64::decode)
                .filter(|k| k.len() == channel::PUBLIC_KEY_LEN)
                .map(|k| k.to_vec())
        };
        let (Some(static_key), Some(ephemeral)) = (key_of("static"), key_of("eph")) else {
            return error("bad_message", "Missing or invalid keys.");
        };
        if !valid_client_id(&client_id) {
            return error("bad_message", "Invalid client id.");
        }
        let Ok(ours) = KeyPair::generate() else {
            return error("internal", "Could not create a session key.");
        };
        let keys = match channel::desktop_keys(&self.key, &ours, &static_key, &ephemeral) {
            Ok(k) => k,
            Err(_) => return error("bad_message", "Invalid keys."),
        };
        let Ok(channel) = Channel::desktop(&keys) else {
            return error("internal", "Could not open the session.");
        };
        let peer = Peer {
            client_id,
            name: text(msg, "name", 100),
            origin: self.origin.clone(),
            static_key,
        };
        let paired = self.backend.is_paired(&peer);
        let code = channel::pairing_code(self.key.public(), &peer.static_key);
        self.state = State::Open {
            channel,
            peer,
            paired,
            code,
        };
        json!({
            "t": "hello",
            "v": crate::VERSION,
            "static": b64::encode(self.key.public()),
            "eph": b64::encode(ours.public()),
            "paired": paired,
        })
        .to_string()
        .into_bytes()
    }

    fn message(&mut self, msg: &Value) -> Vec<u8> {
        let State::Open {
            channel,
            peer,
            paired,
            code,
        } = &mut self.state
        else {
            return error("no_session", "Say hello first.");
        };
        let (Some(n), Some(c)) = (
            msg.get("n").and_then(Value::as_u64),
            msg.get("c").and_then(Value::as_str).and_then(b64::decode),
        ) else {
            self.state = State::Closed;
            return error("bad_message", "Malformed message.");
        };
        let Ok(plain) = channel.open(n, &c) else {
            self.state = State::Closed;
            return error("bad_message", "The message could not be verified.");
        };
        let request = serde_json::from_slice::<Value>(&plain).unwrap_or(Value::Null);
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let op = request
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or_default();
        // Removed in Passw0rd while this connection was open: it stops working now, not only on
        // the next connection.
        if *paired && !self.backend.still_paired(peer) {
            *paired = false;
        }
        let result = match op {
            "ping" => Ok(json!({ "version": crate::VERSION, "paired": *paired })),
            "pair" if *paired => Ok(json!({ "paired": true })),
            "pair" => {
                if self.backend.pair(peer, code) {
                    *paired = true;
                    Ok(json!({ "paired": true }))
                } else {
                    Err(OpError::new(
                        "denied",
                        "Pairing was not approved in Passw0rd.",
                    ))
                }
            }
            _ if !*paired => Err(OpError::new(
                "not_paired",
                "Pair the extension with Passw0rd first.",
            )),
            _ => self.backend.call(peer, op, &request),
        };
        let mut answer = match result {
            Ok(v) => json!({ "id": id, "ok": true, "result": v }),
            Err(e) => json!({ "id": id, "ok": false, "error": e.code, "message": e.message }),
        }
        .to_string()
        .into_bytes();
        if answer.len() > MAX_ANSWER {
            answer = json!({ "id": id, "ok": false, "error": "too_large", "message": "The answer is too large." })
                .to_string()
                .into_bytes();
        }
        let sealed = channel.seal(&answer);
        zeroize::Zeroize::zeroize(&mut answer);
        match sealed {
            Ok((n, c)) => json!({ "t": "msg", "n": n, "c": b64::encode(&c) })
                .to_string()
                .into_bytes(),
            Err(_) => {
                self.state = State::Closed;
                error("internal", "Could not encrypt the answer.")
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::channel::{KeyPair, extension_keys};

    #[derive(Default)]
    struct Mock {
        paired: Mutex<Vec<Vec<u8>>>,
        approve: bool,
        asked: Mutex<Vec<(Peer, String)>>,
    }

    impl Backend for Mock {
        fn is_paired(&self, peer: &Peer) -> bool {
            self.paired.lock().unwrap().contains(&peer.static_key)
        }
        fn still_paired(&self, peer: &Peer) -> bool {
            self.is_paired(peer)
        }
        fn pair(&self, peer: &Peer, code: &str) -> bool {
            self.asked
                .lock()
                .unwrap()
                .push((peer.clone(), code.to_owned()));
            if self.approve {
                self.paired.lock().unwrap().push(peer.static_key.clone());
            }
            self.approve
        }
        fn call(&self, _peer: &Peer, op: &str, request: &Value) -> Result<Value, OpError> {
            match op {
                "echo" => Ok(request.get("x").cloned().unwrap_or(Value::Null)),
                "big" => Ok(json!("x".repeat(800 * 1024))),
                _ => Err(OpError::new("unknown", "no such op")),
            }
        }
    }

    /// The extension's side, as extension/src/channel.js does it.
    struct Ext {
        key: KeyPair,
        channel: Option<Channel>,
        desktop: Vec<u8>,
        next: u64,
    }

    impl Ext {
        fn new() -> Self {
            Self {
                key: KeyPair::generate().unwrap(),
                channel: None,
                desktop: Vec::new(),
                next: 1,
            }
        }

        fn hello<B: Backend>(&mut self, s: &mut Session<B>) -> Value {
            let eph = KeyPair::generate().unwrap();
            let reply: Value = serde_json::from_slice(
                &s.handle(
                    json!({
                        "t": "hello", "v": 1, "client": "client-0001", "name": "Test\u{7}browser",
                        "static": b64::encode(self.key.public()), "eph": b64::encode(eph.public()),
                    })
                    .to_string()
                    .as_bytes(),
                ),
            )
            .unwrap();
            let desk_static = b64::decode(reply["static"].as_str().unwrap()).unwrap();
            let desk_eph = b64::decode(reply["eph"].as_str().unwrap()).unwrap();
            let keys = extension_keys(&self.key, &eph, &desk_static, &desk_eph).unwrap();
            self.channel = Some(Channel::extension(&keys).unwrap());
            self.desktop = desk_static.to_vec();
            reply
        }

        fn call<B: Backend>(&mut self, s: &mut Session<B>, request: Value) -> Value {
            let mut request = request;
            request["id"] = json!(self.next);
            self.next += 1;
            let ch = self.channel.as_mut().unwrap();
            let (n, c) = ch.seal(request.to_string().as_bytes()).unwrap();
            let frame = json!({ "t": "msg", "n": n, "c": b64::encode(&c) }).to_string();
            let reply: Value = serde_json::from_slice(&s.handle(frame.as_bytes())).unwrap();
            assert_eq!(reply["t"], "msg", "{reply}");
            let plain = ch
                .open(
                    reply["n"].as_u64().unwrap(),
                    &b64::decode(reply["c"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
            let answer: Value = serde_json::from_slice(&plain).unwrap();
            assert_eq!(answer["id"], request["id"]);
            answer
        }
    }

    fn session(mock: Mock) -> (Arc<Mock>, Session<Mock>, Arc<KeyPair>) {
        let backend = Arc::new(mock);
        let key = Arc::new(KeyPair::generate().unwrap());
        (
            Arc::clone(&backend),
            Session::new(backend, Arc::clone(&key)),
            key,
        )
    }

    #[test]
    fn pairing_then_calls() {
        let (backend, mut s, key) = session(Mock {
            approve: true,
            ..Mock::default()
        });
        s.handle(br#"{"t":"host","origin":"chrome-extension://abc/"}"#);
        let mut ext = Ext::new();
        assert_eq!(ext.hello(&mut s)["paired"], false);
        let a = ext.call(&mut s, json!({ "op": "echo", "x": 1 }));
        assert_eq!(a["error"], "not_paired");
        let a = ext.call(&mut s, json!({ "op": "ping" }));
        assert_eq!(a["result"]["paired"], false);
        let a = ext.call(&mut s, json!({ "op": "pair" }));
        assert_eq!(a["result"]["paired"], true, "{a}");
        let (peer, code) = backend.asked.lock().unwrap()[0].clone();
        assert_eq!(peer.origin, "chrome-extension://abc/");
        assert_eq!(peer.name, "Testbrowser");
        assert_eq!(code, channel::pairing_code(key.public(), ext.key.public()));
        assert_eq!(ext.desktop, key.public());
        let a = ext.call(&mut s, json!({ "op": "echo", "x": "hi" }));
        assert_eq!(a["result"], "hi");
        let a = ext.call(&mut s, json!({ "op": "nope" }));
        assert_eq!(
            (a["ok"].clone(), a["error"].clone()),
            (json!(false), json!("unknown"))
        );
        let a = ext.call(&mut s, json!({ "op": "big" }));
        assert_eq!(a["error"], "too_large");

        // A new connection of the same extension is paired at once.
        let backend2 = Arc::clone(&backend);
        let mut s2 = Session::new(backend2, Arc::clone(&key));
        assert_eq!(ext.hello(&mut s2)["paired"], true);
        assert_eq!(
            ext.call(&mut s2, json!({ "op": "echo", "x": 2 }))["result"],
            2
        );
        assert_eq!(backend.asked.lock().unwrap().len(), 1);

        // Removed in Passw0rd: the open connection stops working at once and may pair again.
        backend.paired.lock().unwrap().clear();
        assert_eq!(
            ext.call(&mut s2, json!({ "op": "echo", "x": 3 }))["error"],
            "not_paired"
        );
        assert_eq!(
            ext.call(&mut s2, json!({ "op": "ping" }))["result"]["paired"],
            false
        );
        assert_eq!(
            ext.call(&mut s2, json!({ "op": "pair" }))["result"]["paired"],
            true
        );
        assert_eq!(backend.asked.lock().unwrap().len(), 2);
    }

    #[test]
    fn denied_pairing_and_rejected_frames() {
        let (_backend, mut s, _key) = session(Mock::default());
        assert_eq!(
            serde_json::from_slice::<Value>(&s.handle(br#"{"t":"msg","n":0,"c":"AAAA"}"#)).unwrap()
                ["error"],
            "no_session"
        );
        let mut ext = Ext::new();
        ext.hello(&mut s);
        assert_eq!(ext.call(&mut s, json!({ "op": "pair" }))["error"], "denied");
        assert_eq!(
            ext.call(&mut s, json!({ "op": "echo" }))["error"],
            "not_paired"
        );

        // A replayed frame ends the session.
        let ch = ext.channel.as_mut().unwrap();
        let (n, c) = ch.seal(br#"{"id":9,"op":"ping"}"#).unwrap();
        let frame = json!({ "t": "msg", "n": n, "c": b64::encode(&c) }).to_string();
        assert_eq!(
            serde_json::from_slice::<Value>(&s.handle(frame.as_bytes())).unwrap()["t"],
            "msg"
        );
        let again: Value = serde_json::from_slice(&s.handle(frame.as_bytes())).unwrap();
        assert_eq!(again["error"], "bad_message");
        assert!(s.closed());
        let after: Value = serde_json::from_slice(&s.handle(frame.as_bytes())).unwrap();
        assert_eq!(after["error"], "closed");
    }

    #[test]
    fn handshake_input_is_checked() {
        let (_b, mut s, _k) = session(Mock::default());
        let e = KeyPair::generate().unwrap();
        let k = b64::encode(e.public());
        let cases = [
            json!({ "t": "hello", "v": 2, "client": "client-0001", "static": k, "eph": k }),
            json!({ "t": "hello", "v": 1, "client": "bad id!", "static": k, "eph": k }),
            json!({ "t": "hello", "v": 1, "client": "client-0001", "static": "AAAA", "eph": k }),
            json!({ "t": "hello", "v": 1, "client": "client-0001", "static": b64::encode(&[4u8; 65]), "eph": k }),
            json!({ "t": "nope" }),
        ];
        for c in cases {
            let r: Value = serde_json::from_slice(&s.handle(c.to_string().as_bytes())).unwrap();
            assert_eq!(r["t"], "error", "{c}");
        }
        let r: Value = serde_json::from_slice(&s.handle(b"not json")).unwrap();
        assert_eq!(r["error"], "bad_message");
    }
}
