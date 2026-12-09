//! The browser integration through the C ABI, with a simulated extension on a test pipe:
//! pairing (approved through the event), matching, filling and its refusals, unpairing.
#![cfg(windows)]
#![allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::unwrap_used)]

mod common;

use std::ffi::c_void;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use common::{TempDir, call, typed};
use passw0rd_browser::channel::{Channel, KeyPair, extension_keys};
use passw0rd_core::{P0_OK, p0_init};
use passw0rd_crypto::b64;
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    AnswerBrowserPairingRequest, CreateLocalVaultRequest, EquivalentDomainSet, Event, InitConfig,
    Item, Login, LoginUri, RemovePairedBrowserRequest, Reprompt, SaveItemRequest, SecureInputRef,
    SetBrowserIntegrationRequest, UriMatch, event,
};
use passw0rd_win::pipe::PipeClient;
use prost::Message;
use serde_json::{Value, json};

static EVENTS: OnceLock<Mutex<Sender<Event>>> = OnceLock::new();

unsafe extern "C" fn on_event(_ctx: *mut c_void, data: *const u8, len: usize) {
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    if let (Ok(e), Some(tx)) = (Event::decode(bytes), EVENTS.get()) {
        let _ = tx.lock().unwrap().send(e);
    }
}

fn init_with_events(dir: &std::path::Path) -> Receiver<Event> {
    let (tx, rx) = channel();
    EVENTS.set(Mutex::new(tx)).unwrap();
    let cfg = InitConfig {
        data_dir: dir.display().to_string(),
        app_version: "test".into(),
        software_pins: true,
        test_without_windows_hello: true,
    }
    .encode_to_vec();
    assert_eq!(
        unsafe {
            p0_init(
                cfg.as_ptr(),
                cfg.len(),
                Some(on_event),
                std::ptr::null_mut(),
            )
        },
        P0_OK
    );
    rx
}

fn save(vid: &str, name: &str, uri: &str, matching: UriMatch, reprompt: bool) -> String {
    let R::ItemSaved(saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: vid.into(),
        item: Some(Item {
            name: name.into(),
            reprompt: if reprompt {
                Reprompt::Password as i32
            } else {
                0
            },
            data: Some(Data::Login(Login {
                username: format!("{name}-user"),
                password: format!("{name}-password"),
                totp: if name == "Example" {
                    "JBSWY3DPEHPK3PXP".into()
                } else {
                    String::new()
                },
                uris: vec![LoginUri {
                    uri: uri.into(),
                    r#match: matching as i32,
                }],
                ..Login::default()
            })),
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };
    saved.item.unwrap().id
}

/// The extension's side of one connection.
struct Ext {
    pipe: PipeClient,
    channel: Option<Channel>,
    next: u64,
}

impl Ext {
    fn connect(name: &str, key: &KeyPair) -> (Self, Value) {
        let mut pipe = PipeClient::connect(name, passw0rd_browser::MAX_MESSAGE).unwrap();
        let host = pipe
            .call(br#"{"t":"host","v":1,"origin":"chrome-extension://test/"}"#)
            .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&host).unwrap()["t"], "host");
        let eph = KeyPair::generate().unwrap();
        let hello: Value = serde_json::from_slice(
            &pipe
                .call(
                    json!({ "t": "hello", "v": 1, "client": "test-client-1", "name": "Test browser",
                            "static": b64::encode(key.public()), "eph": b64::encode(eph.public()) })
                    .to_string()
                    .as_bytes(),
                )
                .unwrap(),
        )
        .unwrap();
        let keys = extension_keys(
            key,
            &eph,
            &b64::decode(hello["static"].as_str().unwrap()).unwrap(),
            &b64::decode(hello["eph"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        (
            Self {
                pipe,
                channel: Some(Channel::extension(&keys).unwrap()),
                next: 1,
            },
            hello,
        )
    }

    fn call(&mut self, mut request: Value) -> Value {
        request["id"] = json!(self.next);
        self.next += 1;
        let ch = self.channel.as_mut().unwrap();
        let (n, c) = ch.seal(request.to_string().as_bytes()).unwrap();
        let reply: Value = serde_json::from_slice(
            &self
                .pipe
                .call(
                    json!({ "t": "msg", "n": n, "c": b64::encode(&c) })
                        .to_string()
                        .as_bytes(),
                )
                .unwrap(),
        )
        .unwrap();
        let plain = ch
            .open(
                reply["n"].as_u64().unwrap(),
                &b64::decode(reply["c"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
        serde_json::from_slice(&plain).unwrap()
    }
}

#[test]
fn pairing_matching_and_filling() {
    let dir = TempDir::new("browser");
    let events = init_with_events(&dir.0.join("data"));
    let pw = typed("correct horse battery staple");
    let R::CreatedVault(created) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: dir.0.join("Browser.pw0vault").display().to_string(),
        name: "Browser".into(),
        password: Some(SecureInputRef { id: pw }),
        ..Default::default()
    })) else {
        panic!()
    };
    let vid = created.vault.unwrap().id;
    let example = save(
        &vid,
        "Example",
        "https://example.com/login",
        UriMatch::Default,
        false,
    );
    let _exact = save(&vid, "Exact", "https://other.org/a", UriMatch::Exact, false);
    let protected = save(
        &vid,
        "Protected",
        "https://example.com",
        UriMatch::Default,
        true,
    );
    let _alias = save(&vid, "Alias", "example.net", UriMatch::Default, false);

    let name = format!("passw0rd-test-browser-{}", std::process::id());
    let me = std::env::current_exe().unwrap().display().to_string();
    let R::BrowserIntegrationStatus(status) =
        call(Op::SetBrowserIntegration(SetBrowserIntegrationRequest {
            enabled: true,
            default_uri_match: UriMatch::Default as i32,
            equivalent_domains: vec![EquivalentDomainSet {
                domains: vec!["example.com".into(), "example.net".into()],
            }],
            host_path: me.clone(),
            pipe_name: name.clone(),
            test_without_windows_hello: true,
            clear_clipboard_after_seconds: 0,
        }))
    else {
        panic!()
    };
    assert!(status.running, "{}", status.error);

    // First connection: not paired; pairing raises the event, approved here.
    let key = KeyPair::generate().unwrap();
    let (mut ext, hello) = Ext::connect(&name, &key);
    assert_eq!(hello["paired"], false);
    assert_eq!(ext.call(json!({ "op": "status" }))["error"], "not_paired");
    let answer = std::thread::spawn(move || {
        loop {
            match events.recv_timeout(Duration::from_secs(30)).unwrap().event {
                Some(event::Event::BrowserPairing(p)) => {
                    assert_eq!(p.origin, "chrome-extension://test/");
                    assert_eq!(p.name, "Test browser");
                    assert_eq!(p.code.len(), 19);
                    // Hello is off for tests, and the window is told so (it then warns).
                    assert!(!p.windows_hello);
                    call(Op::AnswerBrowserPairing(AnswerBrowserPairingRequest {
                        request_id: p.request_id,
                        approve: true,
                        hwnd: 0,
                    }));
                    return events;
                }
                _ => continue,
            }
        }
    });
    assert_eq!(ext.call(json!({ "op": "pair" }))["result"]["paired"], true);
    let events = answer.join().unwrap();
    // Settings is told to show the new browser.
    loop {
        if let Some(event::Event::PairedBrowsersChanged(_)) =
            events.recv_timeout(Duration::from_secs(30)).unwrap().event
        {
            break;
        }
    }

    let status = ext.call(json!({ "op": "status" }));
    assert_eq!(status["result"]["unlocked"], true, "{status}");
    assert_eq!(status["result"]["vaults"][0]["name"], "Browser");

    // Matching: domain rules, equivalent domains, exact URIs; no secrets in the list.
    let m = ext.call(json!({ "op": "match", "url": "https://www.example.com/signin" }));
    let names: Vec<&str> = m["result"]["logins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Alias", "Example", "Protected"], "{m}");
    assert!(!m.to_string().contains("password\":\"Example"));
    assert_eq!(m["result"]["logins"][1]["totp"], true);
    let m = ext.call(json!({ "op": "match", "url": "https://other.org/a" }));
    assert_eq!(m["result"]["logins"][0]["name"], "Exact");
    let m = ext.call(json!({ "op": "match", "url": "chrome://settings" }));
    assert_eq!(m["error"], "unsupported_page");

    // Filling.
    let f = ext.call(
        json!({ "op": "fill", "vault": vid, "item": example, "url": "https://example.com/x" }),
    );
    assert_eq!(f["result"]["password"], "Example-password", "{f}");
    assert_eq!(f["result"]["username"], "Example-user");
    assert_eq!(f["result"]["totp"].as_str().unwrap().len(), 6);
    let f = ext.call(
        json!({ "op": "fill", "vault": vid, "item": example, "url": "https://evil.example.org/" }),
    );
    assert_eq!(f["error"], "not_matching");
    let f = ext.call(json!({ "op": "fill", "vault": vid, "item": example, "url": "https://evil.example.org/", "picked": true }));
    assert_eq!(f["result"]["password"], "Example-password");
    let f = ext.call(
        json!({ "op": "fill", "vault": vid, "item": protected, "url": "https://example.com/" }),
    );
    assert_eq!(f["error"], "reprompt");

    // Search and generate.
    let s = ext.call(json!({ "op": "search", "query": "example", "url": "https://other.org/a" }));
    let found = s["result"]["logins"].as_array().unwrap();
    assert_eq!(found.len(), 3, "{s}");
    assert!(found.iter().all(|l| l["matches"] == false));
    let g = ext.call(json!({ "op": "generate" }));
    assert_eq!(
        g["result"]["password"].as_str().unwrap().chars().count(),
        20
    );
    assert_eq!(ext.call(json!({ "op": "teleport" }))["error"], "unknown_op");

    // View and new login bring Passw0rd up with the item open or a login started for the site.
    let shown = |events: &Receiver<Event>| loop {
        let e = events.recv_timeout(Duration::from_secs(5)).unwrap();
        if let Some(passw0rd_proto::v1::event::Event::ShowWindow(s)) = e.event {
            break s;
        }
    };
    let v = ext.call(json!({ "op": "view", "vault": vid, "item": example }));
    assert_eq!(v["ok"], true, "{v}");
    let s = shown(&events);
    assert_eq!(
        (s.reason.as_str(), s.vault_id.as_str(), s.item_id.as_str()),
        ("view", vid.as_str(), example.as_str())
    );
    let v = ext.call(json!({ "op": "view", "vault": vid, "item": "nope" }));
    assert_eq!(v["error"], "not_found");
    let n = ext.call(json!({ "op": "new_login", "url": "https://www.example.org/login?next=/x" }));
    assert_eq!(n["ok"], true, "{n}");
    let s = shown(&events);
    assert_eq!(
        (s.reason.as_str(), s.url.as_str(), s.name.as_str()),
        ("new_login", "https://www.example.org", "example.org")
    );
    let n = ext.call(json!({ "op": "new_login", "url": "file:///C:/x" }));
    assert_eq!(n["error"], "unsupported_page");
    // Copy refuses what fill refuses (nothing reaches the real clipboard here).
    let mut c = |item: &str, field: &str| {
        ext.call(json!({ "op": "copy", "vault": vid, "item": item, "field": field }))["error"]
            .clone()
    };
    assert_eq!(c(&protected, "password"), "reprompt");
    assert_eq!(c(&protected, "totp"), "reprompt");
    assert_eq!(c(&example, "notes"), "invalid");
    assert_eq!(c("nope", "password"), "not_found");

    // The next connection is paired at once; the status lists the browser.
    drop(ext);
    let (mut ext, hello) = Ext::connect(&name, &key);
    assert_eq!(hello["paired"], true);
    assert_eq!(ext.call(json!({ "op": "status" }))["ok"], true);
    let R::BrowserIntegrationStatus(status) =
        call(Op::BrowserIntegrationStatus(Default::default()))
    else {
        panic!()
    };
    assert_eq!(status.browsers.len(), 1);
    assert_eq!(status.browsers[0].origin, "chrome-extension://test/");

    // Lock from the browser locks every vault.
    let l = ext.call(json!({ "op": "lock" }));
    assert_eq!(l["result"]["locked"], 1, "{l}");
    assert_eq!(
        ext.call(json!({ "op": "status" }))["result"]["unlocked"],
        false
    );

    // Another extension key with the same client id is not paired.
    let (_other, hello) = Ext::connect(&name, &KeyPair::generate().unwrap());
    assert_eq!(hello["paired"], false);

    // Unpairing: the next connection must pair again.
    call(Op::RemovePairedBrowser(RemovePairedBrowserRequest {
        client_id: "test-client-1".into(),
    }));
    // The open connection stops working at once.
    assert_eq!(ext.call(json!({ "op": "status" }))["error"], "not_paired");
    drop(ext);
    let (_ext, hello) = Ext::connect(&name, &key);
    assert_eq!(hello["paired"], false);

    // Turning it off closes the pipe.
    let R::BrowserIntegrationStatus(status) =
        call(Op::SetBrowserIntegration(SetBrowserIntegrationRequest {
            enabled: false,
            ..Default::default()
        }))
    else {
        panic!()
    };
    assert!(!status.running);
    drop(events);
    assert!(PipeClient::connect(&name, 1024).is_err());

    // Only the configured host program may connect: anyone else is disconnected at once.
    let other = format!("{name}-strict");
    let R::BrowserIntegrationStatus(status) =
        call(Op::SetBrowserIntegration(SetBrowserIntegrationRequest {
            enabled: true,
            host_path: r"C:\Program Files\Passw0rd\passw0rd-nmhost.exe".into(),
            pipe_name: other.clone(),
            test_without_windows_hello: true,
            ..Default::default()
        }))
    else {
        panic!()
    };
    assert!(status.running);
    let mut pipe = PipeClient::connect(&other, 1024).unwrap();
    assert!(pipe.call(br#"{"t":"host"}"#).is_none());
    call(Op::SetBrowserIntegration(
        SetBrowserIntegrationRequest::default(),
    ));
    let _ = (common::expect_error, common::free_input, me);
}
