//! Browser integration: serves `\\.\pipe\passw0rd-browser-<SID>` for Passw0rd's extension
//! (through passw0rd-nmhost.exe) and answers paired extensions from the unlocked vaults.
//!
//! * Only the configured host program may connect; pairing needs the user's approval in the app
//!   (an event answered with `AnswerBrowserPairing`), and the extension's key is remembered in
//!   `browser.bin` (DPAPI) with the desktop's own static key.
//! * With Windows Hello set up, approving also needs Hello: the "Passw0rd browser pairing" Hello
//!   key signs the pairing, and only pairings with a valid signature count. A program running as
//!   the user can press the Pair button or edit `browser.bin` (DPAPI is no barrier to it), but it
//!   can't complete a Hello face or fingerprint check. Without Hello, approval is the click alone.
//! * Extensions see item names and usernames of matching logins; a password goes out only for
//!   `fill` of a login that matches the page (or that the user picked in the extension), never
//!   for items that ask for the master password again or whose password an organization hides.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use passw0rd_bitwarden::events::kind as event_kind;
use passw0rd_browser::channel::KeyPair;
use passw0rd_browser::session::{Backend, OpError, Peer, Session};
use passw0rd_crypto::b64;
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    AnswerBrowserFillLimitRequest, AnswerBrowserPairingRequest, BrowserFillLimitEvent,
    BrowserIntegrationStatus, BrowserPairingEvent, Event, Item, LoginUri, PairedBrowser,
    PairedBrowsersChangedEvent, Reprompt, SetBrowserIntegrationRequest, ShowWindowEvent, UriMatch,
    VaultKind, VaultLockedEvent, event,
};
use passw0rd_tools::uri_match::{Equivalents, Page, Strategy};
use passw0rd_win::pipe::{self, Client, PipeError, PipeServer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::core::State;
use crate::dispatch::{Failure, invalid};
use crate::vaults::{SharedAccount, lock_account};

const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the Windows Hello prompt may take once the user chose Pair.
const PAIRING_HELLO_TIMEOUT: Duration = Duration::from_secs(120);
/// Fill limit: different logins handed to browsers without asking the user again, within
/// [`RECENT`] and within a day. People fill a few logins by hand; another program using a stolen
/// copy of the extension's key would ask for one after another.
const RECENT: Duration = Duration::from_secs(10 * 60);
const RECENT_MAX: usize = 5;
const DAY_MAX: usize = 20;
const FILL_LIMIT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESULTS: usize = 50;
const MAX_PAIRED: usize = 32;
const STORE_FILE: &str = "browser.bin";

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Clone)]
struct Paired {
    client_id: String,
    name: String,
    origin: String,
    key: Vec<u8>,
    paired_at: i64,
    last_used: i64,
    /// Windows Hello signature over [`pairing_message`] (empty when Hello wasn't set up).
    sig: Vec<u8>,
}

/// What the Hello pairing key signs: this desktop, and the extension that was approved.
fn pairing_message(desktop: &[u8], client_id: &str, extension: &[u8]) -> Vec<u8> {
    let mut m = b"passw0rd-browser-pairing-v1\0".to_vec();
    for field in [desktop, client_id.as_bytes(), extension] {
        m.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
        m.extend_from_slice(field);
    }
    m
}

/// A pairing waiting for the user.
struct PendingPairing {
    reply: mpsc::Sender<PairingReply>,
    /// What the Hello pairing key signs once the user chooses Pair; `None` without Hello.
    hello_message: Option<Vec<u8>>,
}

/// What the app's answer tells the waiting pairing thread.
enum PairingReply {
    /// The user chose Pair and Windows Hello is asking; keep waiting.
    Confirming,
    /// Paired, with the Hello signature (empty without Hello), or not.
    Final(Option<Vec<u8>>),
}

/// Waits for the app's answer: [`PAIRING_TIMEOUT`] for the click, then [`PAIRING_HELLO_TIMEOUT`]
/// once Windows Hello is asking. Returns the signature to keep if the pairing was approved.
fn wait_for_pairing(rx: &mpsc::Receiver<PairingReply>) -> Option<Vec<u8>> {
    let mut timeout = PAIRING_TIMEOUT;
    loop {
        match rx.recv_timeout(timeout) {
            Ok(PairingReply::Confirming) => timeout = PAIRING_HELLO_TIMEOUT,
            Ok(PairingReply::Final(sig)) => return sig,
            Err(_) => return None,
        }
    }
}

/// How stored pairings are checked.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verification {
    /// Windows Hello isn't set up (or a test turned it off): a listed pairing counts.
    Off,
    /// Only pairings signed by this Hello public key (PKCS#1) count; `None` while the pairing
    /// key doesn't exist yet (then none does).
    Hello(Option<Vec<u8>>),
}

impl Verification {
    fn accepts(&self, p: &Paired, desktop: &[u8]) -> bool {
        match self {
            Self::Off => true,
            Self::Hello(None) => false,
            Self::Hello(Some(public)) => passw0rd_crypto::rsa::verify_pkcs1_sha256(
                public,
                &pairing_message(desktop, &p.client_id, &p.key),
                &p.sig,
            ),
        }
    }
}

/// The desktop's static key and the paired extensions (DPAPI-sealed JSON).
struct Store {
    path: PathBuf,
    key: Arc<KeyPair>,
    paired: Vec<Paired>,
}

impl Store {
    fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(STORE_FILE);
        let parsed = std::fs::read(&path)
            .ok()
            .and_then(|sealed| passw0rd_win::dpapi::unprotect(&sealed).ok())
            .and_then(|plain| serde_json::from_slice::<Value>(&plain).ok());
        let key = parsed
            .as_ref()
            .and_then(|v| v.get("key").and_then(Value::as_str))
            .and_then(b64::decode)
            .and_then(|k| KeyPair::from_private(&k).ok());
        let paired = parsed
            .as_ref()
            .and_then(|v| v.get("paired").and_then(Value::as_array))
            .map(|list| {
                list.iter()
                    .filter_map(|p| {
                        Some(Paired {
                            client_id: p.get("client")?.as_str()?.to_owned(),
                            name: p.get("name")?.as_str()?.to_owned(),
                            origin: p.get("origin")?.as_str()?.to_owned(),
                            key: b64::decode(p.get("key")?.as_str()?)?.to_vec(),
                            paired_at: p.get("pairedAt")?.as_i64()?,
                            last_used: p.get("lastUsed")?.as_i64()?,
                            sig: p
                                .get("sig")
                                .and_then(Value::as_str)
                                .and_then(b64::decode)
                                .map(|s| s.to_vec())
                                .unwrap_or_default(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let fresh = key.is_none();
        let key = match key {
            Some(k) => k,
            None => KeyPair::generate().map_err(|e| e.to_string())?,
        };
        let store = Self {
            path,
            key: Arc::new(key),
            // Pairings belong to the key they were made with.
            paired: if fresh { Vec::new() } else { paired },
        };
        if fresh {
            store.save()?;
        }
        Ok(store)
    }

    fn save(&self) -> Result<(), String> {
        let private = self.key.private_bytes().map_err(|e| e.to_string())?;
        let doc = Zeroizing::new(
            json!({
                "key": b64::encode(&private),
                "paired": self.paired.iter().map(|p| json!({
                    "client": p.client_id, "name": p.name, "origin": p.origin,
                    "key": b64::encode(&p.key), "pairedAt": p.paired_at, "lastUsed": p.last_used,
                    "sig": b64::encode(&p.sig),
                })).collect::<Vec<_>>(),
            })
            .to_string(),
        );
        let sealed = passw0rd_win::dpapi::protect(doc.as_bytes()).map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        passw0rd_vault::session::write_atomic(&self.path, &sealed).map_err(|e| e.to_string())
    }
}

struct Settings {
    default_match: Strategy,
    custom: Vec<Vec<String>>,
    /// Copies made for the extension leave the clipboard after this many seconds (0: never).
    clear_clipboard_after: u32,
}

struct Shared {
    state: Weak<State>,
    store: Mutex<Store>,
    settings: Mutex<Settings>,
    pending: Mutex<HashMap<String, PendingPairing>>,
    /// False only in tests (`test_without_windows_hello`).
    use_hello: bool,
    /// The Hello pairing key's public key, once known.
    hello_key: Mutex<Option<Vec<u8>>>,
    /// Logins handed to browsers ("vault/item"), with when, for the fill limit.
    filled: Mutex<Vec<(String, Instant)>>,
    /// Fills waiting for the user to allow more: the answer channel and the Hello prompt's text.
    fill_limits: Mutex<HashMap<String, (mpsc::Sender<bool>, String)>>,
}

struct Integration {
    _server: PipeServer,
    shared: Arc<Shared>,
}

static INTEGRATION: Mutex<Option<Integration>> = Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

/// A login of an unlocked vault.
struct Login {
    vault_id: String,
    vault_name: String,
    item: Item,
    hidden: bool,
    account: Option<SharedAccount>,
    equivalents: Arc<Equivalents>,
}

struct VaultSummary {
    id: String,
    name: String,
    kind: VaultKind,
    unlocked: bool,
}

impl Shared {
    /// How pairings are checked right now: with Hello whenever it is set up.
    fn verification(&self) -> Verification {
        use passw0rd_win::hello;
        if !self.use_hello || hello::is_supported() != Ok(true) {
            return Verification::Off;
        }
        let cached = lock(&self.hello_key).clone();
        if let Some(key) = cached {
            return Verification::Hello(Some(key));
        }
        // Fail closed: if the key can't be read, no pairing counts until it can.
        let key = hello::public_key(hello::PAIRING_CREDENTIAL_NAME)
            .ok()
            .flatten();
        lock(&self.hello_key).clone_from(&key);
        Verification::Hello(key)
    }

    /// Asks Windows Hello to confirm (and sign) an approved pairing, the prompt owned by `hwnd`
    /// (the pairing window).
    fn hello_signature(&self, message: &[u8], hwnd: u64) -> Result<Vec<u8>, Failure> {
        use passw0rd_win::hello;
        let sig = {
            let _one_at_a_time = crate::core::hello_prompt();
            hello::sign_with_window(hwnd, hello::PAIRING_CREDENTIAL_NAME, message)?
        };
        // The key may have been created just now: read it again, then check what we keep.
        let key = hello::public_key(hello::PAIRING_CREDENTIAL_NAME)?
            .ok_or_else(|| invalid("the Windows Hello pairing key is missing"))?;
        if !passw0rd_crypto::rsa::verify_pkcs1_sha256(&key, message, &sig) {
            return Err(invalid("Windows Hello's signature doesn't verify"));
        }
        *lock(&self.hello_key) = Some(key);
        Ok(sig.to_vec())
    }

    /// The fill limit: a login handed out in the last day passes again; a new one passes while
    /// fewer than [`RECENT_MAX`] different logins were filled in [`RECENT`] and fewer than
    /// [`DAY_MAX`] in a day. Beyond that, the user is asked (the fill waits); allowing starts the
    /// counts again.
    fn fill_allowed(&self, state: &State, peer: &Peer, key: &str, item_name: &str) -> bool {
        let (recent, today) = {
            let mut filled = lock(&self.filled);
            match fill_counts(&mut filled, key, Instant::now()) {
                None => return true,
                Some(counts) if counts.0 < RECENT_MAX && counts.1 < DAY_MAX => {
                    filled.push((key.to_owned(), Instant::now()));
                    return true;
                }
                Some(counts) => counts,
            }
        };
        let Ok(id) = passw0rd_crypto::uuid_v4() else {
            return false;
        };
        let browser = if peer.name.is_empty() {
            "The browser".to_owned()
        } else {
            peer.name.clone()
        };
        let (tx, rx) = mpsc::channel();
        lock(&self.fill_limits).insert(
            id.clone(),
            (
                tx,
                format!(
                    "Let {browser} fill more passwords? It asked for {} different logins in 10 minutes ({today} today), now \u{201c}{item_name}\u{201d}.",
                    recent + 1
                ),
            ),
        );
        state.emit(&Event {
            event: Some(event::Event::BrowserFillLimit(BrowserFillLimitEvent {
                request_id: id.clone(),
                browser,
                recent: u32::try_from(recent).unwrap_or(u32::MAX),
                today: u32::try_from(today).unwrap_or(u32::MAX),
                item_name: item_name.to_owned(),
                windows_hello: state.hello_required(),
            })),
        });
        let allowed = rx.recv_timeout(FILL_LIMIT_TIMEOUT).unwrap_or(false);
        // Still listed: never answered (answering takes it out first).
        if lock(&self.fill_limits).remove(&id).is_some() {
            state.emit_prompt_expired(&id);
        }
        if allowed {
            let mut filled = lock(&self.filled);
            filled.clear();
            filled.push((key.to_owned(), Instant::now()));
        }
        allowed
    }

    fn state(&self) -> Result<Arc<State>, OpError> {
        self.state
            .upgrade()
            .ok_or_else(|| OpError::new("not_running", "Passw0rd is shutting down."))
    }

    fn vaults(state: &State) -> Vec<VaultSummary> {
        let v = state.vaults();
        v.ids()
            .into_iter()
            .filter_map(|id| v.info(&id).ok())
            .map(|i| VaultSummary {
                kind: i.kind(),
                id: i.id,
                name: i.name,
                unlocked: i.unlocked,
            })
            .collect()
    }

    fn logins(&self, state: &State) -> Vec<Login> {
        let custom = lock(&self.settings).custom.clone();
        let mut out = Vec::new();
        for vault in Self::vaults(state).into_iter().filter(|v| v.unlocked) {
            let (account, items) = {
                let v = state.vaults();
                match v.account(&vault.id) {
                    Some(a) => (Some(a), None),
                    // KeePass databases match and fill what field references resolve to, and
                    // leave out what KeePassXC hides from browsers.
                    None => (
                        None,
                        v.get(&vault.id).ok().and_then(|f| {
                            let p = f.placeholders();
                            let hidden = f.browser_hidden();
                            let items = &f.doc().ok()?.items;
                            Some(
                                items
                                    .iter()
                                    .filter(|i| !hidden.contains(&i.id))
                                    .map(|i| {
                                        p.as_ref()
                                            .and_then(|p| p.item(i))
                                            .unwrap_or_else(|| i.clone())
                                    })
                                    .collect(),
                            )
                        }),
                    ),
                }
            };
            let (items, equivalents, permissions): (
                Vec<Item>,
                Vec<Vec<String>>,
                Option<SharedAccount>,
            ) = match (&account, items) {
                (Some(a), _) => {
                    let g = lock_account(a);
                    let items = g.doc().map(|d| d.items.clone()).unwrap_or_default();
                    let mut eq = g.equivalent_domains();
                    eq.extend(custom.iter().cloned());
                    (items, eq, Some(Arc::clone(a)))
                }
                (None, Some(items)) => (items, custom.clone(), None),
                (None, None) => continue,
            };
            let equivalents = Arc::new(Equivalents::new(equivalents));
            for item in items {
                if item.deleted_date != 0 || !matches!(item.data, Some(Data::Login(_))) {
                    continue;
                }
                let hidden = permissions
                    .as_ref()
                    .is_some_and(|a| !lock_account(a).permissions(&item.id).view_password);
                out.push(Login {
                    vault_id: vault.id.clone(),
                    vault_name: vault.name.clone(),
                    item,
                    hidden,
                    account: account.clone(),
                    equivalents: Arc::clone(&equivalents),
                });
            }
        }
        out
    }

    fn summary(l: &Login, matches: Option<bool>, default: Strategy) -> Value {
        let Some(Data::Login(login)) = &l.item.data else {
            return Value::Null;
        };
        let mut v = json!({
            "vault": l.vault_id,
            "vaultName": l.vault_name,
            "id": l.item.id,
            "name": l.item.name,
            "username": login.username,
            "uri": website(&login.uris, default),
            "totp": !login.totp.is_empty() && !l.hidden,
            "reprompt": l.item.reprompt == Reprompt::Password as i32,
        });
        if let Some(m) = matches {
            v["matches"] = json!(m);
        }
        v
    }

    fn page_url(request: &Value) -> Result<String, OpError> {
        let url = request
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        match url::Url::parse(url) {
            Ok(u) if matches!(u.scheme(), "https" | "http") => Ok(url.to_owned()),
            _ => Err(OpError::new(
                "unsupported_page",
                "Passw0rd fills only web pages (http and https).",
            )),
        }
    }

    fn matches(&self, l: &Login, url: &str) -> bool {
        let Some(Data::Login(login)) = &l.item.data else {
            return false;
        };
        let default = lock(&self.settings).default_match;
        Page::new(url, &l.equivalents).matches_login(&login.uris, default)
    }

    fn by_name(list: &mut [(Value, String)]) {
        list.sort_by(|a, b| a.1.cmp(&b.1));
    }

    fn op_match(&self, state: &State, request: &Value) -> Result<Value, OpError> {
        let url = Self::page_url(request)?;
        let default = lock(&self.settings).default_match;
        let mut found: Vec<(Value, String)> = self
            .logins(state)
            .iter()
            .filter(|l| self.matches(l, &url))
            .map(|l| (Self::summary(l, None, default), l.item.name.to_lowercase()))
            .collect();
        Self::by_name(&mut found);
        found.truncate(MAX_RESULTS);
        Ok(
            json!({ "logins": found.into_iter().map(|f| f.0).collect::<Vec<_>>(), "locked": !Self::any_unlocked(state) }),
        )
    }

    fn op_search(&self, state: &State, request: &Value) -> Result<Value, OpError> {
        let query = request
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        if query.is_empty() {
            return Ok(json!({ "logins": [] }));
        }
        let url = Self::page_url(request).ok();
        let default = lock(&self.settings).default_match;
        let mut found: Vec<(Value, String)> = self
            .logins(state)
            .iter()
            .filter(|l| {
                let Some(Data::Login(login)) = &l.item.data else {
                    return false;
                };
                l.item.name.to_lowercase().contains(&query)
                    || login.username.to_lowercase().contains(&query)
                    || login
                        .uris
                        .iter()
                        .any(|u| u.uri.to_lowercase().contains(&query))
            })
            .map(|l| {
                let m = url.as_deref().map(|u| self.matches(l, u));
                (Self::summary(l, m, default), l.item.name.to_lowercase())
            })
            .collect();
        Self::by_name(&mut found);
        found.truncate(MAX_RESULTS);
        Ok(json!({ "logins": found.into_iter().map(|f| f.0).collect::<Vec<_>>() }))
    }

    fn op_fill(&self, state: &State, peer: &Peer, request: &Value) -> Result<Value, OpError> {
        let url = Self::page_url(request)?;
        let (vault, id) = (
            request
                .get("vault")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            request
                .get("item")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        );
        let picked = request.get("picked").and_then(Value::as_bool) == Some(true);
        let logins = self.logins(state);
        let l = logins
            .iter()
            .find(|l| l.vault_id == vault && l.item.id == id)
            .ok_or_else(|| OpError::new("not_found", "That login is not in an unlocked vault."))?;
        if l.item.reprompt == Reprompt::Password as i32 {
            return Err(OpError::new(
                "reprompt",
                "This login asks for the master password; fill or copy it from Passw0rd.",
            ));
        }
        if l.hidden {
            return Err(OpError::new(
                "hidden",
                "An organization hides this login's password.",
            ));
        }
        if !picked && !self.matches(l, &url) {
            return Err(OpError::new(
                "not_matching",
                "This login is not saved for this site.",
            ));
        }
        let Some(Data::Login(login)) = &l.item.data else {
            return Err(OpError::new("not_found", "Not a login."));
        };
        let default = lock(&self.settings).default_match;
        if insecure_fill(&url, &login.uris, &l.equivalents, default) {
            return Err(OpError::new(
                "insecure_page",
                "This login is saved for https://, but this page uses plain http://, where anyone on the network could read the password. Open the site's https:// address instead.",
            ));
        }
        if !self.fill_allowed(state, peer, &format!("{vault}/{id}"), &l.item.name) {
            return Err(OpError::new(
                "fill_limit",
                "Passw0rd didn't allow more fills right now. This many different logins in a short time needs your OK in Passw0rd.",
            ));
        }
        let totp = if login.totp.is_empty() {
            String::new()
        } else {
            passw0rd_tools::totp::Totp::parse(&login.totp)
                .and_then(|t| t.code_at(passw0rd_vault::document::unix_seconds()))
                .map(|(code, _)| code.to_string())
                .unwrap_or_default()
        };
        if let Some(a) = &l.account {
            lock_account(a).record_event(event_kind::AUTOFILLED, &l.item.id);
        }
        Ok(json!({
            "username": login.username,
            "password": login.password,
            "totp": totp,
        }))
    }

    /// The login `vault`/`item` of an unlocked vault.
    fn find<'a>(logins: &'a [Login], request: &Value) -> Result<&'a Login, OpError> {
        let field = |k: &str| request.get(k).and_then(Value::as_str).unwrap_or_default();
        let (vault, id) = (field("vault"), field("item"));
        logins
            .iter()
            .find(|l| l.vault_id == vault && l.item.id == id)
            .ok_or_else(|| OpError::new("not_found", "That login is not in an unlocked vault."))
    }

    /// Brings Passw0rd up with the login open.
    fn op_view(&self, state: &State, request: &Value) -> Result<Value, OpError> {
        let logins = self.logins(state);
        let l = Self::find(&logins, request)?;
        state.emit(&Event {
            event: Some(event::Event::ShowWindow(ShowWindowEvent {
                reason: "view".into(),
                vault_id: l.vault_id.clone(),
                item_id: l.item.id.clone(),
                ..ShowWindowEvent::default()
            })),
        });
        Ok(json!({}))
    }

    /// Brings Passw0rd up with a new login for the page's site (its origin, named after the
    /// host); the user fills in the rest there, and nothing is saved until they do.
    fn op_new_login(state: &State, request: &Value) -> Result<Value, OpError> {
        let url = Self::page_url(request)?;
        let parsed =
            url::Url::parse(&url).map_err(|e| OpError::new("unsupported_page", e.to_string()))?;
        let host = parsed.host_str().unwrap_or_default();
        let name = host.strip_prefix("www.").unwrap_or(host).to_owned();
        state.emit(&Event {
            event: Some(event::Event::ShowWindow(ShowWindowEvent {
                reason: "new_login".into(),
                url: parsed.origin().ascii_serialization(),
                name,
                ..ShowWindowEvent::default()
            })),
        });
        Ok(json!({}))
    }

    /// Copies a login's username, password or current verification code to the Windows
    /// clipboard from here, so the secret never passes through the browser. Passwords and codes
    /// count towards the fill limit (any program can read the clipboard), are kept out of
    /// clipboard history and leave the clipboard after the app's clear time.
    fn op_copy(&self, state: &State, peer: &Peer, request: &Value) -> Result<Value, OpError> {
        let field = request
            .get("field")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let logins = self.logins(state);
        let l = Self::find(&logins, request)?;
        let Some(Data::Login(login)) = &l.item.data else {
            return Err(OpError::new("not_found", "Not a login."));
        };
        let value = match field {
            "username" => Zeroizing::new(login.username.clone()),
            "password" | "totp" => {
                if l.item.reprompt == Reprompt::Password as i32 {
                    return Err(OpError::new(
                        "reprompt",
                        "This login asks for the master password; copy it from Passw0rd.",
                    ));
                }
                if l.hidden {
                    return Err(OpError::new(
                        "hidden",
                        "An organization hides this login's password.",
                    ));
                }
                let value = if field == "password" {
                    Zeroizing::new(login.password.clone())
                } else {
                    Zeroizing::new(
                        passw0rd_tools::totp::Totp::parse(&login.totp)
                            .and_then(|t| t.code_at(passw0rd_vault::document::unix_seconds()))
                            .map(|(code, _)| code.to_string())
                            .unwrap_or_default(),
                    )
                };
                if value.is_empty() {
                    let what = if field == "password" {
                        "This login has no password."
                    } else {
                        "This login has no verification code."
                    };
                    return Err(OpError::new("empty", what));
                }
                let (vault, id) = (&l.vault_id, &l.item.id);
                if !self.fill_allowed(state, peer, &format!("{vault}/{id}"), &l.item.name) {
                    return Err(OpError::new(
                        "fill_limit",
                        "Passw0rd didn't allow more copies right now. This many different logins in a short time needs your OK in Passw0rd.",
                    ));
                }
                if field == "password"
                    && let Some(a) = &l.account
                {
                    lock_account(a).record_event(event_kind::PASSWORD_COPIED, &l.item.id);
                }
                value
            }
            _ => {
                return Err(OpError::new(
                    "invalid",
                    "Copy the username, password or totp.",
                ));
            }
        };
        if value.is_empty() {
            return Err(OpError::new("empty", "This login has no username."));
        }
        let sensitive = field != "username";
        let clear = if sensitive {
            lock(&self.settings).clear_clipboard_after
        } else {
            0
        };
        crate::dispatch::copy(&value, 0, sensitive, clear)
            .map_err(|e| OpError::new("clipboard", e.message))?;
        Ok(json!({ "clearsAfter": clear }))
    }

    fn op_generate(state: &State) -> Result<Value, OpError> {
        let mut options = passw0rd_proto::v1::PasswordOptions {
            length: 20,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            min_numbers: 1,
            min_special: 1,
            avoid_ambiguous: false,
        };
        // Organization generator policies of unlocked accounts raise the options.
        let accounts: Vec<SharedAccount> = {
            let v = state.vaults();
            v.ids().iter().filter_map(|id| v.account(id)).collect()
        };
        for a in accounts {
            let policy = lock_account(&a).policies().generator();
            if let Some(p) = policy {
                passw0rd_bitwarden::policies::apply_to_password(&p, &mut options);
            }
        }
        let g = passw0rd_tools::generator::password(&passw0rd_tools::generator::PasswordOptions {
            length: options.length,
            uppercase: options.uppercase,
            lowercase: options.lowercase,
            numbers: options.numbers,
            special: options.special,
            min_numbers: options.min_numbers,
            min_special: options.min_special,
            avoid_ambiguous: options.avoid_ambiguous,
        })
        .map_err(|e| OpError::new("internal", e.to_string()))?;
        Ok(json!({ "password": g.value.as_str() }))
    }

    fn any_unlocked(state: &State) -> bool {
        Self::vaults(state).iter().any(|v| v.unlocked)
    }
}

impl Backend for Shared {
    fn is_paired(&self, peer: &Peer) -> bool {
        let verification = self.verification();
        let mut store = lock(&self.store);
        let desktop = store.key.public().to_vec();
        let Some(p) = store
            .paired
            .iter_mut()
            .find(|p| p.client_id == peer.client_id && p.key == peer.static_key)
        else {
            return false;
        };
        // An entry added to browser.bin behind Passw0rd's back (or paired before Hello was
        // required) doesn't count: the extension is asked to pair again.
        if !verification.accepts(p, &desktop) {
            return false;
        }
        p.last_used = passw0rd_vault::now_ms();
        let _ = store.save();
        true
    }

    fn still_paired(&self, peer: &Peer) -> bool {
        lock(&self.store)
            .paired
            .iter()
            .any(|p| p.client_id == peer.client_id && p.key == peer.static_key)
    }

    fn pair(&self, peer: &Peer, code: &str) -> bool {
        let Ok(state) = self.state() else {
            return false;
        };
        let Ok(id) = passw0rd_crypto::uuid_v4() else {
            return false;
        };
        let with_hello = matches!(self.verification(), Verification::Hello(_));
        // With Hello, the click may have come from another program; Hello needs the user. The app
        // asks it when answering, so the prompt belongs to the pairing window.
        let hello_message = with_hello.then(|| {
            let desktop = lock(&self.store).key.public().to_vec();
            pairing_message(&desktop, &peer.client_id, &peer.static_key)
        });
        let (tx, rx) = mpsc::channel();
        lock(&self.pending).insert(
            id.clone(),
            PendingPairing {
                reply: tx,
                hello_message,
            },
        );
        state.emit(&Event {
            event: Some(event::Event::BrowserPairing(BrowserPairingEvent {
                request_id: id.clone(),
                code: code.to_owned(),
                name: peer.name.clone(),
                origin: peer.origin.clone(),
                windows_hello: with_hello,
            })),
        });
        let sig = wait_for_pairing(&rx);
        // Still listed: never answered (answering takes it out first).
        if lock(&self.pending).remove(&id).is_some() {
            state.emit_prompt_expired(&id);
        }
        let Some(sig) = sig else {
            return false;
        };
        let mut store = lock(&self.store);
        store.paired.retain(|p| p.client_id != peer.client_id);
        let now = passw0rd_vault::now_ms();
        store.paired.push(Paired {
            client_id: peer.client_id.clone(),
            name: if peer.name.is_empty() {
                "Browser".into()
            } else {
                peer.name.clone()
            },
            origin: peer.origin.clone(),
            key: peer.static_key.clone(),
            paired_at: now,
            last_used: now,
            sig,
        });
        if store.paired.len() > MAX_PAIRED {
            store.paired.sort_by_key(|p| std::cmp::Reverse(p.last_used));
            store.paired.truncate(MAX_PAIRED);
        }
        let saved = store.save().is_ok();
        drop(store);
        // The list changed either way (status reads it from memory); Settings shows it at once.
        state.emit(&Event {
            event: Some(event::Event::PairedBrowsersChanged(
                PairedBrowsersChangedEvent {},
            )),
        });
        saved
    }

    fn call(&self, peer: &Peer, op: &str, request: &Value) -> Result<Value, OpError> {
        let state = self.state()?;
        match op {
            "status" => {
                let vaults = Self::vaults(&state);
                // The Windows accent, so the extension's pages match Windows and the app.
                let accent = passw0rd_win::accent::palette()
                    .map(|p| json!({ "base": p.base, "light": p.light, "dark": p.dark }));
                Ok(json!({
                    "accent": accent,
                    "unlocked": vaults.iter().any(|v| v.unlocked),
                    "vaults": vaults.iter().map(|v| json!({
                        "id": v.id, "name": v.name, "unlocked": v.unlocked,
                        "kind": match v.kind {
                            VaultKind::Bitwarden => "bitwarden",
                            VaultKind::Kdbx => "keepass",
                            _ => "local",
                        },
                    })).collect::<Vec<_>>(),
                }))
            }
            "show" => {
                state.emit(&Event {
                    event: Some(event::Event::ShowWindow(ShowWindowEvent {
                        reason: "unlock".into(),
                        ..ShowWindowEvent::default()
                    })),
                });
                Ok(json!({}))
            }
            "view" => self.op_view(&state, request),
            "new_login" => Self::op_new_login(&state, request),
            "copy" => self.op_copy(&state, peer, request),
            "lock" => {
                let locked = state.vaults().lock(None);
                let n = locked.len();
                for id in locked {
                    state.emit(&Event {
                        event: Some(event::Event::VaultLocked(VaultLockedEvent { vault_id: id })),
                    });
                }
                Ok(json!({ "locked": n }))
            }
            "match" => self.op_match(&state, request),
            "search" => self.op_search(&state, request),
            "fill" => self.op_fill(&state, peer, request),
            "generate" => Self::op_generate(&state),
            _ => Err(OpError::new(
                "unknown_op",
                "Update Passw0rd to use this feature.",
            )),
        }
    }
}

/// The login's first web address (`https://` assumed for one saved without a scheme), which the
/// extension uses for the site's icon; empty when it has none. Regex rules are skipped.
fn website(uris: &[LoginUri], default: Strategy) -> String {
    uris.iter()
        .filter(|u| Strategy::of(u.r#match(), default) != Strategy::Regex)
        .filter_map(|u| {
            let uri = u.uri.trim();
            let full = if uri.contains("://") {
                uri.to_owned()
            } else {
                format!("https://{uri}")
            };
            url::Url::parse(&full)
                .ok()
                .filter(|p| matches!(p.scheme(), "https" | "http") && p.host_str().is_some())
                .map(|p| p.origin().ascii_serialization())
        })
        .next()
        .unwrap_or_default()
}

fn settings_of(r: &SetBrowserIntegrationRequest) -> Settings {
    let default = match r.default_uri_match() {
        UriMatch::Default => Strategy::Domain,
        m => Strategy::of(m, Strategy::Domain),
    };
    Settings {
        default_match: default,
        custom: r
            .equivalent_domains
            .iter()
            .map(|s| s.domains.clone())
            .collect(),
        clear_clipboard_after: r.clear_clipboard_after_seconds,
    }
}

fn status() -> R {
    let integration = lock(&INTEGRATION);
    let browsers = integration
        .as_ref()
        .map(|i| {
            lock(&i.shared.store)
                .paired
                .iter()
                .map(|p| PairedBrowser {
                    client_id: p.client_id.clone(),
                    name: p.name.clone(),
                    origin: p.origin.clone(),
                    paired_at: p.paired_at,
                    last_used: p.last_used,
                })
                .collect()
        })
        .unwrap_or_default();
    R::BrowserIntegrationStatus(BrowserIntegrationStatus {
        running: integration.is_some(),
        error: if integration.is_some() {
            String::new()
        } else {
            lock(&LAST_ERROR).clone()
        },
        browsers,
    })
}

/// Where the app keeps passw0rd-nmhost.exe: next to the running program.
fn default_host_path() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("passw0rd-nmhost.exe")))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub(crate) fn set(state: &Arc<State>, r: &SetBrowserIntegrationRequest) -> Result<R, Failure> {
    let mut integration = lock(&INTEGRATION);
    if !r.enabled {
        *integration = None;
        lock(&LAST_ERROR).clear();
        drop(integration);
        return Ok(status());
    }
    if let Some(i) = integration.as_ref() {
        *lock(&i.shared.settings) = settings_of(r);
        drop(integration);
        return Ok(status());
    }
    let data_dir = state.vaults().data_dir.clone();
    let store = match Store::load(&data_dir) {
        Ok(s) => s,
        Err(e) => {
            *lock(&LAST_ERROR) = format!("Couldn't load the browser pairing data: {e}");
            drop(integration);
            return Ok(status());
        }
    };
    let host_path = if r.host_path.trim().is_empty() {
        default_host_path()
    } else {
        r.host_path.trim().to_owned()
    };
    let shared = Arc::new(Shared {
        state: Arc::downgrade(state),
        store: Mutex::new(store),
        settings: Mutex::new(settings_of(r)),
        pending: Mutex::new(HashMap::new()),
        use_hello: !r.test_without_windows_hello,
        hello_key: Mutex::new(None),
        filled: Mutex::new(Vec::new()),
        fill_limits: Mutex::new(HashMap::new()),
    });
    let factory_shared = Arc::clone(&shared);
    let factory: pipe::SessionFactory = Arc::new(move |client: &Client| {
        // Only our native-messaging host may talk to the core.
        if !client.image.eq_ignore_ascii_case(&host_path) {
            return None;
        }
        let key = Arc::clone(&lock(&factory_shared.store).key);
        let mut session = Session::new(Arc::clone(&factory_shared), key);
        Some(Box::new(move |frame: &[u8]| session.handle(frame)) as pipe::Session)
    });
    let name = if r.pipe_name.is_empty() {
        pipe::user_pipe_name(passw0rd_browser::PIPE_PREFIX)
            .ok_or_else(|| invalid("couldn't determine the current user"))?
    } else {
        r.pipe_name.clone()
    };
    match pipe::serve_sessions(&name, passw0rd_browser::MAX_MESSAGE, factory) {
        Ok(server) => {
            *integration = Some(Integration {
                _server: server,
                shared,
            });
            lock(&LAST_ERROR).clear();
        }
        Err(PipeError::InUse) => {
            *lock(&LAST_ERROR) =
                "Another program is using Passw0rd's browser connection (is a second copy of Passw0rd running?)."
                    .into();
        }
        Err(e) => *lock(&LAST_ERROR) = e.to_string(),
    }
    drop(integration);
    Ok(status())
}

pub(crate) fn get_status() -> R {
    status()
}

pub(crate) fn remove(client_id: &str) -> Result<R, Failure> {
    if let Some(i) = lock(&INTEGRATION).as_ref() {
        let mut store = lock(&i.shared.store);
        store.paired.retain(|p| p.client_id != client_id);
        store.save().map_err(invalid)?;
    } else {
        return Err(invalid("browser integration is off"));
    }
    Ok(status())
}

/// Whether filling this login into the page would send a password saved for `https://` over
/// plain `http://`, where anyone on the network can read it (and a network attacker can make an
/// http page look like the real site). Only the login's URIs that match the page count, or all of
/// them when none does (the user picked the login by hand). A URI saved as `http://` (a router,
/// an intranet page) still fills there, and so does one saved without a scheme.
fn insecure_fill(
    url: &str,
    uris: &[LoginUri],
    equivalents: &Equivalents,
    default: Strategy,
) -> bool {
    let Ok(page_url) = url::Url::parse(url) else {
        return false;
    };
    if page_url.scheme() != "http" {
        return false;
    }
    let page = Page::new(url, equivalents);
    let matching: Vec<&LoginUri> = uris
        .iter()
        .filter(|u| page.matches_login(std::slice::from_ref(*u), default))
        .collect();
    let considered = if matching.is_empty() {
        uris.iter().collect()
    } else {
        matching
    };
    let scheme = |u: &LoginUri| {
        u.uri
            .trim()
            .split_once("://")
            .map(|(s, _)| s.to_ascii_lowercase())
    };
    !considered
        .iter()
        .any(|u| scheme(u).as_deref() == Some("http"))
        && considered
            .iter()
            .any(|u| scheme(u).as_deref() == Some("https"))
}

/// Forgets fills older than a day. `None` if `key` was handed out within it (filling the same
/// login again exposes nothing new); otherwise how many different logins were filled within
/// [`RECENT`] and within a day.
fn fill_counts(
    filled: &mut Vec<(String, Instant)>,
    key: &str,
    now: Instant,
) -> Option<(usize, usize)> {
    crate::limits::distinct_counts(filled, key, now, RECENT)
}

/// Allowing more fills needs Windows Hello when it is set up (the click could come from another
/// program); a cancelled or failed Hello prompt refuses the fill and returns the error.
pub(crate) fn answer_fill_limit(
    state: &State,
    r: &AnswerBrowserFillLimitRequest,
) -> Result<R, Failure> {
    let shared = lock(&INTEGRATION)
        .as_ref()
        .map(|i| Arc::clone(&i.shared))
        .ok_or_else(|| invalid("browser integration is off"))?;
    let Some((tx, message)) = lock(&shared.fill_limits).remove(&r.request_id) else {
        // It timed out or was answered already.
        return Ok(R::Ok(passw0rd_proto::v1::Ok {}));
    };
    if r.allow
        && let Err(e) = state.confirm_with_hello(r.hwnd, &message)
    {
        let _ = tx.send(false);
        return Err(e);
    }
    let _ = tx.send(r.allow);
    Ok(R::Ok(passw0rd_proto::v1::Ok {}))
}

/// Answers a pairing request. Approving with Windows Hello set up blocks until the user has
/// answered the Hello prompt (owned by `r.hwnd`); if they cancel it or it fails, the browser stays
/// unpaired and the error is returned, so the pairing window can say why.
pub(crate) fn answer(r: &AnswerBrowserPairingRequest) -> Result<R, Failure> {
    let shared = lock(&INTEGRATION)
        .as_ref()
        .map(|i| Arc::clone(&i.shared))
        .ok_or_else(|| invalid("browser integration is off"))?;
    // Taken out of the map, so the request is answered once, by whoever clicked first.
    let pending = lock(&shared.pending).remove(&r.request_id);
    let Some(pending) = pending else {
        // It timed out or was answered already.
        return Ok(R::Ok(passw0rd_proto::v1::Ok {}));
    };
    let sig = match (r.approve, &pending.hello_message) {
        (false, _) => None,
        (true, None) => Some(Vec::new()),
        (true, Some(message)) => {
            if pending.reply.send(PairingReply::Confirming).is_err() {
                // The request timed out meanwhile; don't ask Hello for nothing.
                return Ok(R::Ok(passw0rd_proto::v1::Ok {}));
            }
            match shared.hello_signature(message, r.hwnd) {
                Ok(sig) => Some(sig),
                Err(e) => {
                    let _ = pending.reply.send(PairingReply::Final(None));
                    return Err(e);
                }
            }
        }
    };
    let _ = pending.reply.send(PairingReply::Final(sig));
    Ok(R::Ok(passw0rd_proto::v1::Ok {}))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Paired, PairingReply, Verification, pairing_message, wait_for_pairing};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};

    fn paired(client: &str, key: &[u8], sig: Vec<u8>) -> Paired {
        Paired {
            client_id: client.into(),
            name: "Test".into(),
            origin: "chrome-extension://x/".into(),
            key: key.to_vec(),
            paired_at: 0,
            last_used: 0,
            sig,
        }
    }

    /// Pair, then Hello: the pairing waits through "Confirming" for the signature, and anything
    /// but a signed answer (a refusal, a failed Hello, the app going away) leaves it unpaired.
    #[test]
    fn pairing_waits_for_the_hello_answer() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(PairingReply::Confirming).unwrap();
        tx.send(PairingReply::Final(Some(vec![7]))).unwrap();
        assert_eq!(wait_for_pairing(&rx), Some(vec![7]));

        tx.send(PairingReply::Confirming).unwrap();
        tx.send(PairingReply::Final(None)).unwrap();
        assert_eq!(wait_for_pairing(&rx), None);

        tx.send(PairingReply::Confirming).unwrap();
        drop(tx);
        assert_eq!(wait_for_pairing(&rx), None);
    }

    #[test]
    fn website_is_the_first_web_origin() {
        use super::website;
        use passw0rd_proto::v1::{LoginUri, UriMatch};
        use passw0rd_tools::uri_match::Strategy;
        let uris = |list: &[&str]| -> Vec<LoginUri> {
            list.iter()
                .map(|u| LoginUri {
                    uri: (*u).to_owned(),
                    ..LoginUri::default()
                })
                .collect()
        };
        assert_eq!(
            website(
                &uris(&["androidapp://com.x", "https://a.example.com/login?t=secret"]),
                Strategy::Domain
            ),
            "https://a.example.com"
        );
        assert_eq!(
            website(&uris(&["example.org:8443/x"]), Strategy::Domain),
            "https://example.org:8443"
        );
        assert_eq!(
            website(&uris(&["http://router.lan/"]), Strategy::Domain),
            "http://router.lan"
        );
        assert_eq!(
            website(&uris(&["ssh://host", "^https://.*$"]), Strategy::Domain),
            ""
        );
        assert_eq!(website(&[], Strategy::Domain), "");
        // Explicit regex rules are skipped (even when URL-like) so a real website URI wins.
        let regex_first = vec![
            LoginUri {
                uri: r"preview\.example\.com".into(),
                r#match: UriMatch::Regex as i32,
            },
            LoginUri {
                uri: "https://preview.example.com/login".into(),
                r#match: UriMatch::Host as i32,
            },
        ];
        assert_eq!(
            website(&regex_first, Strategy::Domain),
            "https://preview.example.com"
        );
        // When the global default is Regex, Default URIs are treated as regex while explicit ones still resolve.
        let default_and_host = vec![
            LoginUri {
                uri: "https://example.com/.*".into(),
                r#match: UriMatch::Default as i32,
            },
            LoginUri {
                uri: "https://app.example.com/login".into(),
                r#match: UriMatch::Host as i32,
            },
        ];
        assert_eq!(
            website(&default_and_host, Strategy::Regex),
            "https://app.example.com"
        );
    }

    #[test]
    fn https_logins_are_not_filled_into_http_pages() {
        use super::insecure_fill;
        use passw0rd_proto::v1::LoginUri;
        use passw0rd_tools::uri_match::{Equivalents, Strategy};
        let none = Equivalents::new(Vec::<Vec<String>>::new());
        let default = Strategy::from_setting(0);
        let uris = |list: &[&str]| -> Vec<LoginUri> {
            list.iter()
                .map(|u| LoginUri {
                    uri: (*u).to_owned(),
                    ..LoginUri::default()
                })
                .collect()
        };
        let check = |page: &str, saved: &[&str]| insecure_fill(page, &uris(saved), &none, default);
        assert!(check("http://example.com/login", &["https://example.com"]));
        assert!(!check(
            "https://example.com/login",
            &["https://example.com"]
        ));
        // Saved for http on purpose, or without a scheme: fills.
        assert!(!check("http://example.com/", &["http://example.com"]));
        assert!(!check(
            "http://example.com/",
            &["https://example.com", "http://example.com/admin"]
        ));
        assert!(!check("http://example.com/", &["example.com"]));
        // Only the URIs for this site count.
        assert!(check(
            "http://example.com/",
            &["https://example.com", "http://intranet.local"]
        ));
        // Picked by hand for another site: every URI counts.
        assert!(check("http://other.test/", &["https://example.com"]));
    }

    #[test]
    fn fill_limit_counts_different_logins() {
        use super::{RECENT, fill_counts};
        use crate::limits::DAY;
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let ago = |d: Duration| now.checked_sub(d).unwrap();
        let mut filled = vec![
            ("v/a".to_owned(), ago(Duration::from_secs(60))),
            ("v/b".to_owned(), ago(RECENT + Duration::from_secs(60))),
            ("v/old".to_owned(), ago(DAY + Duration::from_secs(60))),
        ];
        // A login filled today passes again without counting.
        assert_eq!(fill_counts(&mut filled, "v/a", now), None);
        // A new one: one fill in the last 10 minutes, two today; older ones are forgotten.
        assert_eq!(fill_counts(&mut filled, "v/c", now), Some((1, 2)));
        assert_eq!(filled.len(), 2);
    }

    /// Stands in for the Hello pairing key (Hello signs RSASSA-PKCS1-v1_5 with SHA-256).
    fn sign(key: &RsaKeyPair, message: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; key.public_modulus_len()];
        key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), message, &mut sig)
            .unwrap();
        sig
    }

    #[test]
    fn only_hello_signed_pairings_count() {
        let hello = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = hello.public_key().as_ref().to_vec();
        let desktop = [4u8; 65];
        let ext = [5u8; 65];
        let good = paired(
            "client-1",
            &ext,
            sign(&hello, &pairing_message(&desktop, "client-1", &ext)),
        );
        let check = Verification::Hello(Some(public.clone()));
        assert!(check.accepts(&good, &desktop));
        // Added to browser.bin by someone else: no signature, or one for other data.
        assert!(!check.accepts(&paired("client-1", &ext, Vec::new()), &desktop));
        let mut other_key = good.clone();
        other_key.key = vec![6u8; 65];
        assert!(!check.accepts(&other_key, &desktop));
        let mut other_client = good.clone();
        other_client.client_id = "client-2".into();
        assert!(!check.accepts(&other_client, &desktop));
        // Bound to this desktop's key.
        assert!(!check.accepts(&good, &[7u8; 65]));
        // Signed by a different Hello key.
        let stranger = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let forged = paired(
            "client-1",
            &ext,
            sign(&stranger, &pairing_message(&desktop, "client-1", &ext)),
        );
        assert!(!check.accepts(&forged, &desktop));
        // Hello required but no pairing key yet: nothing counts. Hello not set up: all do.
        assert!(!Verification::Hello(None).accepts(&good, &desktop));
        assert!(Verification::Off.accepts(&paired("client-1", &ext, Vec::new()), &desktop));
    }

    #[test]
    fn pairing_message_fields_are_unambiguous() {
        assert_ne!(
            pairing_message(b"ab", "c", b"d"),
            pairing_message(b"a", "bc", b"d")
        );
    }
}
