//! Passw0rd as a Windows passkey provider (see passkey.proto).
//!
//! Windows sends each request signed with a key only it holds; [`begin`] checks the signature
//! before anything else, decodes the request and keeps it until the app answers it with
//! [`finish`] or drops it with [`cancel`]. Passkeys live in the vaults' login items (Bitwarden's
//! `fido2Credentials`), so a request sees only vaults that are unlocked; the user can unlock more
//! while it waits. The user counts as verified for a request after Windows Hello
//! ([`verify_user`]) or after unlocking any vault while the request was open.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

use passw0rd_fido2::passkey::{self, NewPasskey};
use passw0rd_fido2::{GetAssertionRequest, MakeCredentialRequest};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    ErrorCode, Item, Login, LoginUri, PasskeyBeginRequest, PasskeyChoice, PasskeyFinishRequest,
    PasskeyIndex, PasskeyIndexEntry, PasskeyOperation, PasskeyProviderRegisterRequest,
    PasskeyProviderStatus, PasskeyRequest, PasskeyResponse, Reprompt, VaultDocument,
};
use passw0rd_vault::document;
use passw0rd_vault::local_unlock::DeviceProtector;
use passw0rd_win::plugin;
use prost::Message;

use crate::core::State;
use crate::dispatch::{Failure, fail, invalid};
use crate::vaults::{Vaults, lock_account};

/// Passw0rd's COM class ID as a passkey provider (also in the app's package manifest).
pub(crate) const PLUGIN_CLSID: u128 = 0x3bfe_794c_2e8f_4943_98a4_54b2_61c2_6783;

/// The provider's own relying party ID, which Windows requires at registration (it scopes
/// WebAuthn calls the provider makes while answering a request; Passw0rd makes none). `.invalid`
/// is reserved (RFC 2606), so it can never be a real site's domain. Changing it needs the
/// provider removed and added again: updating the details keeps the old one.
const PLUGIN_RP_ID: &str = "passw0rd.invalid";

/// WebAuthn's longest ceremony; a request older than this is gone on Windows' side too.
const REQUEST_LIFETIME: Duration = Duration::from_secs(600);

pub(crate) enum Decoded {
    Create(MakeCredentialRequest),
    SignIn(GetAssertionRequest),
}

/// A request from Windows waiting for the user.
pub(crate) struct Pending {
    request: Decoded,
    transaction_id: u128,
    started: Instant,
    /// Windows Hello passed, or a vault was unlocked, since the request began.
    verified: bool,
    /// Verify even when the site doesn't ask: Windows Hello is set up, and any program can ask
    /// Windows for a passkey sign-in to any site, then press the passkey window's buttons.
    always_verify: bool,
}

impl Pending {
    fn rp_id(&self) -> &str {
        match &self.request {
            Decoded::Create(r) => &r.rp_id,
            Decoded::SignIn(r) => &r.rp_id,
        }
    }

    fn wants_verification(&self) -> bool {
        self.always_verify
            || match &self.request {
                Decoded::Create(r) => r.user_verification == Some(true),
                Decoded::SignIn(r) => r.user_verification == Some(true),
            }
    }
}

fn gone() -> Failure {
    fail(ErrorCode::NotFound, "the passkey request has ended")
}

fn parse_guid(s: &str) -> Result<u128, Failure> {
    let hex: String = s
        .trim_matches(|c| c == '{' || c == '}')
        .chars()
        .filter(|c| *c != '-')
        .collect();
    if hex.len() != 32 {
        return Err(invalid("bad transaction id"));
    }
    u128::from_str_radix(&hex, 16).map_err(|_| invalid("bad transaction id"))
}

/// Checks Windows' signature on the request, decodes it and keeps it for the user's answer.
pub(crate) fn begin(state: &State, r: &PasskeyBeginRequest) -> Result<R, Failure> {
    let key = plugin::operation_signing_key(PLUGIN_CLSID)
        .map_err(|e| fail(ErrorCode::PermissionDenied, e.to_string()))?;
    passw0rd_fido2::operation_key::verify(&key, &r.encoded_request, &r.request_signature).map_err(
        |_| {
            fail(
                ErrorCode::PermissionDenied,
                "the passkey request did not come from Windows",
            )
        },
    )?;
    let decode_err = |e: passw0rd_fido2::Error| invalid(e.to_string());
    let request = match PasskeyOperation::try_from(r.operation) {
        Ok(PasskeyOperation::Create) => Decoded::Create(
            passw0rd_fido2::decode_make_credential(&r.encoded_request).map_err(decode_err)?,
        ),
        Ok(PasskeyOperation::SignIn) => Decoded::SignIn(
            passw0rd_fido2::decode_get_assertion(&r.encoded_request).map_err(decode_err)?,
        ),
        _ => return Err(invalid("unknown passkey operation")),
    };
    let transaction_id = parse_guid(&r.transaction_id)?;
    let always_verify = state.hello_required();
    let mut v = state.vaults();
    let id = start(&mut v, request, transaction_id)?;
    if let Some(p) = v.passkeys.get_mut(&id) {
        p.always_verify = always_verify;
    }
    Ok(R::PasskeyRequest(describe(&v, &id)?))
}

/// Validates a decoded request and keeps it; returns its id.
pub(crate) fn start(
    v: &mut Vaults,
    request: Decoded,
    transaction_id: u128,
) -> Result<String, Failure> {
    let (rp_id, hash) = match &request {
        Decoded::Create(r) => {
            if let Some(algs) = &r.algorithms
                && !algs.contains(&(passw0rd_fido2::ES256 as i32))
            {
                return Err(fail(
                    ErrorCode::Unsupported,
                    "the site accepts no kind of passkey Passw0rd can make (ES256)",
                ));
            }
            if r.user_id.is_empty() || r.user_id.len() > 64 {
                return Err(invalid("the site's user ID must be 1 to 64 bytes"));
            }
            (&r.rp_id, &r.client_data_hash)
        }
        Decoded::SignIn(r) => (&r.rp_id, &r.client_data_hash),
    };
    if !passkey::is_valid_rp_id(rp_id) || hash.len() != 32 {
        return Err(invalid("incomplete passkey request"));
    }
    v.passkeys
        .retain(|_, p| p.started.elapsed() < REQUEST_LIFETIME);
    let id = passw0rd_crypto::uuid_v4().map_err(|e| fail(ErrorCode::Internal, e.to_string()))?;
    v.passkeys.insert(
        id.clone(),
        Pending {
            request,
            transaction_id,
            started: Instant::now(),
            verified: false,
            always_verify: false,
        },
    );
    Ok(id)
}

/// Unlocking a vault takes its secret, which verifies the user for every open request.
pub(crate) fn vault_unlocked(v: &mut Vaults) {
    for p in v.passkeys.values_mut() {
        p.verified = true;
    }
}

/// The host of a login URI (`https://host:port/path`, or a bare host), lowercased.
fn host_of(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next()?.trim().to_ascii_lowercase();
    (!host.is_empty() && host.contains('.')).then_some(host)
}

/// A login is for the site when one of its URIs is the relying party's domain, a subdomain of
/// it, or a parent of it (`login.example.com` and `example.com`).
fn login_for_site(login: &Login, rp_id: &str) -> bool {
    let rp = rp_id.to_ascii_lowercase();
    login
        .uris
        .iter()
        .filter_map(|u| host_of(&u.uri))
        .any(|h| h == rp || h.ends_with(&format!(".{rp}")) || rp.ends_with(&format!(".{h}")))
}

fn login_of(item: &Item) -> Option<&Login> {
    match &item.data {
        Some(Data::Login(l)) if item.deleted_date == 0 => Some(l),
        _ => None,
    }
}

/// Runs `f` on every unlocked vault's document; returns how many vaults are locked.
fn each_unlocked(
    v: &Vaults,
    mut f: impl FnMut(&str, &str, &VaultDocument, &dyn Fn(&str) -> bool),
) -> u32 {
    let mut locked = 0;
    for id in v.ids() {
        let name = v.info(&id).map(|i| i.name).unwrap_or_default();
        if let Some(a) = v.account(&id) {
            let a = lock_account(&a);
            match a.doc() {
                Ok(doc) => f(&id, &name, doc, &|item_id| a.permissions(item_id).edit),
                Err(_) => locked += 1,
            }
        } else if let Ok(vault) = v.get(&id) {
            match vault.doc() {
                Ok(doc) => f(&id, &name, doc, &|_| true),
                Err(_) => locked += 1,
            }
        }
    }
    locked
}

/// What a request asks for and the unlocked vaults' choices for it.
pub(crate) fn describe(v: &Vaults, id: &str) -> Result<PasskeyRequest, Failure> {
    let p = v
        .passkeys
        .get(id)
        .filter(|p| p.started.elapsed() < REQUEST_LIFETIME)
        .ok_or_else(gone)?;
    let mut out = PasskeyRequest {
        request_id: id.to_owned(),
        rp_id: p.rp_id().to_owned(),
        user_verification: p.wants_verification(),
        user_verified: p.verified,
        ..PasskeyRequest::default()
    };
    match &p.request {
        Decoded::Create(r) => {
            out.operation = PasskeyOperation::Create as i32;
            out.rp_name.clone_from(&r.rp_name);
            out.user_name.clone_from(&r.user_name);
            out.user_display_name.clone_from(&r.user_display_name);
            out.locked_vaults = each_unlocked(v, |vault_id, vault_name, doc, can_edit| {
                for item in &doc.items {
                    let Some(login) = login_of(item) else {
                        continue;
                    };
                    let choice = || PasskeyChoice {
                        vault_id: vault_id.to_owned(),
                        vault_name: vault_name.to_owned(),
                        item_id: item.id.clone(),
                        item_name: item.name.clone(),
                        user_name: login.username.clone(),
                        has_passkey: !login.fido2_credentials.is_empty(),
                        credential_id: String::new(),
                    };
                    if out.excluded.is_none()
                        && login
                            .fido2_credentials
                            .iter()
                            .any(|c| passkey::excluded(c, &r.rp_id, &r.exclude))
                    {
                        out.excluded = Some(choice());
                    }
                    if login_for_site(login, &r.rp_id) && can_edit(&item.id) {
                        out.choices.push(choice());
                    }
                }
            });
        }
        Decoded::SignIn(r) => {
            out.operation = PasskeyOperation::SignIn as i32;
            out.locked_vaults = each_unlocked(v, |vault_id, vault_name, doc, _| {
                for item in &doc.items {
                    let Some(login) = login_of(item) else {
                        continue;
                    };
                    for c in login
                        .fido2_credentials
                        .iter()
                        .filter(|c| passkey::usable_for(c, &r.rp_id, r.allow.as_deref()))
                    {
                        if out.rp_name.is_empty() {
                            out.rp_name.clone_from(&c.rp_name);
                        }
                        out.choices.push(PasskeyChoice {
                            vault_id: vault_id.to_owned(),
                            vault_name: vault_name.to_owned(),
                            item_id: item.id.clone(),
                            item_name: item.name.clone(),
                            user_name: if c.user_name.is_empty() {
                                login.username.clone()
                            } else {
                                c.user_name.clone()
                            },
                            has_passkey: true,
                            credential_id: c.credential_id.clone(),
                        });
                    }
                }
            });
        }
    }
    Ok(out)
}

pub(crate) fn choices(state: &State, id: &str) -> Result<R, Failure> {
    Ok(R::PasskeyRequest(describe(&state.vaults(), id)?))
}

/// Windows Hello for the request, in a prompt over `hwnd`. Blocks until the user answers.
pub(crate) fn verify_user(state: &State, id: &str, hwnd: u64) -> Result<R, Failure> {
    let (transaction, user, hint) = {
        let v = state.vaults();
        let p = v
            .passkeys
            .get(id)
            .filter(|p| p.started.elapsed() < REQUEST_LIFETIME)
            .ok_or_else(gone)?;
        let user = match &p.request {
            Decoded::Create(r) => r.user_name.clone(),
            Decoded::SignIn(_) => String::new(),
        };
        (p.transaction_id, user, p.rp_id().to_owned())
    };
    let hwnd = usize::try_from(hwnd)
        .map(|h| h as isize)
        .map_err(|_| invalid("bad window handle"))?;
    // Not holding the registry lock: the prompt waits for the user.
    plugin::verify_user(hwnd, transaction, &user, &hint).map_err(|e| match e {
        plugin::PluginError::Cancelled => fail(ErrorCode::Cancelled, e.to_string()),
        e => fail(ErrorCode::AuthenticationFailed, e.to_string()),
    })?;
    let mut v = state.vaults();
    v.passkeys.get_mut(id).ok_or_else(gone)?.verified = true;
    Ok(R::PasskeyRequest(describe(&v, id)?))
}

pub(crate) fn cancel(state: &State, id: &str) {
    state.vaults().passkeys.remove(id);
}

/// Saves `item` to vault `vault_id` (an account or a local vault).
fn save(state: &State, vault_id: &str, item: Item) -> Result<(), Failure> {
    let account = state.vaults().account(vault_id);
    if let Some(a) = account {
        tokio::runtime::Handle::current().block_on(passw0rd_bitwarden::account::save_item(
            a.as_ref(),
            item,
            false,
        ))?;
        crate::bw::emit_changed(state, vault_id);
        return Ok(());
    }
    crate::dispatch::modify(state, vault_id, |doc| {
        document::upsert_item(doc, item, false).map(|_| ())
    })
}

/// The item `item_id` of an unlocked vault, with its secrets.
fn load_item(state: &State, vault_id: &str, item_id: &str) -> Result<Item, Failure> {
    let v = state.vaults();
    if let Some(a) = v.account(vault_id) {
        let a = lock_account(&a);
        return Ok(document::find(a.doc()?, item_id)?.clone());
    }
    Ok(document::find(v.get(vault_id)?.doc()?, item_id)?.clone())
}

/// Answers the request with the user's choice: the encoded response for Windows.
pub(crate) fn finish(state: &State, r: &PasskeyFinishRequest) -> Result<R, Failure> {
    let (request, verified) = {
        let v = state.vaults();
        let p = v
            .passkeys
            .get(&r.request_id)
            .filter(|p| p.started.elapsed() < REQUEST_LIFETIME)
            .ok_or_else(gone)?;
        if p.wants_verification() && !p.verified {
            return Err(fail(
                ErrorCode::PermissionDenied,
                "verify it's you with Windows Hello first",
            ));
        }
        let request = match &p.request {
            Decoded::Create(c) => Decoded::Create(c.clone()),
            Decoded::SignIn(s) => Decoded::SignIn(s.clone()),
        };
        (request, p.verified)
    };
    let response = match request {
        Decoded::Create(req) => create(state, r, &req, verified)?,
        Decoded::SignIn(req) => sign_in(state, r, &req, verified)?,
    };
    state.vaults().passkeys.remove(&r.request_id);
    Ok(R::PasskeyResponse(PasskeyResponse {
        encoded_response: response,
    }))
}

fn create(
    state: &State,
    r: &PasskeyFinishRequest,
    req: &MakeCredentialRequest,
    verified: bool,
) -> Result<Vec<u8>, Failure> {
    let discoverable = req.resident_key.unwrap_or(false);
    let made = passkey::register(
        &NewPasskey {
            rp_id: &req.rp_id,
            rp_name: &req.rp_name,
            user_id: &req.user_id,
            user_name: &req.user_name,
            user_display_name: &req.user_display_name,
            discoverable,
        },
        verified,
        passw0rd_vault::now_ms(),
    )
    .map_err(|e| fail(ErrorCode::Internal, e.to_string()))?;
    let item = if r.item_id.is_empty() {
        Item {
            name: if req.rp_name.is_empty() {
                req.rp_id.clone()
            } else {
                req.rp_name.clone()
            },
            data: Some(Data::Login(Login {
                username: req.user_name.clone(),
                uris: vec![LoginUri {
                    uri: format!("https://{}", req.rp_id),
                    ..LoginUri::default()
                }],
                fido2_credentials: vec![made.credential],
                ..Login::default()
            })),
            ..Item::default()
        }
    } else {
        let mut item = load_item(state, &r.vault_id, &r.item_id)?;
        if item.reprompt == Reprompt::Password as i32 && !verified {
            return Err(fail(
                ErrorCode::PermissionDenied,
                "this login asks to verify it's you first",
            ));
        }
        let Some(Data::Login(login)) = &mut item.data else {
            return Err(invalid("passkeys can only be added to logins"));
        };
        // A login holds one passkey (as in Bitwarden): the new one replaces the old.
        login.fido2_credentials = vec![made.credential];
        if login.username.is_empty() {
            login.username.clone_from(&req.user_name);
        }
        item
    };
    save(state, &r.vault_id, item)?;
    Ok(passw0rd_fido2::make_credential_response(&made.auth_data))
}

fn sign_in(
    state: &State,
    r: &PasskeyFinishRequest,
    req: &GetAssertionRequest,
    verified: bool,
) -> Result<Vec<u8>, Failure> {
    let mut item = load_item(state, &r.vault_id, &r.item_id)?;
    if item.reprompt == Reprompt::Password as i32 && !verified {
        return Err(fail(
            ErrorCode::PermissionDenied,
            "this login asks to verify it's you first",
        ));
    }
    let Some(Data::Login(login)) = &mut item.data else {
        return Err(gone());
    };
    let credential = login
        .fido2_credentials
        .iter_mut()
        .find(|c| {
            passkey::usable_for(c, &req.rp_id, req.allow.as_deref())
                && (r.credential_id.is_empty() || c.credential_id == r.credential_id)
        })
        .ok_or_else(|| {
            fail(
                ErrorCode::NotFound,
                "this login has no passkey for the site",
            )
        })?;
    let signed = passkey::sign(credential, &req.rp_id, &req.client_data_hash, verified).map_err(
        |e| match e {
            passw0rd_fido2::Error::Unsupported(_) => fail(ErrorCode::Unsupported, e.to_string()),
            e => fail(ErrorCode::Corrupt, e.to_string()),
        },
    )?;
    if let Some(counter) = signed.new_counter {
        credential.counter = counter;
        save(state, &r.vault_id, item)?;
    }
    Ok(passw0rd_fido2::get_assertion_response(&signed))
}

// ---- registration and the autofill list ---------------------------------------------------

pub(crate) fn provider_status() -> PasskeyProviderStatus {
    let available = plugin::available();
    let state = if available {
        plugin::state(PLUGIN_CLSID).ok().flatten()
    } else {
        None
    };
    PasskeyProviderStatus {
        available,
        registered: state.is_some(),
        enabled: state == Some(plugin::State::Enabled),
    }
}

pub(crate) fn register(state: &State, r: &PasskeyProviderRegisterRequest) -> Result<R, Failure> {
    let failed = |e: plugin::PluginError| match e {
        plugin::PluginError::Unavailable => fail(ErrorCode::Unsupported, e.to_string()),
        e => fail(ErrorCode::Internal, e.to_string()),
    };
    let _guard = lock(&PUBLISH_LOCK);
    if r.register {
        let info = passw0rd_fido2::authenticator_info();
        let logo = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        let (light, dark) = (logo(&r.light_logo), logo(&r.dark_logo));
        let details = plugin::Details {
            name: "Passw0rd",
            clsid: PLUGIN_CLSID,
            rp_id: PLUGIN_RP_ID,
            light_logo: light.as_deref(),
            dark_logo: dark.as_deref(),
            authenticator_info: &info,
        };
        if r.update_only {
            if plugin::update_if_registered(&details).map_err(failed)? {
                *lock(&PUBLISHED) = None;
            }
            return Ok(R::PasskeyProviderStatus(provider_status()));
        }
        plugin::register(&details).map_err(failed)?;
    } else {
        plugin::unregister(PLUGIN_CLSID).map_err(failed)?;
        let v = state.vaults();
        let _ = std::fs::remove_file(&v.passkey_index_path);
    }
    // Windows starts the registration with an empty list: send it in full next time.
    *lock(&PUBLISHED) = None;
    Ok(R::PasskeyProviderStatus(provider_status()))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Serializes Windows passkey registration and credential-cache updates (lock order: always
/// acquired before `state.vaults()`).
static PUBLISH_LOCK: Mutex<()> = Mutex::new(());
/// Whether the app turned on Windows' autofill list (Settings › Suggest my passkeys); `None`
/// until it says, so nothing is published before the app has read its settings.
static AUTOFILL: Mutex<Option<bool>> = Mutex::new(None);
/// The index last handed to Windows, so an unchanged list isn't sent again.
static PUBLISHED: Mutex<Option<Vec<u8>>> = Mutex::new(None);
static REFRESHER: OnceLock<Mutex<mpsc::Sender<Weak<State>>>> = OnceLock::new();
/// Changes arriving this close together (an import, emptying the trash) update Windows once.
const REFRESH_DELAY: Duration = Duration::from_millis(300);

/// Updates Windows' autofill list shortly after a change that can add or remove passkeys, so
/// a deleted passkey stops being offered at once. Windows keeps the list itself, and a passkey
/// it still lists after Passw0rd lost it fails with "something went wrong" when chosen.
pub(crate) fn refresh_soon(state: &Arc<State>) {
    if *lock(&AUTOFILL) != Some(true) {
        return;
    }
    let tx = REFRESHER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Weak<State>>();
        // If the thread can't start, sends fail and the app's own refresh still runs.
        let _ = std::thread::Builder::new()
            .name("p0-passkey-autofill".into())
            .spawn(move || {
                while let Ok(mut latest) = rx.recv() {
                    while let Ok(newer) = rx.recv_timeout(REFRESH_DELAY) {
                        latest = newer;
                    }
                    if let Some(state) = latest.upgrade() {
                        let _ = publish(&state, false);
                    }
                }
            });
        Mutex::new(tx)
    });
    let _ = lock(tx).send(Arc::downgrade(state));
}

/// The Windows credential-cache entries of one unlocked vault's passkeys (both discoverable
/// passkeys and non-discoverable WebAuthn 2FA credentials, since Windows 11 matches
/// `allowCredentials` against this list before calling a plugin authenticator).
fn index_entries(vault_id: &str, doc: &VaultDocument) -> Vec<PasskeyIndexEntry> {
    doc.items
        .iter()
        .filter(|i| i.archived_date == 0)
        .filter_map(login_of)
        .flat_map(|l| l.fido2_credentials.iter().map(move |c| (l, c)))
        .filter_map(|(login, c)| {
            let rp_id = passkey::normalize_rp_id(&c.rp_id);
            if rp_id.is_empty() {
                return None;
            }
            let credential_id = passkey::credential_id(c)?;
            let first_non_empty = |candidates: &[&str]| -> String {
                candidates
                    .iter()
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())
                    .unwrap_or_default()
                    .to_owned()
            };
            // Never fall back to `item.name`: vault item titles are user-chosen labels that
            // shouldn't be persisted into Windows' OS-level credential cache.
            let user_name = first_non_empty(&[&c.user_name, &login.username, &c.user_display_name]);
            let user_display_name = first_non_empty(&[&c.user_display_name, &user_name]);
            let rp_name = first_non_empty(&[&c.rp_name, &rp_id]);
            Some(PasskeyIndexEntry {
                vault_id: vault_id.to_owned(),
                credential_id,
                rp_id,
                rp_name,
                user_id: passkey::user_handle(c),
                user_name,
                user_display_name,
            })
        })
        .collect()
}

/// Converts index entries to Windows plugin credential metadata; filtering and deduplication
/// happen in `plugin::set_credentials` so an invalid entry in one vault cannot shadow a valid
/// copy in another.
fn to_plugin_credentials(entries: Vec<PasskeyIndexEntry>) -> Vec<plugin::CredentialInfo> {
    entries
        .into_iter()
        .filter_map(|e| {
            let rp_id = passkey::normalize_rp_id(&e.rp_id);
            if rp_id.is_empty() || e.credential_id.is_empty() {
                return None;
            }
            Some(plugin::CredentialInfo {
                credential_id: e.credential_id,
                rp_id,
                rp_name: e.rp_name,
                user_id: e.user_id,
                user_name: e.user_name,
                user_display_name: e.user_display_name,
            })
        })
        .collect()
}

/// Maximum size of the DPAPI-sealed passkey index read from disk.
const MAX_INDEX_BYTES: u64 = 16 * 1024 * 1024;

/// Writes `data` to a fresh, non-existing temp file next to `path`, then renames it over `path`
/// (never a half-written file, never follows a pre-planted temp symlink).
fn write_replace(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let nonce = passw0rd_crypto::uuid_v4().map_err(std::io::Error::other)?;
    let tmp = path.with_extension(format!("{nonce}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| std::fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

fn load_index(path: &Path) -> PasskeyIndex {
    std::fs::metadata(path)
        .ok()
        .filter(|m| m.is_file() && m.len() <= MAX_INDEX_BYTES)
        .and_then(|_| std::fs::read(path).ok())
        .and_then(|sealed| crate::vaults::Dpapi.unprotect(&sealed).ok())
        .and_then(|plain| PasskeyIndex::decode(plain.as_slice()).ok())
        .unwrap_or_default()
}

/// Brings Windows' autofill list up to date: unlocked vaults are read again, vaults no longer
/// open drop out, locked ones keep what they had (the list stays usable while they are locked).
pub(crate) fn autofill(state: &State, enabled: bool) -> Result<(), Failure> {
    let _guard = lock(&PUBLISH_LOCK);
    *lock(&AUTOFILL) = Some(enabled);
    publish_locked(state, enabled, true)
}

/// Serialized background refresh: re-reads `AUTOFILL` under `PUBLISH_LOCK` so a stale refresh
/// can never recreate the cache after the user turned passkey suggestions off.
fn publish(state: &State, force: bool) -> Result<(), Failure> {
    let _guard = lock(&PUBLISH_LOCK);
    if *lock(&AUTOFILL) != Some(true) {
        return Ok(());
    }
    publish_locked(state, true, force)
}

/// `force`: send the list even if it is what Windows was given last (the app asks at start and
/// when vaults open or lock; Windows may have dropped its copy meanwhile).
/// Caller must hold `PUBLISH_LOCK`.
fn publish_locked(state: &State, enabled: bool, force: bool) -> Result<(), Failure> {
    let failed = |e: plugin::PluginError| fail(ErrorCode::Internal, e.to_string());
    if !enabled {
        let v = state.vaults();
        let _ = std::fs::remove_file(&v.passkey_index_path);
        drop(v);
        *lock(&PUBLISHED) = None;
        if !provider_status().registered {
            return Ok(());
        }
        return plugin::set_credentials(PLUGIN_CLSID, &[]).map_err(failed);
    }
    if !provider_status().registered {
        *lock(&PUBLISHED) = None;
        return Ok(());
    }
    let v = state.vaults();
    let mut index = load_index(&v.passkey_index_path);
    let open: HashSet<String> = v.ids().into_iter().collect();
    let mut fresh = Vec::new();
    let mut read = HashSet::new();
    each_unlocked(&v, |vault_id, _, doc, _| {
        read.insert(vault_id.to_owned());
        fresh.extend(index_entries(vault_id, doc));
    });
    index
        .entries
        .retain(|e| open.contains(&e.vault_id) && !read.contains(&e.vault_id));
    index.entries.extend(fresh);
    let encoded = index.encode_to_vec();
    if !force && lock(&PUBLISHED).as_deref() == Some(encoded.as_slice()) {
        return Ok(());
    }
    if let Ok(sealed) = crate::vaults::Dpapi.protect(&encoded) {
        let _ = write_replace(&v.passkey_index_path, &sealed);
    }
    drop(v);
    let list = to_plugin_credentials(index.entries);
    plugin::set_credentials(PLUGIN_CLSID, &list).map_err(failed)?;
    *lock(&PUBLISHED) = Some(encoded);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_sites() {
        assert_eq!(
            host_of("https://GitHub.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            host_of("https://user@login.example.com:8443/x?y").as_deref(),
            Some("login.example.com")
        );
        assert_eq!(host_of("example.com").as_deref(), Some("example.com"));
        assert_eq!(
            host_of("androidapp://com.example"),
            Some("com.example".into())
        );
        assert_eq!(host_of("https://localhost"), None);
        let login = |uri: &str| Login {
            uris: vec![LoginUri {
                uri: uri.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(login_for_site(
            &login("https://github.com/login"),
            "github.com"
        ));
        assert!(login_for_site(
            &login("https://www.github.com"),
            "github.com"
        ));
        assert!(login_for_site(
            &login("https://example.com"),
            "login.example.com"
        ));
        assert!(!login_for_site(
            &login("https://notgithub.com"),
            "github.com"
        ));
        assert!(!login_for_site(&Login::default(), "github.com"));
    }

    fn finish_ok(state: &State, request_id: &str, vault_id: &str, item_id: &str) -> Vec<u8> {
        let r = finish(
            state,
            &PasskeyFinishRequest {
                request_id: request_id.into(),
                vault_id: vault_id.into(),
                item_id: item_id.into(),
                credential_id: String::new(),
            },
        )
        .unwrap();
        let R::PasskeyResponse(r) = r else {
            panic!("expected a passkey response")
        };
        r.encoded_response
    }

    fn create_request(user: &str, exclude: Vec<Vec<u8>>) -> Decoded {
        Decoded::Create(MakeCredentialRequest {
            rp_id: "webauthn.io".into(),
            rp_name: "WebAuthn.io".into(),
            user_id: user.as_bytes().to_vec(),
            user_name: user.into(),
            user_display_name: user.to_uppercase(),
            client_data_hash: vec![7; 32],
            algorithms: Some(vec![-8, -7]),
            exclude,
            resident_key: Some(true),
            user_verification: Some(true),
        })
    }

    fn sign_in_request() -> Decoded {
        Decoded::SignIn(GetAssertionRequest {
            rp_id: "webauthn.io".into(),
            client_data_hash: vec![9; 32],
            allow: None,
            user_verification: Some(false),
        })
    }

    /// The whole provider flow on a local vault, as the app drives it after Windows' request
    /// passed its signature check.
    #[test]
    fn save_then_sign_in_with_a_passkey() {
        use passw0rd_crypto::kdf::Argon2Params;
        use passw0rd_fido2::cbor::{self, Value};
        use passw0rd_vault::session::LocalVault;

        let dir = std::env::temp_dir().join(format!(
            "p0-passkeys-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = State::for_tests(&dir);
        let params = Argon2Params::new(Argon2Params::MIN_MEMORY_KIB, 2, 1).unwrap();
        let pw = passw0rd_crypto::uuid_v4().unwrap();
        let (vault, _) =
            LocalVault::create(&dir.join("t.pw0vault"), "Test", pw.as_bytes(), params, None)
                .unwrap();
        let vault_id = state
            .vaults()
            .insert(crate::local::LocalFile::Pw0(vault))
            .unwrap();

        // Creating: nothing for the site yet; the site wants the user verified.
        let id = start(&mut state.vaults(), create_request("alice", Vec::new()), 1).unwrap();
        let d = describe(&state.vaults(), &id).unwrap();
        assert_eq!(d.operation, PasskeyOperation::Create as i32);
        assert_eq!(
            (d.rp_id.as_str(), d.user_name.as_str()),
            ("webauthn.io", "alice")
        );
        assert!(d.user_verification && !d.user_verified);
        assert!(d.choices.is_empty() && d.excluded.is_none());
        let err = finish(
            &state,
            &PasskeyFinishRequest {
                request_id: id.clone(),
                vault_id: vault_id.clone(),
                item_id: String::new(),
                credential_id: String::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        // Unlocking a vault meanwhile verifies the user.
        vault_unlocked(&mut state.vaults());
        assert!(describe(&state.vaults(), &id).unwrap().user_verified);
        let made = cbor::decode(&finish_ok(&state, &id, &vault_id, "")).unwrap();
        assert_eq!(made.get_int(1), Some(&Value::text("none")));
        let auth_data = made.get_int(2).unwrap().as_bytes().unwrap().to_vec();
        assert_eq!(
            auth_data[32] & passw0rd_fido2::flags::UV,
            passw0rd_fido2::flags::UV
        );
        assert!(
            describe(&state.vaults(), &id).is_err(),
            "answered requests end"
        );

        // The vault has a new login with the passkey.
        let (item_id, credential) = {
            let v = state.vaults();
            let doc = v.get(&vault_id).unwrap().doc().unwrap();
            let item = doc.items.iter().find(|i| i.name == "WebAuthn.io").unwrap();
            let Some(Data::Login(l)) = &item.data else {
                panic!()
            };
            assert_eq!(l.username, "alice");
            assert_eq!(l.uris[0].uri, "https://webauthn.io");
            (item.id.clone(), l.fido2_credentials[0].clone())
        };
        let credential_id = passkey::credential_id(&credential).unwrap();
        assert_eq!(&auth_data[55..71], credential_id.as_slice());

        // With Windows Hello set up, signing in needs verification even when the site doesn't
        // ask for it (another program could have asked Windows and pressed the buttons).
        let id = start(&mut state.vaults(), sign_in_request(), 2).unwrap();
        state.vaults().passkeys.get_mut(&id).unwrap().always_verify = true;
        assert!(describe(&state.vaults(), &id).unwrap().user_verification);
        let refused = finish(
            &state,
            &PasskeyFinishRequest {
                request_id: id.clone(),
                vault_id: vault_id.clone(),
                item_id: item_id.clone(),
                credential_id: String::new(),
            },
        );
        assert!(matches!(refused, Err(f) if f.code == ErrorCode::PermissionDenied));
        cancel(&state, &id);

        // Signing in: the passkey is offered and signs.
        let id = start(&mut state.vaults(), sign_in_request(), 2).unwrap();
        let d = describe(&state.vaults(), &id).unwrap();
        assert_eq!(d.choices.len(), 1);
        assert_eq!(d.choices[0].item_id, item_id);
        assert_eq!(d.choices[0].user_name, "alice");
        assert_eq!(d.rp_name, "WebAuthn.io");
        let response = finish_ok(&state, &id, &vault_id, &item_id);
        let answer = cbor::decode(&response).unwrap();
        assert_eq!(
            answer
                .get_int(1)
                .unwrap()
                .get_text("id")
                .unwrap()
                .as_bytes()
                .unwrap(),
            credential_id.as_slice()
        );
        assert_eq!(
            answer
                .get_int(4)
                .unwrap()
                .get_text("id")
                .unwrap()
                .as_bytes()
                .unwrap(),
            b"alice"
        );
        let signed = [
            answer.get_int(2).unwrap().as_bytes().unwrap(),
            &[9u8; 32][..],
        ]
        .concat();
        let key = cbor::decode(&auth_data[71..]).unwrap();
        let point = [
            &[4u8][..],
            key.get_int(-2).unwrap().as_bytes().unwrap(),
            key.get_int(-3).unwrap().as_bytes().unwrap(),
        ]
        .concat();
        aws_lc_rs_verify(
            &point,
            &signed,
            answer.get_int(3).unwrap().as_bytes().unwrap(),
        );

        // The same account again: excluded. Another account added to the login replaces it.
        let id = start(
            &mut state.vaults(),
            create_request("alice", vec![credential_id.clone()]),
            3,
        )
        .unwrap();
        let d = describe(&state.vaults(), &id).unwrap();
        assert_eq!(d.excluded.unwrap().item_id, item_id);
        assert_eq!(d.choices.len(), 1, "the login for the site is offered");
        assert!(d.choices[0].has_passkey);
        vault_unlocked(&mut state.vaults());
        finish_ok(&state, &id, &vault_id, &item_id);
        let v = state.vaults();
        let doc = v.get(&vault_id).unwrap().doc().unwrap();
        let Some(Data::Login(l)) = &document::find(doc, &item_id).unwrap().data else {
            panic!()
        };
        assert_eq!(l.fido2_credentials.len(), 1);
        assert_ne!(
            l.fido2_credentials[0].credential_id,
            credential.credential_id
        );
        drop(v);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn aws_lc_rs_verify(point: &[u8], message: &[u8], signature: &[u8]) {
        // ES256 signatures are DER; checking through passw0rd-crypto keeps aws-lc-rs out of
        // this crate's dependencies.
        assert!(signature.starts_with(&[0x30]));
        let fixed = der_to_fixed(signature);
        assert!(passw0rd_crypto::ecdsa::verify_sha256(
            passw0rd_crypto::ecdsa::VerifyingKey::Ec(point),
            message,
            &fixed
        ));
    }

    /// DER `SEQUENCE { INTEGER r, INTEGER s }` to `r || s` (32 bytes each).
    fn der_to_fixed(der: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = 2;
        for _ in 0..2 {
            let len = usize::from(der[at + 1]);
            let int = &der[at + 2..at + 2 + len];
            let int = &int[int.len().saturating_sub(32)..];
            out.extend(std::iter::repeat_n(0, 32 - int.len()));
            out.extend_from_slice(int);
            at += 2 + len;
        }
        out
    }

    #[test]
    fn requests_passw0rd_cannot_answer() {
        let dir = std::env::temp_dir().join(format!(
            "p0-passkeys-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = State::for_tests(&dir);
        let mut v = state.vaults();
        // Only ES256 is made (and a non-empty pubKeyCredParams with no public-key ES256 is refused).
        let Decoded::Create(mut rsa_only) = create_request("bob", Vec::new()) else {
            unreachable!()
        };
        rsa_only.algorithms = Some(vec![-257]);
        assert_eq!(
            start(&mut v, Decoded::Create(rsa_only), 1)
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        let Decoded::Create(mut non_public_key_only) = create_request("bob", Vec::new()) else {
            unreachable!()
        };
        non_public_key_only.algorithms = Some(Vec::new());
        assert_eq!(
            start(&mut v, Decoded::Create(non_public_key_only), 1)
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        let Decoded::SignIn(mut no_hash) = sign_in_request() else {
            unreachable!()
        };
        no_hash.client_data_hash.clear();
        assert!(start(&mut v, Decoded::SignIn(no_hash), 1).is_err());
        // Nothing unlocked, nothing offered; unknown requests are gone.
        let id = start(&mut v, sign_in_request(), 1).unwrap();
        assert!(describe(&v, &id).unwrap().choices.is_empty());
        assert_eq!(
            describe(&v, "missing").unwrap_err().code,
            ErrorCode::NotFound
        );
        drop(v);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn transaction_ids() {
        assert_eq!(
            parse_guid("{3BFE794C-2E8F-4943-98A4-54B261C26783}").ok(),
            Some(PLUGIN_CLSID)
        );
        assert_eq!(
            parse_guid("3bfe794c-2e8f-4943-98a4-54b261c26783").ok(),
            Some(PLUGIN_CLSID)
        );
        assert!(parse_guid("nope").is_err());
    }

    #[test]
    fn index_includes_non_discoverable_and_deduplicates() {
        use passw0rd_proto::v1::Fido2Credential;

        let make_cred = |id: &str, rp: &str, discoverable: bool, user_name: &str| Fido2Credential {
            credential_id: id.into(),
            rp_id: rp.into(),
            user_name: user_name.into(),
            user_handle: "dXNlcg".into(),
            discoverable,
            ..Default::default()
        };
        let doc = VaultDocument {
            items: vec![
                // Non-discoverable 2FA passkey (like npmjs.com): must be indexed so Windows routes
                // allowCredentials requests to Passw0rd; empty user_name falls back to login.username.
                Item {
                    id: "npm".into(),
                    name: "npm".into(),
                    data: Some(Data::Login(Login {
                        username: "npmjs@example.com".into(),
                        fido2_credentials: vec![make_cred(
                            "a9f182ca-e9aa-4c06-bbf4-c1ffb656e6fa",
                            "www.npmjs.com",
                            false,
                            "",
                        )],
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                // Archived item stays out of the cache.
                Item {
                    id: "archived".into(),
                    archived_date: 1,
                    data: Some(Data::Login(Login {
                        fido2_credentials: vec![make_cred(
                            "11111111-2222-4333-8444-555555555555",
                            "archived.example",
                            true,
                            "a",
                        )],
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                // Empty RP ID is skipped so it cannot fail Windows' batch call.
                Item {
                    id: "empty-rp".into(),
                    data: Some(Data::Login(Login {
                        fido2_credentials: vec![make_cred(
                            "22222222-2222-4333-8444-555555555555",
                            "   ",
                            true,
                            "b",
                        )],
                        ..Default::default()
                    })),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let entries = index_entries("v1", &doc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].rp_id, "www.npmjs.com");
        assert_eq!(entries[0].rp_name, "www.npmjs.com");
        assert_eq!(entries[0].user_name, "npmjs@example.com");
        assert_eq!(entries[0].user_display_name, "npmjs@example.com");

        // Vault item titles are never leaked as user_name when username/display are empty.
        let secret_title_doc = VaultDocument {
            items: vec![Item {
                id: "t".into(),
                name: "Top Secret Internal Host".into(),
                data: Some(Data::Login(Login {
                    fido2_credentials: vec![make_cred(
                        "a9f182ca-e9aa-4c06-bbf4-c1ffb656e6fa",
                        "www.npmjs.com",
                        false,
                        "",
                    )],
                    ..Default::default()
                })),
                ..Default::default()
            }],
            ..Default::default()
        };
        let secret_entries = index_entries("v1", &secret_title_doc);
        assert_eq!(secret_entries.len(), 1);
        assert_eq!(secret_entries[0].user_name, "");

        let converted = to_plugin_credentials(entries);
        assert_eq!(converted.len(), 1);
        assert_eq!(converted[0].rp_id, "www.npmjs.com");
    }

    #[test]
    fn empty_algorithms_and_multiple_passkeys_per_item() {
        use passw0rd_crypto::kdf::Argon2Params;
        use passw0rd_fido2::cbor;
        use passw0rd_vault::session::LocalVault;

        let dir = std::env::temp_dir().join(format!(
            "p0-passkeys-multi-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = State::for_tests(&dir);
        let params = Argon2Params::new(Argon2Params::MIN_MEMORY_KIB, 2, 1).unwrap();
        let pw = passw0rd_crypto::uuid_v4().unwrap();
        let (vault, _) =
            LocalVault::create(&dir.join("t.pw0vault"), "Test", pw.as_bytes(), params, None)
                .unwrap();
        let vault_id = state
            .vaults()
            .insert(crate::local::LocalFile::Pw0(vault))
            .unwrap();

        // Empty pubKeyCredParams defaults to ES256 (WebAuthn L3).
        let Decoded::Create(mut empty_algs) = create_request("alice", Vec::new()) else {
            unreachable!()
        };
        empty_algs.algorithms = None;
        let id = start(&mut state.vaults(), Decoded::Create(empty_algs), 1).unwrap();
        cancel(&state, &id);

        // One login holding two passkeys for the same site (one discoverable, one non-discoverable).
        let first = passkey::register(
            &NewPasskey {
                rp_id: "www.npmjs.com",
                rp_name: "npm",
                user_id: b"u1",
                user_name: "u1@example.com",
                user_display_name: "User 1",
                discoverable: true,
            },
            true,
            1,
        )
        .unwrap();
        let second = passkey::register(
            &NewPasskey {
                rp_id: "www.npmjs.com",
                rp_name: "npm",
                user_id: b"u2",
                user_name: "u2@example.com",
                user_display_name: "User 2",
                discoverable: false,
            },
            true,
            2,
        )
        .unwrap();
        save(
            &state,
            &vault_id,
            Item {
                name: "npm".into(),
                data: Some(Data::Login(Login {
                    username: "u1@example.com".into(),
                    fido2_credentials: vec![first.credential.clone(), second.credential.clone()],
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .unwrap();
        let item_id = {
            let v = state.vaults();
            let doc = v.get(&vault_id).unwrap().doc().unwrap();
            doc.items
                .iter()
                .find(|i| i.name == "npm")
                .unwrap()
                .id
                .clone()
        };

        // Sign-in with allowList naming both: selecting the second credential signs with it.
        let req = Decoded::SignIn(GetAssertionRequest {
            rp_id: "www.npmjs.com".into(),
            client_data_hash: vec![5; 32],
            allow: Some(vec![
                first.credential_id.clone(),
                second.credential_id.clone(),
            ]),
            user_verification: Some(false),
        });
        let id = start(&mut state.vaults(), req, 2).unwrap();
        let d = describe(&state.vaults(), &id).unwrap();
        assert_eq!(d.choices.len(), 2);
        assert_eq!(d.choices[1].credential_id, second.credential.credential_id);

        let r = finish(
            &state,
            &PasskeyFinishRequest {
                request_id: id,
                vault_id: vault_id.clone(),
                item_id,
                credential_id: second.credential.credential_id.clone(),
            },
        )
        .unwrap();
        let R::PasskeyResponse(resp) = r else {
            panic!("expected passkey response")
        };
        let answer = cbor::decode(&resp.encoded_response).unwrap();
        assert_eq!(
            answer
                .get_int(1)
                .unwrap()
                .get_text("id")
                .unwrap()
                .as_bytes()
                .unwrap(),
            second.credential_id.as_slice()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
