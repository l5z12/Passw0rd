//! Request handlers for Bitwarden accounts. Network calls run with `block_on` on the request's
//! blocking-pool thread and never hold the registry lock; account state is behind the account's
//! own mutex (see `passw0rd_bitwarden::account` for the plan / send / apply split).

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use passw0rd_bitwarden::BwError;
use passw0rd_bitwarden::account::{self as ops, Account};
use passw0rd_bitwarden::env::Environment;
use passw0rd_bitwarden::login::{PendingLogin, Step};
use passw0rd_bitwarden::notifications::{self, HubEvent};
use passw0rd_crypto::bitwarden::derive_master_key;
use passw0rd_crypto::{ProtectedKey, Zeroizing};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    BitwardenAccount, BitwardenLoginResult, CustomFieldType, DeviceApprovalChallenge,
    DeviceTrustChallenge, DeviceTrustMethod, ErrorCode, Event, FieldKind, FieldRef, Item,
    ItemDetail, ItemSaved, KeyConnectorChallenge, LoginRequestEvent, LoginRequestInfo,
    LoginRequestList, NewDeviceChallenge, SetPasswordChallenge, SsoChallenge, TwoFactorChallenge,
    TwoFactorProvider, VaultChangedEvent, VaultInfo, VaultStatusEvent,
    bitwarden_login_continue_request, bitwarden_login_result, event,
};
use passw0rd_vault::document;

use crate::core::State;
use crate::dispatch::{Failure, fail, invalid};
use crate::vaults::{MAX_ACCOUNTS, SharedAccount, lock_account};

impl From<BwError> for Failure {
    fn from(e: BwError) -> Self {
        let message = e.to_string();
        let code = match e {
            BwError::Server(_) => ErrorCode::Server,
            BwError::Network(_) => ErrorCode::Network,
            BwError::ServerRootChanged(_) => ErrorCode::ServerRootChanged,
            BwError::Protocol(_) | BwError::Crypto(_) => ErrorCode::Internal,
            BwError::LoggedOut(_) => ErrorCode::LoggedOut,
            BwError::WrongPassword => ErrorCode::AuthenticationFailed,
            BwError::Invalid(_) => ErrorCode::InvalidArgument,
            BwError::NotFound => ErrorCode::NotFound,
            BwError::Locked => ErrorCode::Locked,
            BwError::Forbidden(_) => ErrorCode::PermissionDenied,
            BwError::Unsupported(_) => ErrorCode::Unsupported,
            BwError::Cancelled(_) => ErrorCode::Cancelled,
            BwError::Vault(v) => return v.into(),
            BwError::Io(_) => ErrorCode::Io,
        };
        fail(code, message)
    }
}

/// Runs a future to completion on this (blocking-pool) thread.
fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(f)
}

pub(crate) fn emit_changed(state: &State, vault_id: &str) {
    state.emit(&Event {
        event: Some(event::Event::VaultChanged(VaultChangedEvent {
            vault_id: vault_id.to_owned(),
            merged_external_changes: true,
        })),
    });
}

fn emit_status(state: &State, vault_id: &str, logged_out: bool, message: String) {
    if !logged_out {
        // A sync may have brought a policy that removes PIN unlock.
        let _ = crate::dispatch::enforce_pin_policy(state, vault_id);
    }
    let vault = if logged_out {
        Some(VaultInfo {
            id: vault_id.to_owned(),
            ..VaultInfo::default()
        })
    } else {
        state.vaults().info(vault_id).ok()
    };
    state.emit(&Event {
        event: Some(event::Event::VaultStatus(VaultStatusEvent {
            vault,
            logged_out,
            message,
        })),
    });
}

/// Forgets an account on this device (explicit logout, or the server ended the session).
pub(crate) fn logout(state: &State, vault_id: &str) -> Result<(), Failure> {
    let account = {
        let mut v = state.vaults();
        if let Some(stop) = v.hubs.remove(vault_id) {
            let _ = stop.send(true);
        }
        let _ = v.unlock.forget(vault_id);
        v.accounts.remove(vault_id)
    }
    .ok_or_else(|| fail(ErrorCode::NotFound, "no such account"))?;
    lock_account(&account).forget()?;
    Ok(())
}

const EVENT_UPLOAD_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Uploads queued organization events before an explicit logout (best effort, bounded).
pub(crate) fn flush_events(state: &State, vault_id: &str) {
    let Some(account) = state.vaults().accounts.get(vault_id).cloned() else {
        return;
    };
    let _ = block(tokio::time::timeout(
        std::time::Duration::from_secs(5),
        ops::upload_events(account.as_ref()),
    ));
}

/// After an unlock or login: syncs in the background and keeps a live-update connection.
pub(crate) fn start_live(
    state: &Arc<State>,
    vault_id: &str,
    account: SharedAccount,
    sync_first: bool,
) {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let old = state.vaults().hubs.insert(vault_id.to_owned(), stop_tx);
    if let Some(old) = old {
        let _ = old.send(true);
    }
    let st = Arc::clone(state);
    let id = vault_id.to_owned();
    let on_event: Arc<dyn Fn(HubEvent) + Send + Sync> = {
        let st = Arc::clone(state);
        let id = id.clone();
        Arc::new(move |e| match e {
            HubEvent::Changed => {
                emit_changed(&st, &id);
                crate::passkeys::refresh_soon(&st);
            }
            HubEvent::Live(_) | HubEvent::Synced => emit_status(&st, &id, false, String::new()),
            HubEvent::LoggedOut => {
                // A request ending every session reports this logout itself, with why.
                if let Some(seen) = st.vaults().ending.get_mut(&id) {
                    *seen = true;
                    return;
                }
                let _ = logout(&st, &id);
                crate::passkeys::refresh_soon(&st);
                emit_status(
                    &st,
                    &id,
                    true,
                    "The server ended the session; log in again.".into(),
                );
            }
            HubEvent::LoginRequest(request_id) => st.emit(&Event {
                event: Some(event::Event::LoginRequest(LoginRequestEvent {
                    vault_id: id.clone(),
                    request_id,
                })),
            }),
        })
    };
    // Organization events go up every minute, and once more when the connection is stopped.
    {
        let account = Arc::clone(&account);
        let mut stop = stop_rx.clone();
        tokio::runtime::Handle::current().spawn(async move {
            let mut tick = tokio::time::interval(EVENT_UPLOAD_INTERVAL);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = stop.changed() => {
                        let _ = ops::upload_events(account.as_ref()).await;
                        return;
                    }
                    _ = tick.tick() => {
                        let _ = ops::upload_events(account.as_ref()).await;
                    }
                }
            }
        });
    }
    tokio::runtime::Handle::current().spawn(async move {
        if sync_first {
            match ops::sync(account.as_ref()).await {
                Ok(changed) => {
                    if changed {
                        emit_changed(&st, &id);
                        crate::passkeys::refresh_soon(&st);
                    }
                    emit_status(&st, &id, false, String::new());
                }
                Err(BwError::LoggedOut(m)) => {
                    let _ = logout(&st, &id);
                    crate::passkeys::refresh_soon(&st);
                    emit_status(&st, &id, true, m);
                    return;
                }
                Err(e) => emit_status(&st, &id, false, e.to_string()),
            }
        }
        if !lock_account(&account).has_session() {
            return;
        }
        notifications::run(account, on_event, stop_rx).await;
    });
}

// ---- unlock ---------------------------------------------------------------------------------

pub(crate) fn unlock_password(
    state: &Arc<State>,
    id: &str,
    account: SharedAccount,
    password: &[u8],
) -> Result<(), Failure> {
    let (kdf, salt) = lock_account(&account).kdf();
    let mk = derive_master_key(password, &salt, &kdf).map_err(BwError::from)?;
    lock_account(&account).unlock_with_master_key(&mk)?;
    // Trusted devices: the user asked at login to trust this device once unlocked. A failure
    // only means the next SSO login asks again.
    let _ = block(ops::trust_device_if_requested(account.as_ref()));
    start_live(state, id, account, true);
    Ok(())
}

pub(crate) fn unlock_local(
    state: &Arc<State>,
    id: &str,
    account: SharedAccount,
    local_key: &ProtectedKey<32>,
) -> Result<(), Failure> {
    lock_account(&account).unlock_with_local_key(local_key)?;
    start_live(state, id, account, true);
    Ok(())
}

pub(crate) fn verify_password(account: &SharedAccount, password: &[u8]) -> Result<(), Failure> {
    let (kdf, salt) = lock_account(account).kdf();
    let mk = derive_master_key(password, &salt, &kdf).map_err(BwError::from)?;
    lock_account(account).verify_master_key(&mk)?;
    Ok(())
}

// ---- login ----------------------------------------------------------------------------------

fn finish_login(state: &Arc<State>, account: Account) -> Result<VaultInfo, Failure> {
    let id = account.user_id().to_owned();
    let shared = Arc::new(Mutex::new(account));
    // The first sync happens before the answer so the vault opens populated.
    match block(ops::sync(shared.as_ref())) {
        Ok(_) => {}
        Err(e @ BwError::LoggedOut(_)) => return Err(e.into()),
        Err(_) => {} // Shown as offline; the background task retries.
    }
    {
        let mut v = state.vaults();
        if let Some(old) = v.accounts.insert(id.clone(), Arc::clone(&shared))
            && !Arc::ptr_eq(&old, &shared)
            && let Some(stop) = v.hubs.remove(&id)
        {
            let _ = stop.send(true);
        }
    }
    // A passkey login without PRF leaves the account locked; unlocking starts live updates.
    if lock_account(&shared).is_unlocked() {
        start_live(state, &id, shared, false);
    }
    Ok(state.vaults().info(&id)?)
}

/// `registered`: the login was in the registry before this step (a continued login). If it is
/// gone by now, the user cancelled it meanwhile and a finished login is discarded.
fn step_result(
    state: &Arc<State>,
    login_id: &str,
    step: Step,
    registered: bool,
) -> Result<R, Failure> {
    use bitwarden_login_result::Step as S;
    let step = match step {
        Step::Done(account) => {
            let removed = state.vaults().logins.remove(login_id).is_some();
            if registered && !removed {
                return Err(fail(ErrorCode::Cancelled, "the login was cancelled"));
            }
            S::Vault(finish_login(state, *account)?)
        }
        Step::TwoFactor(options) => S::TwoFactor(TwoFactorChallenge { providers: options }),
        Step::NewDevice(email) => S::NewDevice(NewDeviceChallenge { email }),
        Step::Approval(fingerprint) => S::DeviceApproval(DeviceApprovalChallenge { fingerprint }),
        Step::AdminApproval(fingerprint) => {
            S::AdminApproval(DeviceApprovalChallenge { fingerprint })
        }
        Step::Sso(url) => S::Sso(SsoChallenge { url }),
        Step::SetPassword(policy) => S::SetPassword(SetPasswordChallenge {
            policy: Some(policy),
        }),
        Step::DeviceTrust(c) => S::DeviceTrust(DeviceTrustChallenge {
            other_device: c.other_device,
            admin: c.admin,
            master_password: c.master_password,
        }),
        Step::KeyConnector(host) => S::KeyConnector(KeyConnectorChallenge { host }),
    };
    Ok(R::BitwardenLogin(BitwardenLoginResult {
        login_id: login_id.to_owned(),
        step: Some(step),
    }))
}

pub(crate) fn login(
    state: &Arc<State>,
    r: passw0rd_proto::v1::BitwardenLoginRequest,
    password: &[u8],
) -> Result<R, Failure> {
    let env = Environment::from_proto(&r.environment.unwrap_or_default())?;
    let email = r.email.trim().to_owned();
    let (store, device) = login_context(state, &env, &email)?;
    let (pending, step) = block(PendingLogin::begin(env, device, store, &email, password))?;
    register_login(state, pending, step)
}

/// Login with device: asks another device to approve; the shell continues with
/// `wait_for_approval`.
pub(crate) fn device_login(
    state: &Arc<State>,
    r: passw0rd_proto::v1::BitwardenDeviceLoginRequest,
) -> Result<R, Failure> {
    let env = Environment::from_proto(&r.environment.unwrap_or_default())?;
    let email = r.email.trim().to_owned();
    let (store, device) = login_context(state, &env, &email)?;
    let (pending, step) = block(PendingLogin::begin_with_device(env, device, store, &email))?;
    register_login(state, pending, step)
}

/// Single sign-on: the shell opens the returned address in the browser and continues with
/// `wait_for_sso`.
pub(crate) fn sso_login(
    state: &Arc<State>,
    r: &passw0rd_proto::v1::BitwardenSsoLoginRequest,
) -> Result<R, Failure> {
    let env = Environment::from_proto(&r.environment.clone().unwrap_or_default())?;
    let email = r.email.trim().to_owned();
    let (store, device) = login_context(state, &env, &email)?;
    let (pending, step) = block(PendingLogin::begin_sso(
        env,
        device,
        store,
        &r.identifier,
        &email,
    ))?;
    register_login(state, pending, step)
}

/// Log in with a passkey: Windows asks for one, and the server says whose it is.
pub(crate) fn passkey_login(
    state: &Arc<State>,
    r: &passw0rd_proto::v1::BitwardenPasskeyLoginRequest,
) -> Result<R, Failure> {
    let env = Environment::from_proto(&r.environment.clone().unwrap_or_default())?;
    let hwnd = isize::try_from(r.hwnd).map_err(|_| invalid("bad window handle"))?;
    // The account is not known yet, so the account limit counts it as a new one.
    let (store, device) = login_context(state, &env, "")?;
    let account = block(PendingLogin::with_passkey(env, device, store, |req| {
        windows_assertion(hwnd, req)
    }))?;
    let login_id = passw0rd_crypto::uuid_v4().map_err(BwError::from)?;
    step_result(state, &login_id, Step::Done(Box::new(account)), false)
}

fn register_login(state: &Arc<State>, pending: PendingLogin, step: Step) -> Result<R, Failure> {
    let login_id = passw0rd_crypto::uuid_v4().map_err(BwError::from)?;
    if !matches!(step, Step::Done(_)) {
        state
            .vaults()
            .logins
            .insert(login_id.clone(), Arc::new(tokio::sync::Mutex::new(pending)));
    }
    step_result(state, &login_id, step, false)
}

/// The account store and device identity for a new login, after checking the account limit.
fn login_context(
    state: &State,
    env: &Environment,
    email: &str,
) -> Result<
    (
        Arc<passw0rd_bitwarden::store::Store>,
        passw0rd_bitwarden::api::DeviceInfo,
    ),
    Failure,
> {
    let mut v = state.vaults();
    v.prune_logins();
    let already = v.accounts.values().any(|a| {
        let a = lock_account(a);
        a.email().eq_ignore_ascii_case(email)
            && a.environment().display_host() == env.display_host()
    });
    if !already && v.accounts.len() >= MAX_ACCOUNTS {
        return Err(invalid(format!(
            "you can be logged in to at most {MAX_ACCOUNTS} accounts; log out of one first"
        )));
    }
    Ok((Arc::clone(&v.bitwarden), v.device.clone()))
}

fn pending(state: &State, login_id: &str) -> Result<crate::vaults::SharedLogin, Failure> {
    state
        .vaults()
        .logins
        .get(login_id)
        .cloned()
        .ok_or_else(|| fail(ErrorCode::NotFound, "the login has expired; start again"))
}

/// `password`: the new master password of a `set_password` answer (from secure input).
pub(crate) fn login_continue(
    state: &Arc<State>,
    r: passw0rd_proto::v1::BitwardenLoginContinueRequest,
    password: Option<&[u8]>,
) -> Result<R, Failure> {
    use bitwarden_login_continue_request::Answer;
    use passw0rd_bitwarden::login::TrustChoice;
    let login = pending(state, &r.login_id)?;
    let still_registered = || state.vaults().logins.contains_key(&r.login_id);
    let step = block(async {
        let mut l = login.lock().await;
        if l.expired() {
            return Err(BwError::Invalid(
                "the login has expired; start again".into(),
            ));
        }
        match r.answer {
            Some(Answer::TwoFactor(a)) => {
                let provider = TwoFactorProvider::try_from(a.provider)
                    .map_err(|_| BwError::Invalid("unknown two-step method".into()))?;
                l.answer_two_factor(provider, Zeroizing::new(a.token), a.remember)
                    .await
            }
            Some(Answer::NewDeviceOtp(otp)) => l.answer_new_device(&otp).await,
            Some(Answer::Webauthn(a)) => {
                let hwnd = isize::try_from(a.hwnd)
                    .map_err(|_| BwError::Invalid("bad window handle".into()))?;
                l.answer_webauthn(|req| windows_assertion(hwnd, req), a.remember)
                    .await
            }
            // Cancelling removes the login from the registry; the waits notice between checks.
            Some(Answer::WaitForApproval(_)) => l.wait_for_approval(|| !still_registered()).await,
            Some(Answer::WaitForSso(_)) => l.wait_for_sso(|| !still_registered()).await,
            Some(Answer::SetPassword(a)) => {
                let password = password.unwrap_or_default();
                l.set_password(password, &a.hint).await
            }
            Some(Answer::DeviceTrust(a)) => {
                let choice = match DeviceTrustMethod::try_from(a.method) {
                    Ok(DeviceTrustMethod::OtherDevice) => TrustChoice::OtherDevice,
                    Ok(DeviceTrustMethod::Admin) => TrustChoice::Admin,
                    Ok(DeviceTrustMethod::MasterPassword) => TrustChoice::MasterPassword,
                    _ => return Err(BwError::Invalid("choose how to unlock".into())),
                };
                l.answer_device_trust(choice, a.remember).await
            }
            Some(Answer::ConfirmKeyConnector(_)) => l.confirm_key_connector().await,
            None => Err(BwError::Invalid("missing answer".into())),
        }
    })?;
    step_result(state, &r.login_id, step, true)
}

// ---- login requests from other devices ------------------------------------------------------

/// `check_only`: see which are still pending, keeping the shown requests' keys as shown.
pub(crate) fn login_requests(
    state: &State,
    account: &SharedAccount,
    check_only: bool,
) -> Result<R, Failure> {
    let requests = if check_only {
        block(ops::pending_login_requests(account.as_ref()))?
    } else {
        block(ops::login_requests(account.as_ref()))?
    };
    let lifetime = i64::try_from(passw0rd_bitwarden::auth_request::REQUEST_LIFETIME.as_millis())
        .unwrap_or(i64::MAX);
    Ok(R::LoginRequestList(LoginRequestList {
        windows_hello: state.hello_required(),
        requests: requests
            .into_iter()
            .map(|r| LoginRequestInfo {
                id: r.id,
                device: r.device,
                ip_address: r.ip_address,
                created: r.created,
                fingerprint: r.fingerprint,
                expires: r.created.saturating_add(lifetime),
            })
            .collect(),
    }))
}

/// Approving sends the account key to the other device, so with Windows Hello set up it needs
/// Hello as well as the click (which another program running as the user could make). The Hello
/// prompt names the account, the device and the fingerprint phrase. If Hello is cancelled or
/// fails, nothing is sent and the request stays open.
pub(crate) fn answer_login_request(
    state: &State,
    account: &SharedAccount,
    r: &passw0rd_proto::v1::AnswerLoginRequestRequest,
) -> Result<(), Failure> {
    if r.approve {
        let (email, request) = ops::shown_login_request(account.as_ref(), &r.request_id)?;
        let device = if request.device.is_empty() {
            "an unknown device"
        } else {
            request.device.as_str()
        };
        let message = format!(
            "Approve the login to {email} on {device}? Fingerprint phrase: {}",
            request.fingerprint.join("-")
        );
        state
            .confirm_with_hello(r.hwnd, &message)
            .map_err(|e| match e.code {
                ErrorCode::Cancelled => fail(
                    ErrorCode::Cancelled,
                    "Windows Hello was cancelled, so the login wasn't approved. The request stays open until it expires.",
                ),
                _ => fail(
                    e.code,
                    format!("{} The login wasn't approved.", e.message),
                ),
            })?;
    }
    block(ops::answer_login_request(
        account.as_ref(),
        &r.request_id,
        r.approve,
    ))?;
    Ok(())
}

/// Gets a WebAuthn assertion from Windows (security key, Windows Hello passkey, phone).
fn windows_assertion(
    hwnd: isize,
    req: &passw0rd_bitwarden::webauthn::AssertionRequest,
) -> Result<passw0rd_bitwarden::webauthn::Assertion, BwError> {
    use passw0rd_bitwarden::webauthn::{Assertion, UserVerification as Uv};
    use passw0rd_win::webauthn::{self as win, UserVerification, WebAuthnError};
    let allow: Vec<win::Credential<'_>> = req
        .allow_credentials
        .iter()
        .map(|c| win::Credential {
            id: &c.id,
            transports: win::transport_mask(&c.transports),
        })
        .collect();
    let request = win::GetAssertion {
        rp_id: &req.rp_id,
        client_data_json: &req.client_data_json,
        allow_credentials: &allow,
        app_id: req.app_id.as_deref(),
        user_verification: match req.user_verification {
            Uv::Required => UserVerification::Required,
            Uv::Preferred => UserVerification::Preferred,
            Uv::Discouraged => UserVerification::Discouraged,
        },
        timeout_ms: req.timeout_ms,
        prf: req.prf.as_ref(),
    };
    let a = win::get_assertion(hwnd, &request).map_err(|e| match e {
        WebAuthnError::Cancelled | WebAuthnError::TimedOut => BwError::Cancelled(e.to_string()),
        WebAuthnError::NotAvailable => BwError::Unsupported(e.to_string()),
        WebAuthnError::NotFound
        | WebAuthnError::Exists
        | WebAuthnError::Invalid(_)
        | WebAuthnError::Failed(_) => BwError::Invalid(e.to_string()),
    })?;
    Ok(Assertion {
        credential_id: a.credential_id,
        authenticator_data: a.authenticator_data,
        signature: a.signature,
        user_handle: a.user_id,
        used_app_id: a.used_app_id,
        prf: a.prf,
    })
}

pub(crate) fn send_code(
    state: &State,
    r: &passw0rd_proto::v1::BitwardenSendCodeRequest,
) -> Result<(), Failure> {
    let login = pending(state, &r.login_id)?;
    block(async {
        let l = login.lock().await;
        if r.new_device {
            l.resend_new_device_code().await
        } else {
            l.send_two_factor_email().await
        }
    })?;
    Ok(())
}

fn kdf_proto(kdf: &passw0rd_crypto::bitwarden::Kdf) -> passw0rd_proto::v1::BitwardenKdf {
    use passw0rd_crypto::bitwarden::Kdf;
    match *kdf {
        Kdf::Pbkdf2 { iterations } => passw0rd_proto::v1::BitwardenKdf {
            kind: 0,
            iterations,
            ..Default::default()
        },
        Kdf::Argon2id {
            memory_mib,
            iterations,
            parallelism,
        } => passw0rd_proto::v1::BitwardenKdf {
            kind: 1,
            iterations,
            memory_mib,
            parallelism,
        },
    }
}

pub(crate) fn account_details(
    account: &SharedAccount,
    live_hub: bool,
) -> Result<BitwardenAccount, Failure> {
    let a = lock_account(account);
    Ok(BitwardenAccount {
        vault_id: a.user_id().to_owned(),
        user_id: a.user_id().to_owned(),
        email: a.email().to_owned(),
        name: a.name().to_owned(),
        environment: Some(a.environment().to_proto()),
        fingerprint: a.fingerprint().unwrap_or_default(),
        last_sync: a.last_sync(),
        premium: a.premium(),
        weak_kdf: a.weak_kdf(),
        email_verified: a.email_verified(),
        live_updates: live_hub && a.status.live,
        kdf: Some(kdf_proto(&a.kdf().0)),
        has_master_password: a.has_master_password(),
    })
}

// ---- items ----------------------------------------------------------------------------------

/// Blanks what a "hide passwords" collection must not reveal.
fn hide_passwords(item: &mut Item) {
    match &mut item.data {
        Some(Data::Login(l)) => {
            l.password.clear();
            l.totp.clear();
        }
        Some(Data::Card(c)) => c.code.clear(),
        Some(Data::SshKey(k)) => k.private_key.clear(),
        _ => {}
    }
    for f in &mut item.fields {
        if f.r#type == CustomFieldType::Hidden as i32 {
            f.value.clear();
        }
    }
    item.password_history.clear();
}

pub(crate) fn list(
    account: &SharedAccount,
    r: &passw0rd_proto::v1::ListItemsRequest,
) -> Result<R, Failure> {
    let a = lock_account(account);
    let mut list = document::list_with(a.doc()?, r.filter.as_ref(), &r.query, |i| {
        a.permissions(&i.id)
    });
    list.organizations = a.organizations()?.to_vec();
    list.collections = a.collections()?.to_vec();
    Ok(R::ItemList(list))
}

pub(crate) fn get(
    account: &SharedAccount,
    r: &passw0rd_proto::v1::GetItemRequest,
) -> Result<R, Failure> {
    let mut a = lock_account(account);
    // The detail view opens an item without its secrets (editing asks for them).
    if !r.include_secrets {
        a.record_event(passw0rd_bitwarden::events::kind::VIEWED, &r.item_id);
    }
    let item = document::find(a.doc()?, &r.item_id)?;
    let permissions = a.permissions(&r.item_id);
    let (redacted, present) = document::redacted(item);
    let mut out = if r.include_secrets && permissions.view_password {
        document::for_edit(item)
    } else if r.include_secrets {
        let mut copy = document::for_edit(item);
        hide_passwords(&mut copy);
        copy
    } else {
        redacted
    };
    if !permissions.view_password {
        hide_passwords(&mut out);
    }
    let present: Vec<FieldKind> = if permissions.view_password {
        present
    } else {
        present
            .into_iter()
            .filter(|k| {
                !matches!(
                    k,
                    FieldKind::Password
                        | FieldKind::TotpSecret
                        | FieldKind::PasswordHistory
                        | FieldKind::CardCode
                        | FieldKind::SshPrivateKey
                        | FieldKind::CustomField
                )
            })
            .collect()
    };
    Ok(R::ItemDetail(ItemDetail {
        secret_type_fields: document::secret_type_fields(item),
        item: Some(out),
        secret_fields_present: present.into_iter().map(|k| k as i32).collect(),
        permissions: Some(permissions),
    }))
}

/// The plaintext of one field, honouring "hide passwords".
pub(crate) fn field_value(
    account: &SharedAccount,
    item_id: &str,
    field: &FieldRef,
) -> Result<Zeroizing<String>, Failure> {
    let a = lock_account(account);
    let item = document::find(a.doc()?, item_id)?;
    if !a.permissions(item_id).view_password
        && field.kind != FieldKind::Totp as i32
        && document::is_password_like(item, field)
    {
        return Err(fail(
            ErrorCode::PermissionDenied,
            "the organization hides this item's password from you",
        ));
    }
    Ok(document::field_value(item, field)?)
}

pub(crate) fn with_doc<T>(
    account: &SharedAccount,
    f: impl FnOnce(&passw0rd_proto::v1::VaultDocument) -> passw0rd_vault::Result<T>,
) -> Result<T, Failure> {
    let a = lock_account(account);
    Ok(f(a.doc()?)?)
}

pub(crate) fn save(account: &SharedAccount, item: Item, keep: bool) -> Result<R, Failure> {
    let summary = block(ops::save_item(account.as_ref(), item, keep))?;
    Ok(R::ItemSaved(ItemSaved {
        item: Some(summary),
    }))
}

pub(crate) fn delete(
    account: &SharedAccount,
    item_id: &str,
    permanent: bool,
) -> Result<(), Failure> {
    Ok(block(ops::trash_item(
        account.as_ref(),
        item_id,
        permanent,
    ))?)
}

pub(crate) fn restore(account: &SharedAccount, item_id: &str) -> Result<(), Failure> {
    Ok(block(ops::restore_item(account.as_ref(), item_id))?)
}

pub(crate) fn empty_trash(account: &SharedAccount) -> Result<(), Failure> {
    Ok(block(ops::empty_trash(account.as_ref()))?)
}

pub(crate) fn favorite(
    account: &SharedAccount,
    item_id: &str,
    favorite: bool,
) -> Result<(), Failure> {
    Ok(block(ops::set_favorite(
        account.as_ref(),
        item_id,
        favorite,
    ))?)
}

pub(crate) fn archive(
    account: &SharedAccount,
    item_id: &str,
    archive: bool,
) -> Result<(), Failure> {
    Ok(block(ops::archive_item(
        account.as_ref(),
        item_id,
        archive,
    ))?)
}

pub(crate) fn save_folder(
    account: &SharedAccount,
    folder: passw0rd_proto::v1::Folder,
) -> Result<passw0rd_proto::v1::Folder, Failure> {
    Ok(block(ops::save_folder(account.as_ref(), folder))?)
}

pub(crate) fn delete_folder(account: &SharedAccount, folder_id: &str) -> Result<(), Failure> {
    Ok(block(ops::delete_folder(account.as_ref(), folder_id))?)
}

pub(crate) fn share(
    account: &SharedAccount,
    r: &passw0rd_proto::v1::ShareItemRequest,
) -> Result<R, Failure> {
    let summary = block(ops::share_item(
        account.as_ref(),
        &r.item_id,
        &r.organization_id,
        &r.collection_ids,
    ))?;
    Ok(R::ItemSaved(ItemSaved {
        item: Some(summary),
    }))
}

pub(crate) fn set_collections(
    account: &SharedAccount,
    r: &passw0rd_proto::v1::SetItemCollectionsRequest,
) -> Result<(), Failure> {
    Ok(block(ops::set_collections(
        account.as_ref(),
        &r.item_id,
        &r.collection_ids,
    ))?)
}

pub(crate) fn add_attachment(
    account: &SharedAccount,
    item_id: &str,
    name: &str,
    data: &[u8],
) -> Result<R, Failure> {
    let summary = block(ops::add_attachment(account.as_ref(), item_id, name, data))?;
    Ok(R::ItemSaved(ItemSaved {
        item: Some(summary),
    }))
}

pub(crate) fn delete_attachment(
    account: &SharedAccount,
    item_id: &str,
    attachment_id: &str,
) -> Result<(), Failure> {
    Ok(block(ops::delete_attachment(
        account.as_ref(),
        item_id,
        attachment_id,
    ))?)
}

pub(crate) fn export_attachment(
    account: &SharedAccount,
    item_id: &str,
    attachment_id: &str,
    path: &str,
) -> Result<(), Failure> {
    let data = block(ops::download_attachment(
        account.as_ref(),
        item_id,
        attachment_id,
    ))?;
    std::fs::write(PathBuf::from(path), &*data).map_err(BwError::from)?;
    Ok(())
}

/// Full sync on request (the "Sync now" button).
pub(crate) fn sync(state: &State, id: &str, account: &SharedAccount) -> Result<(), Failure> {
    match block(ops::sync(account.as_ref())) {
        Ok(changed) => {
            if changed {
                emit_changed(state, id);
            }
            Ok(())
        }
        Err(e @ BwError::LoggedOut(_)) => {
            let _ = logout(state, id);
            emit_status(state, id, true, e.to_string());
            Err(e.into())
        }
        Err(e) => Err(e.into()),
    }
}

// ---- import / export / transfer (see crate::interchange) -------------------------------------

/// Creates an item; returns its new id.
pub(crate) fn create_item(account: &SharedAccount, item: Item) -> Result<String, Failure> {
    Ok(block(ops::save_item(account.as_ref(), item, false))?.id)
}

pub(crate) fn attach(
    account: &SharedAccount,
    item_id: &str,
    name: &str,
    data: &[u8],
) -> Result<(), Failure> {
    block(ops::add_attachment(account.as_ref(), item_id, name, data))?;
    Ok(())
}

/// The content of an attachment (downloaded and decrypted).
pub(crate) fn attachment_bytes(
    account: &SharedAccount,
    item_id: &str,
    attachment_id: &str,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    Ok(block(ops::download_attachment(
        account.as_ref(),
        item_id,
        attachment_id,
    ))?)
}

/// The id of the account's folder named `name` (created if missing).
pub(crate) fn ensure_folder(account: &SharedAccount, name: &str) -> Result<String, Failure> {
    let existing = with_doc(account, |doc| {
        Ok(doc
            .folders
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .map(|f| f.id.clone()))
    })?;
    if let Some(id) = existing {
        return Ok(id);
    }
    let folder = save_folder(
        account,
        passw0rd_proto::v1::Folder {
            id: String::new(),
            name: name.to_owned(),
            revision_date: 0,
        },
    )?;
    Ok(folder.id)
}

// ---- account settings (M8) --------------------------------------------------------------------

fn account_for(state: &State, vault_id: &str) -> Result<SharedAccount, Failure> {
    state
        .vaults()
        .account(vault_id)
        .ok_or_else(|| invalid("these settings exist only for Bitwarden accounts"))
}

fn secret(r: Option<&passw0rd_proto::v1::SecureInputRef>) -> Result<Zeroizing<String>, Failure> {
    crate::secure_input::text(r).map_err(invalid)
}

/// The server ended every session: forget the account here and tell the shell.
fn signed_out(state: &State, vault_id: &str, why: &str) {
    let _ = logout(state, vault_id);
    emit_status(state, vault_id, true, why.to_owned());
}

/// Runs a request that ends every session of the account. The server's LogOut push for it reaches
/// the live connection before the response, so the connection leaves the logout to this request,
/// which reports it once, with `why`. If the request fails after the push came, the session has
/// still ended and is reported as such.
fn ending_sessions(
    state: &State,
    vault_id: &str,
    why: &str,
    request: impl Future<Output = Result<(), BwError>>,
) -> Result<R, Failure> {
    state.vaults().ending.insert(vault_id.to_owned(), false);
    let result = block(request);
    let pushed = state.vaults().ending.remove(vault_id).unwrap_or(false);
    match result {
        Ok(()) => {
            signed_out(state, vault_id, why);
            Ok(R::Ok(passw0rd_proto::v1::Ok {}))
        }
        Err(e) => {
            if pushed {
                signed_out(
                    state,
                    vault_id,
                    "The server ended the session; log in again.",
                );
            }
            Err(e.into())
        }
    }
}

pub(crate) fn change_master_password(
    state: &State,
    r: &passw0rd_proto::v1::ChangeMasterPasswordRequest,
) -> Result<R, Failure> {
    let account = account_for(state, &r.vault_id)?;
    let current = secret(r.current_password.as_ref())?;
    let new = secret(r.new_password.as_ref())?;
    let kdf = r.kdf.as_ref().map(|k| match k.kind {
        1 => passw0rd_crypto::bitwarden::Kdf::Argon2id {
            memory_mib: k.memory_mib,
            iterations: k.iterations,
            parallelism: k.parallelism,
        },
        _ => passw0rd_crypto::bitwarden::Kdf::Pbkdf2 {
            iterations: k.iterations,
        },
    });
    let why = if r.kdf.is_some() {
        "The encryption settings were changed. Log in again."
    } else {
        "The master password was changed. Log in again with the new one."
    };
    ending_sessions(
        state,
        &r.vault_id,
        why,
        ops::change_master_password(
            account.as_ref(),
            current.as_bytes(),
            new.as_bytes(),
            &r.hint,
            kdf,
        ),
    )
}

pub(crate) fn deauthorize_sessions(
    state: &State,
    r: &passw0rd_proto::v1::DeauthorizeSessionsRequest,
) -> Result<R, Failure> {
    let account = account_for(state, &r.vault_id)?;
    let password = secret(r.password.as_ref())?;
    ending_sessions(
        state,
        &r.vault_id,
        "Every session of the account was ended. Log in again.",
        ops::deauthorize_sessions(account.as_ref(), password.as_bytes()),
    )
}

pub(crate) fn delete_account(
    state: &State,
    r: &passw0rd_proto::v1::DeleteAccountRequest,
) -> Result<R, Failure> {
    let account = account_for(state, &r.vault_id)?;
    let password = secret(r.password.as_ref())?;
    ending_sessions(
        state,
        &r.vault_id,
        "The account was deleted.",
        ops::delete_account(account.as_ref(), password.as_bytes()),
    )
}

/// Accounts whose server's certificate chain ended at another root than the remembered one.
pub(crate) fn server_root_changes(state: &State) -> R {
    let accounts: Vec<(String, SharedAccount)> = {
        let v = state.vaults();
        v.ids()
            .into_iter()
            .filter_map(|id| v.account(&id).map(|a| (id, a)))
            .collect()
    };
    let mut changes = Vec::new();
    for (vault_id, account) in accounts {
        let g = lock_account(&account);
        let Some(root) = g.refused_server_root() else {
            continue;
        };
        let previous_subject = g
            .api()
            .trust()
            .roots()
            .into_iter()
            .find(|r| r.host == root.host)
            .map(|r| r.subject)
            .unwrap_or_default();
        changes.push(passw0rd_proto::v1::ServerRootChange {
            vault_id,
            account: g.email().to_owned(),
            fingerprint: root.fingerprint(),
            host: root.host,
            subject: root.subject,
            previous_subject,
        });
    }
    R::ServerRootChangeList(passw0rd_proto::v1::ServerRootChangeList { changes })
}

/// The user accepts the account's refused root.
pub(crate) fn trust_server_root(
    state: &State,
    r: &passw0rd_proto::v1::TrustServerRootRequest,
) -> Result<R, Failure> {
    let account = state
        .vaults()
        .account(&r.vault_id)
        .ok_or_else(|| invalid("not a Bitwarden account"))?;
    let refused = lock_account(&account)
        .refused_server_root()
        .ok_or_else(|| invalid("no server certificate is waiting"))?;
    // Not while holding the account: the prompt waits for the user.
    state.confirm_with_hello(
        r.hwnd,
        &format!(
            "Trust the new certificate of {}? It now comes from \u{201c}{}\u{201d}. Only if you know the server changed.",
            refused.host, refused.subject
        ),
    )?;
    lock_account(&account).trust_refused_server_root(&refused)?;
    Ok(R::Ok(passw0rd_proto::v1::Ok {}))
}
