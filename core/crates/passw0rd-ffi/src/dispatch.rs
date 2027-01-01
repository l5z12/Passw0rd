//! Routes decoded requests to the services that implement them. Runs on the blocking pool
//! (Argon2id, file I/O, Windows Hello prompts and server round trips all block).
//!
//! Vault-scoped operations go to the local vault or, when the id names a Bitwarden account, to
//! [`crate::bw`].

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use passw0rd_bitwarden::policies::kind as policy_kind;
use passw0rd_crypto::kdf::Argon2Params;
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::{
    CoreInfo, CreatedVault, Error, ErrorCode, Event, FieldKind, FolderSaved, Generated,
    GeneratorHistory, HardwareKey, HardwareKeyList, HelloStatus, ItemDetail, ItemSaved,
    Ok as OkResponse, PingResponse, RecoveryKey, Request, Response, RevealedField, TotpCode,
    VaultChangedEvent, VaultFormat, VaultList, VaultLockedEvent, event, generate_request, response,
    unlock_vault_request, username_options,
};
use passw0rd_tools::generator;
use passw0rd_vault::VaultError;
use passw0rd_vault::document;
use passw0rd_vault::local_unlock::LocalUnlockStore;
use passw0rd_vault::session::LocalVault;

use crate::hardware;
use crate::kdbx_settings;
use crate::local::{self, LocalFile};

use crate::bw;
use crate::core::State;
use crate::secure_input;
use crate::vaults::{SharedAccount, lock_account};
use crate::{passkeys, sends};

type R = response::Result;

/// A failed request: an error code plus a message safe to show (never secret material).
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) code: ErrorCode,
    pub(crate) message: String,
}

pub(crate) fn fail(code: ErrorCode, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> Failure {
    fail(ErrorCode::InvalidArgument, message)
}

fn unsupported_for_accounts(what: &str) -> Failure {
    fail(
        ErrorCode::Unsupported,
        format!("{what} is not available for Bitwarden accounts"),
    )
}

impl From<VaultError> for Failure {
    fn from(e: VaultError) -> Self {
        let code = match &e {
            VaultError::Authentication => ErrorCode::AuthenticationFailed,
            VaultError::Locked => ErrorCode::Locked,
            VaultError::NotFound => ErrorCode::NotFound,
            VaultError::Invalid(_) => ErrorCode::InvalidArgument,
            VaultError::Corrupt(_) | VaultError::UnsupportedVersion(_) => ErrorCode::Corrupt,
            VaultError::Io(_) => ErrorCode::Io,
            VaultError::Conflict => ErrorCode::Conflict,
            VaultError::PinDisabled => ErrorCode::PinDisabled,
            VaultError::AlreadyExists => ErrorCode::AlreadyExists,
            VaultError::Unsupported(_) => ErrorCode::Unsupported,
            VaultError::Crypto(_) => ErrorCode::Internal,
        };
        fail(code, e.to_string())
    }
}

impl From<passw0rd_tools::ToolError> for Failure {
    fn from(e: passw0rd_tools::ToolError) -> Self {
        invalid(e.to_string())
    }
}

impl From<passw0rd_win::hello::HelloError> for Failure {
    fn from(e: passw0rd_win::hello::HelloError) -> Self {
        use passw0rd_win::hello::HelloError;
        let code = match e {
            HelloError::NotAvailable => ErrorCode::Unsupported,
            HelloError::KeyMissing => ErrorCode::NotFound,
            HelloError::Cancelled => ErrorCode::Cancelled,
            HelloError::Failed(_) => ErrorCode::Internal,
        };
        fail(code, e.to_string())
    }
}

pub(crate) fn error_response(code: ErrorCode, message: &str) -> Response {
    Response {
        result: Some(R::Error(Error {
            code: code as i32,
            message: message.to_owned(),
        })),
    }
}

pub(crate) fn dispatch(state: &Arc<State>, request: Request) -> Response {
    match handle(state, request) {
        Ok(result) => Response {
            result: Some(result),
        },
        Err(f) => error_response(f.code, &f.message),
    }
}

fn secure_text(
    r: Option<&passw0rd_proto::v1::SecureInputRef>,
) -> Result<passw0rd_crypto::Zeroizing<String>, Failure> {
    secure_input::text(r).map_err(invalid)
}

fn ok() -> R {
    R::Ok(OkResponse {})
}

/// The Bitwarden account a vault id names, if it names one.
fn account(state: &State, id: &str) -> Option<SharedAccount> {
    state.vaults().account(id)
}

/// The Bitwarden account for a Send request (local vaults have no Sends).
const LOGIN_REQUESTS_UNSUPPORTED: &str = "login requests exist only for Bitwarden accounts";

fn send_account(state: &State, id: &str) -> Result<SharedAccount, Failure> {
    bitwarden_account(state, id, "Send is available for Bitwarden accounts")
}

/// The Bitwarden account `id`; a local vault gets `unsupported`.
fn bitwarden_account(state: &State, id: &str, unsupported: &str) -> Result<SharedAccount, Failure> {
    if let Some(a) = account(state, id) {
        return Ok(a);
    }
    state.vaults().get(id)?;
    Err(fail(ErrorCode::Unsupported, unsupported))
}

fn vault_info(state: &State, id: &str) -> Result<R, Failure> {
    Ok(R::Vault(state.vaults().info(id)?))
}

/// Operations after which Windows' passkey autofill list may be out of date: item changes,
/// vaults opening or going away, and every passkey request (one for a passkey Passw0rd no longer
/// has means Windows still lists it).
fn changes_passkeys(op: &Op) -> bool {
    matches!(
        op,
        Op::SaveItem(_)
            | Op::DeleteItem(_)
            | Op::RestoreItem(_)
            | Op::EmptyTrash(_)
            | Op::ArchiveItem(_)
            | Op::Import(_)
            | Op::TransferItems(_)
            | Op::ConvertVault(_)
            | Op::ShareItem(_)
            | Op::SyncVault(_)
            | Op::UnlockVault(_)
            | Op::OpenLocalVault(_)
            | Op::CloseVault(_)
            | Op::BitwardenLogout(_)
            | Op::DeleteAccount(_)
            | Op::PasskeyBegin(_)
            | Op::PasskeyFinish(_)
            | Op::PasskeyCancel(_)
    )
}

fn handle(state: &Arc<State>, request: Request) -> Result<R, Failure> {
    let refresh = request.op.as_ref().is_some_and(changes_passkeys);
    let result = handle_op(state, request);
    if refresh {
        passkeys::refresh_soon(state);
    }
    result
}

#[allow(clippy::too_many_lines)] // One arm per operation keeps the protocol surface in one place.
fn handle_op(state: &Arc<State>, request: Request) -> Result<R, Failure> {
    let op = request
        .op
        .ok_or_else(|| invalid("request has no operation"))?;
    match op {
        Op::Ping(p) => Ok(R::Ping(PingResponse { payload: p.payload })),
        Op::GetCoreInfo(_) => Ok(R::CoreInfo(core_info())),

        // ---- vaults ----------------------------------------------------------------------
        Op::ListVaults(_) => {
            let v = state.vaults();
            Ok(R::VaultList(VaultList {
                vaults: v.ids().iter().filter_map(|id| v.info(id).ok()).collect(),
            }))
        }
        Op::CreateLocalVault(r) => {
            let password = match &r.password {
                Some(p) => secure_text(Some(p))?,
                None => passw0rd_crypto::Zeroizing::new(String::new()),
            };
            let path = PathBuf::from(r.path.trim());
            if path.as_os_str().is_empty() {
                return Err(invalid("choose where to save the vault"));
            }
            let name = if r.name.trim().is_empty() {
                path.file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Vault".into())
            } else {
                r.name
            };
            let kdbx = r.format == VaultFormat::Kdbx as i32;
            let key_file =
                (!r.key_file_path.trim().is_empty()).then(|| PathBuf::from(r.key_file_path.trim()));
            if !kdbx && (key_file.is_some() || r.hardware_key.is_some()) {
                return Err(invalid("key files and YubiKeys are for KeePass databases"));
            }
            if kdbx && password.is_empty() && key_file.is_none() && r.hardware_key.is_none() {
                return Err(invalid(
                    "enter a master password, or choose a key file or a YubiKey",
                ));
            }
            let backups = state.vaults().backups();
            // Key derivation takes a while: build the file without holding the registry.
            let (vault, recovery_key) = if kdbx {
                let key = local::kdbx_key(
                    password.as_bytes(),
                    key_file.as_deref(),
                    r.hardware_key.as_ref(),
                )?;
                // As KeePassXC does: the KDF benchmarked to the decryption time (1 s by default).
                let time = kdbx_settings::decryption_time(r.kdbx_decryption_time_ms)?;
                let mut settings = passw0rd_kdbx::format::Settings::new_default()?;
                settings.kdf = settings.kdf.benchmarked(time)?;
                let v = passw0rd_kdbx::KdbxVault::create_with(
                    &path,
                    &name,
                    key,
                    Some(backups),
                    settings,
                    Some(time),
                )?;
                (LocalFile::Kdbx(v), String::new())
            } else {
                let (v, rk) = LocalVault::create(
                    &path,
                    &name,
                    password.as_bytes(),
                    Argon2Params::LOCAL_VAULT_DEFAULT,
                    Some(backups),
                )?;
                (LocalFile::Pw0(v), rk.to_string())
            };
            let mut v = state.vaults();
            let id = v.insert(vault)?;
            v.observe_generation(&id)?;
            Ok(R::CreatedVault(CreatedVault {
                vault: Some(v.info(&id)?),
                recovery_key,
            }))
        }
        Op::OpenLocalVault(r) => {
            let path = PathBuf::from(r.path.trim());
            let mut v = state.vaults();
            if let Some(existing) = v.find_by_path(&path) {
                let id = existing.id().to_owned();
                return Ok(R::Vault(v.info(&id)?));
            }
            let vault = LocalFile::open(&path, v.backups())?;
            let id = v.insert(vault)?;
            Ok(R::Vault(v.info(&id)?))
        }
        Op::GenerateKeyFile(r) => {
            let path = PathBuf::from(r.path.trim());
            if path.as_os_str().is_empty() {
                return Err(invalid("choose where to save the key file"));
            }
            if path.exists() {
                return Err(VaultError::AlreadyExists.into());
            }
            let data = passw0rd_kdbx::key::generate_key_file()?;
            passw0rd_vault::session::write_atomic(&path, &data)?;
            Ok(ok())
        }
        Op::SetHardwareUnlock(r) => {
            if !r.enable {
                {
                    let mut v = state.vaults();
                    if !v.contains(&r.vault_id) {
                        return Err(VaultError::NotFound.into());
                    }
                    v.unlock.disable_hardware(&r.vault_id)?;
                }
                forget_unused_local_key(state, &r.vault_id)?;
                return vault_info(state, &r.vault_id);
            }
            let key = match account(state, &r.vault_id) {
                Some(a) => lock_account(&a).local_key().map_err(Failure::from)?,
                None => state.vaults().get(&r.vault_id)?.quick_unlock_key()?,
            };
            let choice = r.key.ok_or_else(|| invalid("choose a hardware key"))?;
            // Touch, PIN or the Windows prompt can take a while: no registry lock meanwhile.
            let (challenge, response) = hardware::enroll(&choice, r.hwnd)?;
            let mut v = state.vaults();
            if !v.contains(&r.vault_id) {
                return Err(VaultError::NotFound.into());
            }
            v.unlock
                .enable_hardware(&r.vault_id, challenge, &response, &key)?;
            Ok(R::Vault(v.info(&r.vault_id)?))
        }
        Op::AddVaultHardwareKey(r) => {
            if vault_policy(state, &r.vault_id).verify
                && !secure_input::is_from_secure_desktop(r.password.as_ref())
            {
                return Err(invalid(
                    "the master password must be typed on the secure desktop",
                ));
            }
            let password = secure_text(r.password.as_ref())?;
            let choice = r.key.ok_or_else(|| invalid("choose a hardware key"))?;
            if !matches!(state.vaults().get(&r.vault_id)?, LocalFile::Pw0(_)) {
                return Err(invalid(
                    "hardware key slots are for Passw0rd vaults (KeePass databases use a YubiKey in their key)",
                ));
            }
            let (challenge, response) = hardware::enroll(&choice, r.hwnd)?;
            let mut v = state.vaults();
            match v.get_mut(&r.vault_id)? {
                LocalFile::Pw0(vault) => {
                    vault.add_hardware_slot(
                        password.as_bytes(),
                        challenge,
                        &response,
                        r.require,
                    )?;
                }
                LocalFile::Kdbx(_) => return Err(VaultError::NotFound.into()),
            }
            Ok(R::Vault(v.info(&r.vault_id)?))
        }
        Op::SetDeviceBinding(r) => {
            if vault_policy(state, &r.vault_id).verify
                && !secure_input::is_from_secure_desktop(r.password.as_ref())
            {
                return Err(invalid(
                    "the master password must be typed on the secure desktop",
                ));
            }
            let password = secure_text(r.password.as_ref())?;
            let mut v = state.vaults();
            match v.get_mut(&r.vault_id)? {
                LocalFile::Pw0(vault) => {
                    if r.bound {
                        vault.bind_to_device(password.as_bytes())?;
                    } else {
                        vault.unbind_from_device(password.as_bytes())?;
                    }
                }
                LocalFile::Kdbx(_) => {
                    return Err(fail(
                        ErrorCode::Unsupported,
                        "only Passw0rd vaults can be tied to this PC",
                    ));
                }
            }
            Ok(R::Vault(v.info(&r.vault_id)?))
        }
        Op::GetKdbxEncryption(r) => {
            if account(state, &r.vault_id).is_some() {
                return Err(unsupported_for_accounts("KeePass encryption settings"));
            }
            Ok(R::KdbxEncryption(kdbx_settings::get(state, &r.vault_id)?))
        }
        Op::SetKdbxEncryption(r) => {
            if account(state, &r.vault_id).is_some() {
                return Err(unsupported_for_accounts("KeePass encryption settings"));
            }
            Ok(R::KdbxEncryption(kdbx_settings::set(state, r)?))
        }
        Op::BenchmarkKdbxKdf(r) => Ok(R::KdbxKdfBenchmark(kdbx_settings::benchmark(&r)?)),
        Op::RemoveVaultHardwareKey(r) => {
            if vault_policy(state, &r.vault_id).verify
                && !secure_input::is_from_secure_desktop(r.password.as_ref())
            {
                return Err(invalid(
                    "the master password must be typed on the secure desktop",
                ));
            }
            let password = secure_text(r.password.as_ref())?;
            let mut v = state.vaults();
            match v.get_mut(&r.vault_id)? {
                LocalFile::Pw0(vault) => {
                    vault.remove_hardware_slot(password.as_bytes(), r.index as usize)?;
                }
                LocalFile::Kdbx(_) => return Err(VaultError::NotFound.into()),
            }
            Ok(R::Vault(v.info(&r.vault_id)?))
        }
        Op::ChangeMasterPassword(r) => bw::change_master_password(state, &r),
        Op::DeauthorizeSessions(r) => bw::deauthorize_sessions(state, &r),
        Op::DeleteAccount(r) => bw::delete_account(state, &r),
        Op::GetIcons(r) => crate::icons::get(state, &r),
        Op::ClearIconCache(_) => crate::icons::clear(state),
        Op::SetSshAgent(r) => crate::ssh::set(state, r.enable),
        Op::SshAgentStatus(_) => Ok(crate::ssh::get_status(state)),
        Op::AnswerSshRequest(r) => crate::ssh::answer(state, &r),
        Op::SignSettings(r) => crate::settings::sign(state, &r),
        Op::VerifySettings(r) => Ok(crate::settings::verify(state, &r)),
        Op::ListRefusedDlls(_) => refused_dlls(),
        Op::OpenLink(r) => open_link(&r.uri),
        Op::SetHardeningOptOuts(r) => set_hardening_opt_outs(r.mask),
        Op::AllowMoreSecrets(r) => {
            state.allow_more_secrets(r.hwnd)?;
            Ok(ok())
        }
        Op::PromptSecureDesktop(r) => prompt_secure_desktop(&r),
        Op::ListServerRootChanges(_) => Ok(bw::server_root_changes(state)),
        Op::TrustServerRoot(r) => bw::trust_server_root(state, &r),
        Op::GenerateSshKey(r) => crate::ssh::generate(&r),
        Op::SetBrowserIntegration(r) => crate::browser::set(state, &r),
        Op::BrowserIntegrationStatus(_) => Ok(crate::browser::get_status()),
        Op::RemovePairedBrowser(r) => crate::browser::remove(&r.client_id),
        Op::AnswerBrowserPairing(r) => crate::browser::answer(&r),
        Op::AnswerBrowserFillLimit(r) => crate::browser::answer_fill_limit(state, &r),
        Op::HealthReport(r) => crate::health::report(state, &r),
        Op::BreachReport(r) => crate::health::breaches(state, &r),
        Op::ListImportFormats(_) => Ok(crate::interchange::formats()),
        Op::Import(r) => crate::interchange::import(state, r),
        Op::Export(r) => crate::interchange::export(state, r),
        Op::CopyItemJson(r) => {
            state.secret_handed_out(&r.vault_id, &r.item_id)?;
            crate::interchange::copy_item_json(state, &r)
        }
        Op::TransferItems(r) => crate::interchange::transfer(state, r),
        Op::ConvertVault(r) => crate::convert::convert(state, r),
        Op::ListHardwareKeys(_) => Ok(R::HardwareKeyList(match passw0rd_win::yubikey::list() {
            Ok(keys) => HardwareKeyList {
                keys: keys
                    .into_iter()
                    .map(|k| HardwareKey {
                        serial: k.serial,
                        name: k.name,
                        slots: k.slots,
                    })
                    .collect(),
                detail: String::new(),
            },
            Err(e) => HardwareKeyList {
                keys: Vec::new(),
                detail: e.to_string(),
            },
        })),
        Op::UnlockVault(r) => unlock(state, r),
        Op::LockVault(r) => {
            let target = (!r.vault_id.is_empty()).then_some(r.vault_id.as_str());
            let locked = state.vaults().lock(target);
            for id in locked {
                state.emit(&Event {
                    event: Some(event::Event::VaultLocked(VaultLockedEvent { vault_id: id })),
                });
            }
            Ok(ok())
        }
        Op::CloseVault(r) => {
            if account(state, &r.vault_id).is_some() {
                return Err(invalid("log out to remove a Bitwarden account"));
            }
            let removed = state.vaults().remove(&r.vault_id);
            if removed.is_none() {
                return Err(VaultError::NotFound.into());
            }
            Ok(ok())
        }
        Op::RenameVault(r) => {
            if account(state, &r.vault_id).is_some() {
                return Err(unsupported_for_accounts("renaming"));
            }
            let mut v = state.vaults();
            v.get_mut(&r.vault_id)?.rename(&r.name)?;
            Ok(R::Vault(v.info(&r.vault_id)?))
        }
        Op::ChangeVaultPassword(r) => {
            if account(state, &r.vault_id).is_some() {
                return Err(unsupported_for_accounts(
                    "changing the master password here (use the web vault)",
                ));
            }
            let password = if r.keep_password {
                None
            } else {
                Some(match &r.new_password {
                    Some(p) => secure_text(Some(p))?,
                    None => passw0rd_crypto::Zeroizing::new(String::new()),
                })
            };
            let key_file = (!r.key_file_path.trim().is_empty())
                .then(|| std::fs::read(r.key_file_path.trim()))
                .transpose()
                .map_err(VaultError::from)?
                .map(passw0rd_crypto::Zeroizing::new);
            let prompt = {
                let v = state.vaults();
                let vault = v.get(&r.vault_id)?;
                let _ = vault.doc()?;
                let prompt_name = crate::convert::sanitize_prompt_text(&vault.name(), "this vault");
                match vault {
                    LocalFile::Kdbx(k) => {
                        use passw0rd_kdbx::key::KeyFileChange;
                        let kf = match (&key_file, r.remove_key_file) {
                            (Some(data), _) => KeyFileChange::Set(data),
                            (None, true) => KeyFileChange::Remove,
                            (None, false) => KeyFileChange::Keep,
                        };
                        let hw_after = match (&r.hardware_key, r.remove_hardware_key) {
                            (Some(_), _) => Some(true),
                            (None, true) => Some(false),
                            (None, false) => None,
                        };
                        k.check_credential_change(
                            password.as_ref().map(|p| p.as_bytes()),
                            kf,
                            hw_after,
                        )?;
                        if r.keep_password {
                            format!("Change the key file or security key for {prompt_name}?")
                        } else {
                            format!("Change the master password for {prompt_name}?")
                        }
                    }
                    LocalFile::Pw0(_) => {
                        if key_file.is_some() || r.hardware_key.is_some() || r.keep_password {
                            return Err(invalid(
                                "key files and YubiKeys are for KeePass databases",
                            ));
                        }
                        if password.as_ref().is_none_or(|p| p.is_empty()) {
                            return Err(invalid("enter a master password"));
                        }
                        format!("Change the master password for {prompt_name}?")
                    }
                }
            };
            // Changing a vault's password or key file locks out old keys (or rekeys the vault):
            // like export and conversion, require Windows Hello when Hello is set up.
            state.confirm_with_hello(r.hwnd, &prompt)?;

            let mut v = state.vaults();
            let mut recovery_key = None;
            match v.get_mut(&r.vault_id)? {
                LocalFile::Kdbx(k) => {
                    use passw0rd_kdbx::key::KeyFileChange;
                    use passw0rd_kdbx::session::HardwareChange;
                    let kf = match (&key_file, r.remove_key_file) {
                        (Some(data), _) => KeyFileChange::Set(data),
                        (None, true) => KeyFileChange::Remove,
                        (None, false) => KeyFileChange::Keep,
                    };
                    let hw = match (&r.hardware_key, r.remove_hardware_key) {
                        (Some(h), _) => HardwareChange::Set(local::yubikey_responder(h)),
                        (None, true) => HardwareChange::Remove,
                        (None, false) => HardwareChange::Keep,
                    };
                    k.change_credentials(password.as_ref().map(|p| p.as_bytes()), kf, hw)?;
                    // The composite key changed: PIN, Windows Hello and hardware-key unlock held
                    // the old one.
                    let _ = v.unlock.forget(&r.vault_id);
                }
                other => {
                    let password = password.unwrap_or_default();
                    recovery_key = other.change_password(password.as_bytes(), r.hwnd)?;
                    // The vault key changed: PIN, Windows Hello and hardware-key unlock on this
                    // device held the old one.
                    let _ = v.unlock.forget(&r.vault_id);
                }
            }
            Ok(R::PasswordChanged(passw0rd_proto::v1::PasswordChanged {
                vault: Some(v.info(&r.vault_id)?),
                recovery_key: recovery_key.map(|k| k.to_string()).unwrap_or_default(),
            }))
        }
        Op::RegenerateRecoveryKey(r) => {
            if account(state, &r.vault_id).is_some() {
                return Err(unsupported_for_accounts("a recovery key"));
            }
            let prompt_name = {
                let v = state.vaults();
                let vault = v.get(&r.vault_id)?;
                if matches!(vault, LocalFile::Kdbx(_)) {
                    return Err(VaultError::Unsupported(
                        "recovery keys (KeePass databases have none)",
                    )
                    .into());
                }
                let _ = vault.doc()?;
                crate::convert::sanitize_prompt_text(&vault.name(), "this vault")
            };
            state.confirm_with_hello(
                r.hwnd,
                &format!("Create a new recovery key for {prompt_name}?"),
            )?;
            let key = state
                .vaults()
                .get_mut(&r.vault_id)?
                .regenerate_recovery_key()?;
            Ok(R::RecoveryKey(RecoveryKey {
                recovery_key: key.to_string(),
            }))
        }
        Op::SetPin(r) => {
            let pin = secure_text(r.pin.as_ref())?;
            let key = match account(state, &r.vault_id) {
                Some(a) => {
                    let mut a = lock_account(&a);
                    if a.policies().any(policy_kind::REMOVE_UNLOCK_WITH_PIN) {
                        return Err(pin_not_allowed());
                    }
                    a.local_key().map_err(Failure::from)?
                }
                None => state.vaults().get(&r.vault_id)?.quick_unlock_key()?,
            };
            let mut v = state.vaults();
            v.unlock
                .set_pin(&r.vault_id, pin.as_bytes(), &key, r.persist)?;
            Ok(R::Vault(v.info(&r.vault_id)?))
        }
        Op::DisablePin(r) => {
            {
                let mut v = state.vaults();
                if !v.contains(&r.vault_id) {
                    return Err(VaultError::NotFound.into());
                }
                v.unlock.disable_pin(&r.vault_id)?;
            }
            forget_unused_local_key(state, &r.vault_id)?;
            vault_info(state, &r.vault_id)
        }
        Op::SetHello(r) => {
            if !r.enable {
                {
                    let mut v = state.vaults();
                    if !v.contains(&r.vault_id) {
                        return Err(VaultError::NotFound.into());
                    }
                    v.unlock.disable_hello(&r.vault_id)?;
                }
                forget_unused_local_key(state, &r.vault_id)?;
                return vault_info(state, &r.vault_id);
            }
            let key = match account(state, &r.vault_id) {
                Some(a) => lock_account(&a).local_key().map_err(Failure::from)?,
                None => state.vaults().get(&r.vault_id)?.quick_unlock_key()?,
            };
            let challenge = LocalUnlockStore::new_hello_challenge()?;
            // The prompt can take a while: do not hold the vault lock meanwhile.
            let signature = {
                let _one_at_a_time = crate::core::hello_prompt();
                passw0rd_win::hello::sign_with_window(
                    r.hwnd,
                    passw0rd_win::hello::CREDENTIAL_NAME,
                    &challenge,
                )?
            };
            let mut v = state.vaults();
            if !v.contains(&r.vault_id) {
                return Err(VaultError::NotFound.into());
            }
            v.unlock
                .enable_hello(&r.vault_id, &challenge, &signature, &key)?;
            Ok(R::Vault(v.info(&r.vault_id)?))
        }
        Op::VerifyPassword(r) => {
            let policy = vault_policy(state, &r.vault_id);
            if r.recovery_key.is_some() {
                if r.password.is_some() {
                    return Err(invalid("provide either a password or a recovery key"));
                }
                if (r.require_secure_desktop || policy.recovery_key)
                    && !secure_input::is_from_secure_desktop(r.recovery_key.as_ref())
                {
                    return Err(invalid(
                        "the recovery key must be typed on the secure desktop",
                    ));
                }
                if account(state, &r.vault_id).is_some() {
                    return Err(unsupported_for_accounts("a recovery key"));
                }
                let recovery_key = secure_text(r.recovery_key.as_ref())?;
                state
                    .vaults()
                    .get(&r.vault_id)?
                    .verify_recovery_key(&recovery_key)?;
                return Ok(ok());
            }
            if (r.require_secure_desktop || policy.verify)
                && !secure_input::is_from_secure_desktop(r.password.as_ref())
            {
                return Err(invalid(
                    "the master password must be typed on the secure desktop",
                ));
            }
            let password = secure_text(r.password.as_ref())?;
            if let Some(a) = account(state, &r.vault_id) {
                bw::verify_password(&a, password.as_bytes())?;
                return Ok(ok());
            }
            state
                .vaults()
                .get(&r.vault_id)?
                .verify_password(password.as_bytes())?;
            Ok(ok())
        }
        Op::HelloStatus(_) => Ok(R::HelloStatus(match passw0rd_win::hello::is_supported() {
            Ok(available) => HelloStatus {
                available,
                detail: String::new(),
                confirms_approvals: state.hello_required(),
            },
            Err(e) => HelloStatus {
                available: false,
                detail: e.to_string(),
                confirms_approvals: state.hello_required(),
            },
        })),
        Op::SyncVault(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::sync(state, &r.vault_id, &a)?;
                return vault_info(state, &r.vault_id);
            }
            let changed = state.vaults().get_mut(&r.vault_id)?.sync()?;
            if changed {
                emit_changed(state, &r.vault_id, true);
            }
            vault_info(state, &r.vault_id)
        }

        // ---- items -----------------------------------------------------------------------
        Op::ListItems(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                return bw::list(&a, &r);
            }
            let v = state.vaults();
            let file = v.get(&r.vault_id)?;
            // KeePass databases list (and search) what their field references resolve to.
            let placeholders = file.placeholders();
            Ok(R::ItemList(document::list_viewed(
                file.doc()?,
                r.filter.as_ref(),
                &r.query,
                |_| document::full_permissions(),
                |i| placeholders.as_ref().and_then(|p| p.item(i)),
            )))
        }
        Op::GetItem(r) => {
            // With secrets: the edit form, which shows the password.
            if r.include_secrets {
                state.secret_handed_out(&r.vault_id, &r.item_id)?;
            }
            if let Some(a) = account(state, &r.vault_id) {
                return bw::get(&a, &r);
            }
            let v = state.vaults();
            let file = v.get(&r.vault_id)?;
            let item = document::find(file.doc()?, &r.item_id)?;
            // The edit form keeps KeePass field references as typed; the view shows their values.
            let shown = if r.include_secrets {
                None
            } else {
                file.placeholders().and_then(|p| p.item(item))
            };
            let (redacted, present) = document::redacted(shown.as_ref().unwrap_or(item));
            let out = if r.include_secrets {
                document::for_edit(item)
            } else {
                redacted
            };
            Ok(R::ItemDetail(ItemDetail {
                secret_type_fields: document::secret_type_fields(item),
                item: Some(out),
                secret_fields_present: present.into_iter().map(|k| k as i32).collect(),
                permissions: Some(document::full_permissions()),
            }))
        }
        Op::SaveItem(r) => {
            let mut item = r.item.ok_or_else(|| invalid("missing item"))?;
            crate::ssh::complete_item(&mut item);
            let keep = r.keep_blank_secrets;
            if let Some(a) = account(state, &r.vault_id) {
                return bw::save(&a, item, keep);
            }
            // Organizations exist only on Bitwarden servers.
            item.organization_id.clear();
            item.collection_ids.clear();
            let summary = modify(state, &r.vault_id, |doc| {
                let id = document::upsert_item(doc, item, keep)?;
                Ok(document::summary(document::find(doc, &id)?))
            })?;
            Ok(R::ItemSaved(ItemSaved {
                item: Some(summary),
            }))
        }
        Op::DeleteItem(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::delete(&a, &r.item_id, r.permanent)?;
                return Ok(ok());
            }
            let inlined = if r.replace_references {
                inlined_references(state, &r.vault_id, &r.item_id)?
            } else {
                Vec::new()
            };
            modify(state, &r.vault_id, |doc| {
                // A KeePass database whose recycle bin is off deletes for good, as KeePass does.
                if r.permanent || !passw0rd_kdbx::map::recycle_bin_enabled(doc) {
                    // In the recycle bin, references still find the item; gone, they wouldn't.
                    let now = passw0rd_vault::now_ms();
                    for mut item in inlined {
                        if let Some(slot) = doc.items.iter_mut().find(|i| i.id == item.id) {
                            item.revision_date = now;
                            *slot = item;
                        }
                    }
                    document::delete_permanently(doc, &r.item_id)
                } else {
                    document::trash_item(doc, &r.item_id)
                }
            })?;
            Ok(ok())
        }
        Op::ListReferences(r) => {
            let v = state.vaults();
            let file = v.get(&r.vault_id);
            let names = match file.as_ref().ok().and_then(|f| f.placeholders()) {
                Some(p) => p
                    .referrers(&r.item_id)
                    .into_iter()
                    .map(|i| p.item(i).map_or_else(|| i.name.clone(), |shown| shown.name))
                    .collect(),
                // Bitwarden accounts and Passw0rd vaults have no references.
                None => Vec::new(),
            };
            Ok(R::ItemReferences(passw0rd_proto::v1::ItemReferences {
                names,
            }))
        }
        Op::RestoreItem(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::restore(&a, &r.item_id)?;
                return Ok(ok());
            }
            modify(state, &r.vault_id, |doc| {
                document::restore_item(doc, &r.item_id)
            })?;
            Ok(ok())
        }
        Op::EmptyTrash(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::empty_trash(&a)?;
                return Ok(ok());
            }
            modify(state, &r.vault_id, |doc| {
                document::purge_trash(doc, false);
                // KeePass empties the groups in its recycle bin too.
                passw0rd_kdbx::map::empty_bin(doc, passw0rd_vault::now_ms());
                Ok(())
            })?;
            Ok(ok())
        }
        Op::SetFavorite(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::favorite(&a, &r.item_id, r.favorite)?;
                return Ok(ok());
            }
            modify(state, &r.vault_id, |doc| {
                document::set_favorite(doc, &r.item_id, r.favorite)
            })?;
            Ok(ok())
        }
        Op::ArchiveItem(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::archive(&a, &r.item_id, r.archive)?;
                return Ok(ok());
            }
            modify(state, &r.vault_id, |doc| {
                let now = passw0rd_vault::now_ms();
                let item = doc
                    .items
                    .iter_mut()
                    .find(|i| i.id == r.item_id)
                    .ok_or(VaultError::NotFound)?;
                item.archived_date = if r.archive { now } else { 0 };
                item.revision_date = now;
                Ok(())
            })?;
            Ok(ok())
        }
        Op::SaveFolder(r) => {
            let folder = r.folder.ok_or_else(|| invalid("missing folder"))?;
            let saved = match account(state, &r.vault_id) {
                Some(a) => bw::save_folder(&a, folder)?,
                None => modify(state, &r.vault_id, |doc| {
                    document::upsert_folder(doc, folder)
                })?,
            };
            Ok(R::FolderSaved(FolderSaved {
                folder: Some(saved),
            }))
        }
        Op::DeleteFolder(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::delete_folder(&a, &r.folder_id)?;
                return Ok(ok());
            }
            let kdbx = {
                let v = state.vaults();
                matches!(v.get(&r.vault_id)?, LocalFile::Kdbx(_))
            };
            modify(state, &r.vault_id, |doc| {
                if kdbx {
                    // As KeePass deletes a group: to the recycle bin, subgroups and entries too.
                    passw0rd_kdbx::map::delete_group(doc, &r.folder_id, passw0rd_vault::now_ms())
                } else {
                    document::delete_folder(doc, &r.folder_id)
                }
            })?;
            Ok(ok())
        }
        Op::ShareItem(r) => match account(state, &r.vault_id) {
            Some(a) => bw::share(&a, &r),
            None => Err(fail(
                ErrorCode::Unsupported,
                "organizations exist only in Bitwarden accounts",
            )),
        },
        Op::SetItemCollections(r) => match account(state, &r.vault_id) {
            Some(a) => {
                bw::set_collections(&a, &r)?;
                Ok(ok())
            }
            None => Err(fail(
                ErrorCode::Unsupported,
                "collections exist only in Bitwarden accounts",
            )),
        },
        Op::RevealField(r) => {
            let field = r.field.ok_or_else(|| invalid("missing field"))?;
            let value = match account(state, &r.vault_id) {
                Some(a) => {
                    let value = bw::field_value(&a, &r.item_id, &field)?;
                    state.secret_handed_out(&r.vault_id, &r.item_id)?;
                    lock_account(&a).record_reveal(&r.item_id, &field);
                    value
                }
                None => {
                    let value = local_field_value(state, &r.vault_id, &r.item_id, &field)?;
                    state.secret_handed_out(&r.vault_id, &r.item_id)?;
                    value
                }
            };
            Ok(R::RevealedField(RevealedField {
                value: value.to_string(),
            }))
        }
        Op::CopyField(r) => {
            let field = r.field.ok_or_else(|| invalid("missing field"))?;
            let sensitive = field.kind != FieldKind::Uri as i32;
            let value = match account(state, &r.vault_id) {
                Some(a) => {
                    let value = bw::field_value(&a, &r.item_id, &field)?;
                    if sensitive {
                        state.secret_handed_out(&r.vault_id, &r.item_id)?;
                    }
                    lock_account(&a).record_copy(&r.item_id, &field);
                    value
                }
                None => {
                    let value = local_field_value(state, &r.vault_id, &r.item_id, &field)?;
                    if sensitive {
                        state.secret_handed_out(&r.vault_id, &r.item_id)?;
                    }
                    value
                }
            };
            copy(&value, r.hwnd, sensitive, r.clear_after_seconds)?;
            Ok(ok())
        }
        Op::CopyText(r) => {
            let text = passw0rd_crypto::Zeroizing::new(r.text);
            copy(&text, r.hwnd, r.sensitive, r.clear_after_seconds)?;
            Ok(ok())
        }
        Op::AddAttachment(r) => {
            let path = PathBuf::from(&r.path);
            let meta = std::fs::metadata(&path).map_err(VaultError::from)?;
            if meta.len() > 100 * 1024 * 1024 {
                return Err(invalid("attachments are limited to 100 MiB"));
            }
            let data =
                passw0rd_crypto::Zeroizing::new(std::fs::read(&path).map_err(VaultError::from)?);
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Some(a) = account(state, &r.vault_id) {
                return bw::add_attachment(&a, &r.item_id, &name, &data);
            }
            let summary = modify(state, &r.vault_id, |doc| {
                document::add_attachment(doc, &r.item_id, &name, data.to_vec())?;
                Ok(document::summary(document::find(doc, &r.item_id)?))
            })?;
            Ok(R::ItemSaved(ItemSaved {
                item: Some(summary),
            }))
        }
        Op::ExportAttachment(r) => {
            state.secret_handed_out(&r.vault_id, &r.item_id)?;
            if let Some(a) = account(state, &r.vault_id) {
                bw::export_attachment(&a, &r.item_id, &r.attachment_id, &r.path)?;
                return Ok(ok());
            }
            let v = state.vaults();
            let item = document::find(v.get(&r.vault_id)?.doc()?, &r.item_id)?;
            let data = document::attachment_data(item, &r.attachment_id)?;
            std::fs::write(&r.path, data).map_err(VaultError::from)?;
            Ok(ok())
        }
        Op::DeleteAttachment(r) => {
            if let Some(a) = account(state, &r.vault_id) {
                bw::delete_attachment(&a, &r.item_id, &r.attachment_id)?;
                return Ok(ok());
            }
            modify(state, &r.vault_id, |doc| {
                let item = doc
                    .items
                    .iter_mut()
                    .find(|i| i.id == r.item_id)
                    .ok_or(VaultError::NotFound)?;
                let before = item.attachments.len();
                item.attachments.retain(|x| x.id != r.attachment_id);
                if item.attachments.len() == before {
                    return Err(VaultError::NotFound);
                }
                item.revision_date = passw0rd_vault::now_ms();
                Ok(())
            })?;
            Ok(ok())
        }
        Op::GetTotp(r) => {
            let secret = match account(state, &r.vault_id) {
                Some(a) => bw::with_doc(&a, |doc| totp_secret(doc, &r.item_id))?,
                None => {
                    let v = state.vaults();
                    totp_secret(v.get(&r.vault_id)?.doc()?, &r.item_id)?
                }
            };
            let totp = passw0rd_tools::totp::Totp::parse(&secret)?;
            let (code, remaining) = totp.code_at(document::unix_seconds())?;
            Ok(R::Totp(TotpCode {
                code: code.to_string(),
                period: totp.period,
                remaining_seconds: remaining,
            }))
        }

        // ---- Bitwarden accounts ------------------------------------------------------------
        Op::BitwardenLogin(r) => {
            let password = secure_text(r.password.as_ref())?;
            bw::login(state, r, password.as_bytes())
        }
        Op::BitwardenLoginContinue(r) => {
            use passw0rd_proto::v1::bitwarden_login_continue_request::Answer;
            let password = match &r.answer {
                Some(Answer::SetPassword(a)) => Some(secure_text(a.password.as_ref())?),
                _ => None,
            };
            bw::login_continue(state, r, password.as_ref().map(|p| p.as_bytes()))
        }
        Op::BitwardenSsoLogin(r) => bw::sso_login(state, &r),
        Op::BitwardenSendCode(r) => {
            bw::send_code(state, &r)?;
            Ok(ok())
        }
        Op::BitwardenCancelLogin(r) => {
            state.vaults().logins.remove(&r.login_id);
            Ok(ok())
        }
        Op::BitwardenLogout(r) => {
            bw::flush_events(state, &r.vault_id);
            bw::logout(state, &r.vault_id)?;
            Ok(ok())
        }
        Op::BitwardenAccount(r) => {
            let a = account(state, &r.vault_id)
                .ok_or_else(|| fail(ErrorCode::NotFound, "no such account"))?;
            let live = state.vaults().hubs.contains_key(&r.vault_id);
            Ok(R::BitwardenAccount(bw::account_details(&a, live)?))
        }
        Op::BitwardenDeviceLogin(r) => bw::device_login(state, r),
        Op::BitwardenPasskeyLogin(r) => bw::passkey_login(state, &r),
        Op::ListLoginRequests(r) => bw::login_requests(
            state,
            &bitwarden_account(state, &r.vault_id, LOGIN_REQUESTS_UNSUPPORTED)?,
            r.check_only,
        ),
        Op::AnswerLoginRequest(r) => {
            let a = bitwarden_account(state, &r.vault_id, LOGIN_REQUESTS_UNSUPPORTED)?;
            bw::answer_login_request(state, &a, &r)?;
            Ok(ok())
        }

        // ---- Send ------------------------------------------------------------------------
        Op::ListSends(r) => sends::list(&send_account(state, &r.vault_id)?),
        Op::GetSend(r) => sends::get(&send_account(state, &r.vault_id)?, &r.send_id),
        Op::SaveSend(r) => {
            let a = send_account(state, &r.vault_id)?;
            sends::save(&a, r)
        }
        Op::DeleteSend(r) => {
            sends::delete(&send_account(state, &r.vault_id)?, &r.send_id)?;
            Ok(ok())
        }
        Op::RemoveSendPassword(r) => {
            sends::remove_password(&send_account(state, &r.vault_id)?, &r.send_id)
        }
        Op::CopySendLink(r) => {
            sends::copy_link(&send_account(state, &r.vault_id)?, &r)?;
            Ok(ok())
        }
        Op::OpenSendLink(r) => sends::open_link(state, &r),
        Op::SaveReceivedSendFile(r) => {
            sends::save_received_file(state, &r)?;
            Ok(ok())
        }

        // ---- passkey provider ------------------------------------------------------------
        Op::PasskeyBegin(r) => passkeys::begin(state, &r),
        Op::PasskeyChoices(r) => passkeys::choices(state, &r.request_id),
        Op::PasskeyVerifyUser(r) => passkeys::verify_user(state, &r.request_id, r.hwnd),
        Op::PasskeyFinish(r) => passkeys::finish(state, &r),
        Op::PasskeyCancel(r) => {
            passkeys::cancel(state, &r.request_id);
            Ok(ok())
        }
        Op::PasskeyProviderStatus(_) => Ok(R::PasskeyProviderStatus(passkeys::provider_status())),
        Op::PasskeyProviderRegister(r) => passkeys::register(state, &r),
        Op::PasskeyAutofill(r) => {
            passkeys::autofill(state, r.enabled)?;
            Ok(ok())
        }

        // ---- generator -------------------------------------------------------------------
        Op::Generate(r) => {
            let mut options = r.options.ok_or_else(|| invalid("missing options"))?;
            // The account's generator policy raises the options to its minimums.
            let policy =
                account(state, &r.vault_id).and_then(|a| lock_account(&a).policies().generator());
            if let Some(p) = &policy {
                let required = |kind: &str| {
                    fail(
                        ErrorCode::PermissionDenied,
                        format!("an organization policy requires the {kind} generator"),
                    )
                };
                match &mut options {
                    generate_request::Options::Password(o) => {
                        if p.override_type == "passphrase" {
                            return Err(required("passphrase"));
                        }
                        passw0rd_bitwarden::policies::apply_to_password(p, o);
                    }
                    generate_request::Options::Passphrase(o) => {
                        if p.override_type == "password" {
                            return Err(required("password"));
                        }
                        passw0rd_bitwarden::policies::apply_to_passphrase(p, o);
                    }
                    generate_request::Options::Username(_) => {}
                }
            }
            let g = match options {
                generate_request::Options::Password(o) => {
                    generator::password(&generator::PasswordOptions {
                        length: o.length,
                        uppercase: o.uppercase,
                        lowercase: o.lowercase,
                        numbers: o.numbers,
                        special: o.special,
                        min_numbers: o.min_numbers,
                        min_special: o.min_special,
                        avoid_ambiguous: o.avoid_ambiguous,
                    })?
                }
                generate_request::Options::Passphrase(o) => {
                    generator::passphrase(&generator::PassphraseOptions {
                        words: o.words,
                        separator: o.separator,
                        capitalize: o.capitalize,
                        include_number: o.include_number,
                    })?
                }
                generate_request::Options::Username(o) => {
                    let opts = match o.kind.ok_or_else(|| invalid("missing username type"))? {
                        username_options::Kind::RandomWord(w) => {
                            generator::UsernameOptions::RandomWord {
                                capitalize: w.capitalize,
                                include_number: w.include_number,
                            }
                        }
                        username_options::Kind::PlusAddressed(p) => {
                            generator::UsernameOptions::PlusAddressed { email: p.email }
                        }
                        username_options::Kind::CatchAll(c) => {
                            generator::UsernameOptions::CatchAll { domain: c.domain }
                        }
                    };
                    generator::username(&opts)?
                }
            };
            state.vaults().push_history(g.value.to_string());
            Ok(R::Generated(Generated {
                value: g.value.to_string(),
                entropy_bits: g.entropy_bits,
            }))
        }
        Op::GeneratorHistory(_) => Ok(R::GeneratorHistory(GeneratorHistory {
            entries: state.vaults().generator_history.clone(),
        })),
        Op::ClearGeneratorHistory(_) => {
            state.vaults().generator_history.clear();
            Ok(ok())
        }
    }
}

/// A local item's field for reveal or copy. In KeePass databases its placeholders and field
/// references are resolved, as KeePass apps copy them; TOTP and old passwords are as stored.
/// The items of a KeePass database that refer to `item_id` by its UUID, with those references
/// replaced by the values they stand for. Empty for other vaults.
fn inlined_references(
    state: &State,
    vault_id: &str,
    item_id: &str,
) -> Result<Vec<passw0rd_proto::v1::Item>, Failure> {
    let v = state.vaults();
    let file = v.get(vault_id)?;
    let Some(p) = file.placeholders() else {
        return Ok(Vec::new());
    };
    Ok(file
        .doc()?
        .items
        .iter()
        .filter(|i| i.id != item_id)
        .filter_map(|i| p.inline(i, item_id))
        .collect())
}

fn local_field_value(
    state: &State,
    vault_id: &str,
    item_id: &str,
    field: &passw0rd_proto::v1::FieldRef,
) -> Result<passw0rd_crypto::Zeroizing<String>, Failure> {
    let v = state.vaults();
    let file = v.get(vault_id)?;
    let item = document::find(file.doc()?, item_id)?;
    let value = document::field_value(item, field)?;
    let as_stored = [
        FieldKind::Totp,
        FieldKind::TotpSecret,
        FieldKind::PasswordHistory,
    ]
    .iter()
    .any(|&k| field.kind == k as i32);
    let Some(p) = file.placeholders().filter(|_| !as_stored) else {
        return Ok(value);
    };
    let resolved = p.resolve(item, &value);
    if resolved.is_empty() {
        return Err(VaultError::NotFound.into());
    }
    Ok(resolved)
}

fn totp_secret(
    doc: &passw0rd_proto::v1::VaultDocument,
    item_id: &str,
) -> passw0rd_vault::Result<passw0rd_crypto::Zeroizing<String>> {
    let item = document::find(doc, item_id)?;
    let Some(Data::Login(login)) = &item.data else {
        return Err(VaultError::NotFound);
    };
    if login.totp.is_empty() {
        return Err(VaultError::NotFound);
    }
    Ok(passw0rd_crypto::Zeroizing::new(login.totp.clone()))
}

fn pin_not_allowed() -> Failure {
    fail(
        ErrorCode::PermissionDenied,
        "an organization policy does not allow unlocking this account with a PIN",
    )
}

/// Turns PIN unlock off for an account whose organization forbids it (the policy can arrive
/// with any sync). Returns whether the policy applies.
pub(crate) fn enforce_pin_policy(state: &State, vault_id: &str) -> Result<bool, Failure> {
    let Some(a) = account(state, vault_id) else {
        return Ok(false);
    };
    if !lock_account(&a)
        .policies()
        .any(policy_kind::REMOVE_UNLOCK_WITH_PIN)
    {
        return Ok(false);
    }
    let (pin, _) = state.vaults().unlock.status(vault_id);
    if pin {
        state.vaults().unlock.disable_pin(vault_id)?;
        forget_unused_local_key(state, vault_id)?;
    }
    Ok(true)
}

/// After PIN or Hello is turned off: a Bitwarden account drops its local key once neither is on.
fn forget_unused_local_key(state: &State, vault_id: &str) -> Result<(), Failure> {
    let (pin, hello) = state.vaults().unlock.status(vault_id);
    let hardware = state.vaults().unlock.hardware_enabled(vault_id);
    if !pin
        && !hello
        && !hardware
        && let Some(a) = account(state, vault_id)
    {
        lock_account(&a).clear_local_key()?;
    }
    Ok(())
}

/// User-facing guidance returned after a damaged unlock method has been cleaned up.
fn corrupt_unlock_error(next_step: &str) -> Failure {
    fail(
        ErrorCode::InvalidArgument,
        format!(
            "The saved unlock data for this vault was damaged and was reset. \
             Unlock with your master password, then {next_step}."
        ),
    )
}

fn vault_policy(state: &State, vault_id: &str) -> crate::core::SecureDesktopFlags {
    let path = if let Some(a) = account(state, vault_id) {
        Some(format!("bitwarden:{}", lock_account(&a).user_id()))
    } else {
        state
            .vaults()
            .get(vault_id)
            .ok()
            .map(|v| v.path().display().to_string())
    };
    state.secure_desktop_policy_for(path.as_deref())
}

fn unlock(state: &Arc<State>, r: passw0rd_proto::v1::UnlockVaultRequest) -> Result<R, Failure> {
    use unlock_vault_request::Method;
    let id = r.vault_id;
    if !state.vaults().contains(&id) {
        return Err(VaultError::NotFound.into());
    }
    let bitwarden = account(state, &id);
    let policy = vault_policy(state, &id);
    match r.method.ok_or_else(|| invalid("choose how to unlock"))? {
        Method::Password(input) => {
            let password = secure_text(Some(&input))?;
            let key_file =
                (!r.key_file_path.trim().is_empty()).then(|| PathBuf::from(r.key_file_path.trim()));
            let has_password_input =
                !password.is_empty() || (key_file.is_none() && r.hardware_key.is_none());
            if has_password_input
                && (r.require_secure_desktop || policy.unlock)
                && !secure_input::is_from_secure_desktop(Some(&input))
            {
                return Err(invalid(
                    "the master password must be typed on the secure desktop",
                ));
            }
            match bitwarden {
                Some(a) => bw::unlock_password(state, &id, a, password.as_bytes())?,
                None => {
                    // Key derivation (and a YubiKey touch) takes a while; the registry lock
                    // is held, as for every other unlock.
                    state.vaults().get_mut(&id)?.unlock_password(
                        password.as_bytes(),
                        key_file.as_deref(),
                        r.hardware_key.as_ref(),
                        r.hwnd,
                    )?;
                }
            }
        }
        Method::RecoveryKey(input) => {
            if (r.require_secure_desktop || policy.recovery_key)
                && !secure_input::is_from_secure_desktop(Some(&input))
            {
                return Err(invalid(
                    "the recovery key must be typed on the secure desktop",
                ));
            }
            if bitwarden.is_some() {
                return Err(unsupported_for_accounts("a recovery key"));
            }
            let text = secure_text(Some(&input))?;
            state.vaults().get_mut(&id)?.unlock_recovery(&text)?;
        }
        Method::Pin(input) => {
            if bitwarden.is_some() && enforce_pin_policy(state, &id)? {
                return Err(pin_not_allowed());
            }
            let pin = secure_text(Some(&input))?;
            let unlocked = {
                let mut v = state.vaults();
                match v.unlock.unlock_pin(&id, pin.as_bytes()) {
                    Ok(key) => Ok(key),
                    Err(VaultError::Corrupt(_)) => {
                        // Reset atomically under the vault lock, affecting only PIN when other
                        // methods in the record remain readable (or removing an unreadable file).
                        v.unlock.disable_pin(&id)?;
                        Err(())
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            let key = match unlocked {
                Ok(key) => key,
                Err(()) => {
                    forget_unused_local_key(state, &id)?;
                    return Err(corrupt_unlock_error("set the PIN again"));
                }
            };
            match bitwarden {
                Some(a) => bw::unlock_local(state, &id, a, &key)?,
                None => state.vaults().get_mut(&id)?.unlock_with_key(key)?,
            }
        }
        Method::HardwareUnlock(_) => {
            let disable_matching_hardware =
                |state: &State,
                 id: &str,
                 expected: &passw0rd_vault::local_unlock::HardwareChallenge|
                 -> Result<bool, Failure> {
                    let disabled = {
                        let mut v = state.vaults();
                        match v.unlock.hardware_challenge(id) {
                            Err(VaultError::Corrupt(_)) => {
                                v.unlock.disable_hardware(id)?;
                                true
                            }
                            Ok(Some(current)) if current == *expected => {
                                v.unlock.disable_hardware(id)?;
                                true
                            }
                            Ok(_) => false,
                            Err(e) => return Err(e.into()),
                        }
                    };
                    if disabled {
                        forget_unused_local_key(state, id)?;
                    }
                    Ok(disabled)
                };
            let challenge = {
                let mut v = state.vaults();
                match v.unlock.hardware_challenge(&id) {
                    Ok(Some(challenge)) => Ok(challenge),
                    Ok(None) => {
                        return Err(fail(
                            ErrorCode::NotFound,
                            "no hardware key is set up for this vault",
                        ));
                    }
                    Err(VaultError::Corrupt(_)) => {
                        v.unlock.disable_hardware(&id)?;
                        Err(())
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            let challenge = match challenge {
                Ok(challenge) => challenge,
                Err(()) => {
                    forget_unused_local_key(state, &id)?;
                    return Err(corrupt_unlock_error("set up hardware key unlock again"));
                }
            };
            // The key may wait for a touch or a PIN: do not hold the registry meanwhile.
            let response = match hardware::respond(&challenge, r.hwnd) {
                Ok(response) => response,
                Err(VaultError::Corrupt(_)) => {
                    let reset = disable_matching_hardware(state, &id, &challenge)?;
                    return Err(if reset {
                        corrupt_unlock_error("set up hardware key unlock again")
                    } else {
                        fail(
                            ErrorCode::InvalidArgument,
                            "Hardware key unlock changed while unlocking. Try again.",
                        )
                    });
                }
                Err(e) => return Err(e.into()),
            };
            let unlocked = {
                let mut v = state.vaults();
                match v.unlock.unlock_hardware(&id, &response) {
                    Ok(key) => Ok(key),
                    Err(VaultError::Corrupt(_)) => {
                        let should_disable = match v.unlock.hardware_challenge(&id) {
                            Err(VaultError::Corrupt(_)) => true,
                            Ok(Some(current)) => current == challenge,
                            Ok(None) => false,
                            Err(e) => return Err(e.into()),
                        };
                        if should_disable {
                            v.unlock.disable_hardware(&id)?;
                        }
                        Err(should_disable)
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            let key = match unlocked {
                Ok(key) => key,
                Err(true) => {
                    forget_unused_local_key(state, &id)?;
                    return Err(corrupt_unlock_error("set up hardware key unlock again"));
                }
                Err(false) => {
                    return Err(fail(
                        ErrorCode::InvalidArgument,
                        "Hardware key unlock changed while unlocking. Try again.",
                    ));
                }
            };
            match bitwarden {
                Some(a) => bw::unlock_local(state, &id, a, &key)?,
                None => state.vaults().get_mut(&id)?.unlock_with_key(key)?,
            }
        }
        Method::WindowsHello(_) => {
            let disable_matching_hello =
                |state: &State, id: &str, expected: Option<[u8; 32]>| -> Result<bool, Failure> {
                    let disabled = {
                        let mut v = state.vaults();
                        match (expected, v.unlock.hello_challenge(id)) {
                            (_, Err(VaultError::Corrupt(_))) => {
                                v.unlock.disable_hello(id)?;
                                true
                            }
                            (None, Ok(_)) => {
                                v.unlock.disable_hello(id)?;
                                true
                            }
                            (Some(c), Ok(Some(current))) if current == c => {
                                v.unlock.disable_hello(id)?;
                                true
                            }
                            (Some(_), Ok(_)) => false,
                            (_, Err(e)) => return Err(e.into()),
                        }
                    };
                    if disabled {
                        forget_unused_local_key(state, id)?;
                    }
                    Ok(disabled)
                };
            let disable_stale =
                |state: &State, id: &str, expected: Option<[u8; 32]>| -> Result<Failure, Failure> {
                    let disabled = disable_matching_hello(state, id, expected)?;
                    Ok(fail(
                        ErrorCode::InvalidArgument,
                        if disabled {
                            "Windows Hello unlock no longer matches this vault and was turned off. \
                             Unlock with your master password, then turn Windows Hello on again."
                        } else {
                            "Windows Hello unlock changed while unlocking. Try again."
                        },
                    ))
                };
            let challenge = {
                let mut v = state.vaults();
                match v.unlock.hello_challenge(&id) {
                    Ok(Some(challenge)) => Ok(challenge),
                    Ok(None) => {
                        return Err(fail(
                            ErrorCode::NotFound,
                            "Windows Hello is not enabled for this vault",
                        ));
                    }
                    Err(VaultError::Corrupt(_)) => {
                        v.unlock.disable_hello(&id)?;
                        Err(())
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            let challenge = match challenge {
                Ok(challenge) => challenge,
                Err(()) => {
                    forget_unused_local_key(state, &id)?;
                    return Err(corrupt_unlock_error("turn Windows Hello on again"));
                }
            };
            let signature = {
                let _one_at_a_time = crate::core::hello_prompt();
                passw0rd_win::hello::sign_existing_with_window(
                    r.hwnd,
                    passw0rd_win::hello::CREDENTIAL_NAME,
                    &challenge,
                )
            };
            let signature = match signature {
                Ok(sig) => sig,
                Err(passw0rd_win::hello::HelloError::KeyMissing) => {
                    let disabled = disable_matching_hello(state, &id, Some(challenge))?;
                    return Err(fail(
                        ErrorCode::NotFound,
                        if disabled {
                            "Windows Hello unlock was turned off because its key on this PC is gone. \
                             Unlock with your master password, then turn Windows Hello on again."
                        } else {
                            "Windows Hello unlock changed while unlocking. Try again."
                        },
                    ));
                }
                Err(e) => return Err(e.into()),
            };
            let unwrapped = {
                let mut v = state.vaults();
                match v.unlock.unlock_hello(&id, &signature) {
                    Ok(key) => Ok(key),
                    Err(VaultError::Corrupt(_)) => {
                        let should_disable = match v.unlock.hello_challenge(&id) {
                            Err(VaultError::Corrupt(_)) => true,
                            Ok(Some(current)) => current == challenge,
                            Ok(None) => false,
                            Err(e) => return Err(e.into()),
                        };
                        if should_disable {
                            v.unlock.disable_hello(&id)?;
                        }
                        Err(should_disable)
                    }
                    Err(VaultError::Authentication | VaultError::NotFound) => {
                        drop(v);
                        return Err(disable_stale(state, &id, Some(challenge))?);
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            let key = match unwrapped {
                Ok(key) => key,
                Err(true) => {
                    forget_unused_local_key(state, &id)?;
                    return Err(corrupt_unlock_error("turn Windows Hello on again"));
                }
                Err(false) => {
                    return Err(fail(
                        ErrorCode::InvalidArgument,
                        "Windows Hello unlock changed while unlocking. Try again.",
                    ));
                }
            };
            let unlocked = match bitwarden {
                Some(a) => bw::unlock_local(state, &id, a, &key),
                None => state
                    .vaults()
                    .get_mut(&id)?
                    .unlock_with_key(key)
                    .map_err(Failure::from),
            };
            if let Err(err) = unlocked {
                if matches!(
                    err.code,
                    ErrorCode::AuthenticationFailed | ErrorCode::InvalidArgument
                ) {
                    return Err(disable_stale(state, &id, Some(challenge))?);
                }
                return Err(err);
            }
        }
    }
    let mut v = state.vaults();
    v.observe_generation(&id)?;
    passkeys::vault_unlocked(&mut v);
    Ok(R::Vault(v.info(&id)?))
}

/// Applies a document change, persists it and announces merged external changes.
pub(crate) fn modify<T>(
    state: &State,
    vault_id: &str,
    f: impl FnOnce(&mut passw0rd_proto::v1::VaultDocument) -> passw0rd_vault::Result<T>,
) -> Result<T, Failure> {
    let (value, merged) = state.vaults().get_mut(vault_id)?.modify(f)?;
    if merged {
        emit_changed(state, vault_id, true);
    }
    Ok(value)
}

fn emit_changed(state: &State, vault_id: &str, merged: bool) {
    state.emit(&Event {
        event: Some(event::Event::VaultChanged(VaultChangedEvent {
            vault_id: vault_id.to_owned(),
            merged_external_changes: merged,
        })),
    });
}

pub(crate) fn copy(
    text: &str,
    hwnd: u64,
    sensitive: bool,
    clear_after_seconds: u32,
) -> Result<(), Failure> {
    let sequence = passw0rd_win::clipboard::copy_text(text, hwnd, sensitive)
        .map_err(|e| fail(ErrorCode::Io, e.to_string()))?;
    if clear_after_seconds == 0 {
        return Ok(());
    }
    let wait = Duration::from_secs(u64::from(clear_after_seconds));
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            tokio::time::sleep(wait).await;
            let _ = tokio::task::spawn_blocking(move || {
                passw0rd_win::clipboard::clear_if_unchanged(sequence)
            })
            .await;
        });
    } else {
        // Threads outside the runtime (the browser extension's pipe sessions).
        std::thread::spawn(move || {
            std::thread::sleep(wait);
            let _ = passw0rd_win::clipboard::clear_if_unchanged(sequence);
        });
    }
    Ok(())
}

/// The master password or recovery key typed on the secure desktop, into a new SecureInput buffer.
fn prompt_secure_desktop(r: &passw0rd_proto::v1::PromptSecureDesktopRequest) -> Result<R, Failure> {
    use passw0rd_win::desktop_prompt::{PromptError, PromptText, prompt};
    // One prompt at a time (Hello prompts share this).
    let _one_at_a_time = crate::core::hello_prompt();
    // Immediately wipe any in-progress normal-desktop input buffers and refuse normal-desktop
    // input mutations until the secure desktop prompt exits.
    let _guard = secure_input::SecureDesktopGuard::enter();
    let text = PromptText {
        title: crate::convert::sanitize_prompt_text_with_limit(&r.caption, "Passw0rd", 80),
        message: crate::convert::sanitize_prompt_text_with_limit(&r.message, "", 400),
        dark: r.dark,
        recovery_key: r.recovery_key,
        confirm_label: if r.confirm_label.trim().is_empty() {
            String::new()
        } else {
            crate::convert::sanitize_prompt_text_with_limit(&r.confirm_label, "", 32)
        },
    };
    let password = prompt(&text).map_err(|e| {
        let code = match e {
            PromptError::Cancelled => ErrorCode::Cancelled,
            PromptError::Failed(_) => ErrorCode::Internal,
        };
        fail(code, e.to_string())
    })?;
    let id = crate::secure_input::create_with(password);
    Ok(R::SecureDesktopInput(
        passw0rd_proto::v1::SecureDesktopInput {
            input: Some(passw0rd_proto::v1::SecureInputRef { id }),
        },
    ))
}

/// The only kinds of links Passw0rd opens. Others (`file:`, other programs' own schemes) could
/// start arbitrary programs, and Explorer would do that for us.
const LINK_SCHEMES: [&str; 4] = ["http", "https", "mailto", "ms-settings"];

fn open_link(uri: &str) -> Result<R, Failure> {
    let parsed = url::Url::parse(uri.trim()).map_err(|_| invalid("That isn't a link."))?;
    if !LINK_SCHEMES.contains(&parsed.scheme()) {
        return Err(fail(
            ErrorCode::Unsupported,
            format!(
                "Passw0rd opens only web, email and Windows settings links, not \u{201c}{}:\u{201d} links.",
                parsed.scheme()
            ),
        ));
    }
    passw0rd_win::shell::execute(
        parsed.as_str(),
        "",
        "open",
        passw0rd_win::shell::Show::Normal,
    )
    .map_err(|e| fail(ErrorCode::Io, e.to_string()))?;
    Ok(ok())
}

/// Where the shell reads the opt-outs (`EarlySettings.PolicyKey`).
const POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Passw0rd";

fn set_hardening_opt_outs(mask: u32) -> Result<R, Failure> {
    let reg = passw0rd_win::shell::system_program("reg.exe")
        .ok_or_else(|| fail(ErrorCode::Internal, "Windows' system folder wasn't found."))?;
    let args = if mask == 0 {
        format!("delete \"{POLICY_KEY}\" /v DisabledHardening /f")
    } else {
        format!("add \"{POLICY_KEY}\" /v DisabledHardening /t REG_DWORD /d {mask} /f")
    };
    passw0rd_win::shell::execute(&reg, &args, "runas", passw0rd_win::shell::Show::Hidden)
        .map_err(|e| fail(ErrorCode::Io, e.to_string()))?;
    Ok(ok())
}

/// Read from Windows' Code Integrity log only now, when the user asks.
fn refused_dlls() -> Result<R, Failure> {
    let dlls = passw0rd_win::codeintegrity::refused_dlls().map_err(|e| {
        fail(
            ErrorCode::Io,
            format!("Windows' Code Integrity log couldn't be read: {e}"),
        )
    })?;
    Ok(R::RefusedDllList(passw0rd_proto::v1::RefusedDllList {
        dlls: dlls
            .into_iter()
            .map(|d| passw0rd_proto::v1::RefusedDll {
                path: d.path,
                publisher: d.publisher,
                unsigned: d.unsigned,
                count: d.count,
                last_refused: d.last_refused_ms,
            })
            .collect(),
    }))
}

fn core_info() -> CoreInfo {
    CoreInfo {
        core_version: env!("CARGO_PKG_VERSION").to_owned(),
        target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        hardening_applied: passw0rd_win::hardening::applied(),
        crypto_providers: passw0rd_crypto::provider_names(),
        memory_locking: passw0rd_secmem::memory_locking_available(),
    }
}

#[cfg(test)]
mod tests {
    use passw0rd_proto::v1::ErrorCode;

    /// Deleting, trashing, restoring or archiving a login, and any request from Windows, update
    /// Windows' passkey list; reading doesn't.
    #[test]
    fn item_changes_and_passkey_requests_refresh_windows_list() {
        use passw0rd_proto::v1::request::Op;
        use passw0rd_proto::v1::{
            ArchiveItemRequest, DeleteItemRequest, EmptyTrashRequest, GetItemRequest,
            ListItemsRequest, PasskeyCancelRequest, RestoreItemRequest, SaveItemRequest,
        };
        for op in [
            Op::DeleteItem(DeleteItemRequest::default()),
            Op::RestoreItem(RestoreItemRequest::default()),
            Op::EmptyTrash(EmptyTrashRequest::default()),
            Op::ArchiveItem(ArchiveItemRequest::default()),
            Op::SaveItem(SaveItemRequest::default()),
            Op::PasskeyCancel(PasskeyCancelRequest::default()),
        ] {
            assert!(super::changes_passkeys(&op), "{op:?}");
        }
        for op in [
            Op::ListItems(ListItemsRequest::default()),
            Op::GetItem(GetItemRequest::default()),
        ] {
            assert!(!super::changes_passkeys(&op), "{op:?}");
        }
    }

    /// Links that could start arbitrary programs are refused before Explorer sees them.
    #[test]
    fn only_web_mail_and_settings_links_open() {
        for link in [
            "file:///C:/Windows/System32/calc.exe",
            "javascript:alert(1)",
            "ssh://example.com",
            "search-ms:query=x",
        ] {
            let error = super::open_link(link).err().map(|f| f.code);
            assert_eq!(error, Some(ErrorCode::Unsupported), "{link}");
        }
        let error = super::open_link("not a link").err().map(|f| f.code);
        assert_eq!(error, Some(ErrorCode::InvalidArgument));
    }

    #[test]
    fn hello_errors_map_to_expected_error_codes() {
        use passw0rd_win::hello::HelloError;
        assert_eq!(
            super::Failure::from(HelloError::NotAvailable).code,
            ErrorCode::Unsupported
        );
        assert_eq!(
            super::Failure::from(HelloError::KeyMissing).code,
            ErrorCode::NotFound
        );
        assert_eq!(
            super::Failure::from(HelloError::Cancelled).code,
            ErrorCode::Cancelled
        );
        assert_eq!(
            super::Failure::from(HelloError::Failed("status 2".into())).code,
            ErrorCode::Internal
        );
    }

    #[cfg(windows)]
    #[allow(clippy::unwrap_used)]
    #[test]
    fn corrupt_unlock_record_recovers_through_dispatch() {
        use std::sync::Arc;

        use passw0rd_proto::v1::request::Op;
        use passw0rd_proto::v1::response::Result as R;
        use passw0rd_proto::v1::{
            CreateLocalVaultRequest, DisablePinRequest, LockVaultRequest, Request, SecureInputRef,
            SetHardwareUnlockRequest, SetHelloRequest, SetPinRequest, UnlockVaultRequest,
            unlock_vault_request,
        };

        let dir = std::env::temp_dir().join(format!(
            "p0-dispatch-corrupt-unlock-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        let data_dir = dir.join("data");
        let vault_path = dir.join("Test.pw0vault");
        std::fs::create_dir_all(&data_dir).unwrap();
        let state = Arc::new(crate::core::State::for_tests(&data_dir));

        let send = |op: Op| super::dispatch(&state, Request { op: Some(op) }).result;
        // `create_with` marks buffers as secure-desktop so concurrent unit tests exercising
        // `SecureDesktopGuard` in the same binary cannot wipe them.
        let typed = |text: &str| {
            crate::secure_input::create_with(passw0rd_crypto::Zeroizing::new(
                text.encode_utf16().collect(),
            ))
        };

        let pw = typed("correct horse battery staple");
        let Some(R::CreatedVault(created)) = send(Op::CreateLocalVault(CreateLocalVaultRequest {
            path: vault_path.display().to_string(),
            name: "Test".into(),
            password: Some(SecureInputRef { id: pw }),
            ..Default::default()
        })) else {
            panic!("expected CreatedVault");
        };
        let vid = created.vault.unwrap().id;
        let record_path = data_dir.join("unlock").join(format!("{vid}.unlock"));
        let write_corrupt = || {
            std::fs::create_dir_all(record_path.parent().unwrap()).unwrap();
            std::fs::write(&record_path, b"unreadable-dpapi-record").unwrap();
        };

        // Turning off or setting up quick unlock over an unreadable device record succeeds instead
        // of surfacing "not a vault file, or the file is damaged (device record)".
        write_corrupt();
        assert!(matches!(
            send(Op::SetHello(SetHelloRequest {
                vault_id: vid.clone(),
                enable: false,
                hwnd: 0,
            })),
            Some(R::Vault(_))
        ));
        assert!(!record_path.exists());

        write_corrupt();
        assert!(matches!(
            send(Op::SetHardwareUnlock(SetHardwareUnlockRequest {
                vault_id: vid.clone(),
                enable: false,
                key: None,
                hwnd: 0,
            })),
            Some(R::Vault(_))
        ));
        assert!(!record_path.exists());

        write_corrupt();
        assert!(matches!(
            send(Op::DisablePin(DisablePinRequest {
                vault_id: vid.clone(),
            })),
            Some(R::Vault(_))
        ));
        assert!(!record_path.exists());

        write_corrupt();
        let pin = typed("2468");
        let Some(R::Vault(v)) = send(Op::SetPin(SetPinRequest {
            vault_id: vid.clone(),
            pin: Some(SecureInputRef { id: pin }),
            persist: true,
        })) else {
            panic!("expected SetPin to replace corrupt unlock record");
        };
        assert!(v.pin_enabled);

        // Lock and corrupt the record on disk: PIN, hardware, and Windows Hello unlock attempts
        // all reset the broken file and return a clear InvalidArgument message instead of Corrupt.
        assert!(matches!(
            send(Op::LockVault(LockVaultRequest {
                vault_id: vid.clone(),
            })),
            Some(R::Ok(_))
        ));

        for (method, expected_hint) in [
            (
                unlock_vault_request::Method::Pin(SecureInputRef { id: pin }),
                "set the PIN again",
            ),
            (
                unlock_vault_request::Method::HardwareUnlock(true),
                "set up hardware key unlock again",
            ),
            (
                unlock_vault_request::Method::WindowsHello(true),
                "turn Windows Hello on again",
            ),
        ] {
            write_corrupt();
            let Some(R::Error(err)) = send(Op::UnlockVault(UnlockVaultRequest {
                vault_id: vid.clone(),
                method: Some(method),
                hwnd: 0,
                ..Default::default()
            })) else {
                panic!("expected Error for {expected_hint}");
            };
            assert_eq!(err.code, ErrorCode::InvalidArgument as i32, "{err:?}");
            assert!(
                err.message.contains("was damaged and was reset")
                    && err.message.contains(expected_hint),
                "{err:?}"
            );
            assert!(
                !record_path.exists(),
                "corrupt unlock record should be removed after {expected_hint}"
            );
        }

        // Unknown / traversal vault IDs cannot delete arbitrary `.unlock` files outside `unlock/`.
        let victim = data_dir.join("victim.unlock");
        std::fs::write(&victim, b"unreadable-outside-file").unwrap();
        for op in [
            Op::DisablePin(DisablePinRequest {
                vault_id: "../victim".into(),
            }),
            Op::SetHello(SetHelloRequest {
                vault_id: "../victim".into(),
                enable: false,
                hwnd: 0,
            }),
            Op::SetHardwareUnlock(SetHardwareUnlockRequest {
                vault_id: "../victim".into(),
                enable: false,
                key: None,
                hwnd: 0,
            }),
            Op::UnlockVault(UnlockVaultRequest {
                vault_id: "../victim".into(),
                method: Some(unlock_vault_request::Method::WindowsHello(true)),
                hwnd: 0,
                ..Default::default()
            }),
            Op::UnlockVault(UnlockVaultRequest {
                vault_id: "../victim".into(),
                method: Some(unlock_vault_request::Method::HardwareUnlock(true)),
                hwnd: 0,
                ..Default::default()
            }),
            Op::UnlockVault(UnlockVaultRequest {
                vault_id: "../victim".into(),
                method: Some(unlock_vault_request::Method::Pin(SecureInputRef {
                    id: pin,
                })),
                hwnd: 0,
                ..Default::default()
            }),
        ] {
            let Some(R::Error(err)) = send(op) else {
                panic!("expected NotFound for traversal vault_id");
            };
            assert_eq!(err.code, ErrorCode::NotFound as i32, "{err:?}");
            assert!(victim.exists());
        }

        // If removing a corrupt record fails (e.g. another handle blocks deletion on Windows),
        // propagate the I/O error instead of claiming recovery succeeded.
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x0000_0001;
            write_corrupt();
            let _lock_delete = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&record_path)
                .unwrap();
            let Some(R::Error(err)) = send(Op::UnlockVault(UnlockVaultRequest {
                vault_id: vid.clone(),
                method: Some(unlock_vault_request::Method::WindowsHello(true)),
                hwnd: 0,
                ..Default::default()
            })) else {
                panic!("expected Io error when corrupt record cannot be removed");
            };
            assert_eq!(err.code, ErrorCode::Io as i32, "{err:?}");
            assert!(record_path.exists());
        }
        let _ = std::fs::remove_file(&record_path);

        // A corrupt on-disk record reset via Hello or hardware unlock must not erase an
        // independently valid session-only (ephemeral) PIN.
        assert!(matches!(
            send(Op::UnlockVault(UnlockVaultRequest {
                vault_id: vid.clone(),
                method: Some(unlock_vault_request::Method::Password(SecureInputRef {
                    id: pw,
                })),
                hwnd: 0,
                ..Default::default()
            })),
            Some(R::Vault(_))
        ));
        let eph_pin = typed("1357");
        assert!(matches!(
            send(Op::SetPin(SetPinRequest {
                vault_id: vid.clone(),
                pin: Some(SecureInputRef { id: eph_pin }),
                persist: false,
            })),
            Some(R::Vault(_))
        ));
        assert!(matches!(
            send(Op::LockVault(LockVaultRequest {
                vault_id: vid.clone(),
            })),
            Some(R::Ok(_))
        ));
        for method in [
            unlock_vault_request::Method::WindowsHello(true),
            unlock_vault_request::Method::HardwareUnlock(true),
        ] {
            write_corrupt();
            let Some(R::Error(err)) = send(Op::UnlockVault(UnlockVaultRequest {
                vault_id: vid.clone(),
                method: Some(method),
                hwnd: 0,
                ..Default::default()
            })) else {
                panic!("expected reset error");
            };
            assert_eq!(err.code, ErrorCode::InvalidArgument as i32, "{err:?}");
            assert!(!record_path.exists());
        }
        let Some(R::Vault(unlocked)) = send(Op::UnlockVault(UnlockVaultRequest {
            vault_id: vid.clone(),
            method: Some(unlock_vault_request::Method::Pin(SecureInputRef {
                id: eph_pin,
            })),
            hwnd: 0,
            ..Default::default()
        })) else {
            panic!("session-only PIN should remain usable after corrupt disk reset");
        };
        assert!(unlocked.unlocked);

        // Unsupported stored hardware kind is classified as Corrupt, not Invalid.
        let bad_hw = passw0rd_vault::local_unlock::HardwareChallenge {
            kind: 99,
            challenge: vec![1u8; 32],
            ..Default::default()
        };
        assert!(matches!(
            crate::hardware::respond(&bad_hw, 0),
            Err(passw0rd_vault::VaultError::Corrupt("hardware key record"))
        ));

        let _ = crate::secure_input::free(pw);
        let _ = crate::secure_input::free(pin);
        let _ = crate::secure_input::free(eph_pin);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
