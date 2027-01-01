//! Process-wide registry of open vaults (local files and Bitwarden accounts) plus the
//! device-local stores they share.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::local::LocalFile;
use passw0rd_bitwarden::BwError;
use passw0rd_bitwarden::account::Account;
use passw0rd_bitwarden::api::DeviceInfo;
use passw0rd_bitwarden::login::PendingLogin;
use passw0rd_bitwarden::store::{Presence, Store};
use passw0rd_crypto::Zeroizing;
use passw0rd_proto::v1::{
    GeneratorHistoryEntry, PinStorage as ProtoPinStorage, VaultInfo, VaultKind,
};
use passw0rd_vault::known::KnownVaults;
use passw0rd_vault::local_unlock::{
    DeviceProtector, GuardError, LocalUnlockStore, PinGuard, PinStorage,
};
use passw0rd_vault::{Result, VaultError};

const GENERATOR_HISTORY_MAX: usize = 100;
/// Bitwarden clients allow this many accounts at once.
pub(crate) const MAX_ACCOUNTS: usize = 5;

pub(crate) struct Dpapi;

impl DeviceProtector for Dpapi {
    fn protect(&self, data: &[u8]) -> Result<Vec<u8>> {
        passw0rd_win::dpapi::protect(data)
            .map_err(|_| VaultError::Unsupported("Windows data protection"))
    }

    fn unprotect(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        // An unreadable record (different user/device, damaged) means the method is unusable.
        passw0rd_win::dpapi::unprotect(data).map_err(|_| VaultError::Corrupt("device record"))
    }
}

/// Saved PINs' secrets live in the TPM (passw0rd-win/src/tpm.rs), which counts wrong guesses.
struct Tpm;

impl PinGuard for Tpm {
    fn seal(
        &self,
        name: &str,
        auth: &[u8; 32],
        secret: &[u8; 32],
    ) -> std::result::Result<Vec<u8>, GuardError> {
        passw0rd_win::tpm::seal(name, auth, secret).map_err(guard_error)
    }

    fn unseal(
        &self,
        name: &str,
        auth: &[u8; 32],
        sealed: &[u8],
    ) -> std::result::Result<Zeroizing<Vec<u8>>, GuardError> {
        passw0rd_win::tpm::unseal(name, auth, sealed).map_err(guard_error)
    }

    fn delete(&self, name: &str) {
        let _ = passw0rd_win::tpm::delete(name);
    }
}

fn guard_error(e: passw0rd_win::tpm::TpmError) -> GuardError {
    use passw0rd_win::tpm::TpmError;
    match e {
        TpmError::Unavailable => GuardError::Unavailable,
        TpmError::WrongAuth => GuardError::WrongPin,
        TpmError::LockedOut => GuardError::LockedOut,
        TpmError::KeyMissing => GuardError::KeyMissing,
        TpmError::Failed(_) => GuardError::Failed(e.to_string()),
    }
}

/// Bitwarden sign-in secrets ("remember me" tokens, trusted-device keys, pending admin requests)
/// need a Windows Hello signature to read or save, so another program running as the user can't
/// take them from their file.
struct HelloPresence;

impl Presence for HelloPresence {
    fn available(&self) -> bool {
        passw0rd_win::hello::is_supported() == Ok(true)
    }

    fn sign(&self, data: &[u8]) -> passw0rd_bitwarden::Result<Zeroizing<Vec<u8>>> {
        use passw0rd_win::hello::{self, HelloError};
        let _one_at_a_time = crate::core::hello_prompt();
        hello::sign_with(hello::SIGN_IN_CREDENTIAL_NAME, data).map_err(|e| match e {
            HelloError::Cancelled => BwError::Cancelled(e.to_string()),
            HelloError::NotAvailable | HelloError::KeyMissing | HelloError::Failed(_) => {
                BwError::Unsupported(e.to_string())
            }
        })
    }
}

pub(crate) fn pin_storage(unlock: &LocalUnlockStore, vault_id: &str) -> i32 {
    (match unlock.pin_storage(vault_id) {
        PinStorage::None => ProtoPinStorage::Unspecified,
        PinStorage::Memory => ProtoPinStorage::Memory,
        PinStorage::Guarded => ProtoPinStorage::Tpm,
        PinStorage::Software => ProtoPinStorage::Software,
    }) as i32
}

pub(crate) type SharedAccount = Arc<Mutex<Account>>;

pub(crate) fn lock_account(a: &SharedAccount) -> MutexGuard<'_, Account> {
    a.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A login in progress, with the time it was started.
pub(crate) type SharedLogin = Arc<tokio::sync::Mutex<PendingLogin>>;

pub(crate) struct Vaults {
    open: BTreeMap<String, LocalFile>,
    pub(crate) accounts: BTreeMap<String, SharedAccount>,
    /// Stop signals of the live-update connections, per account.
    pub(crate) hubs: HashMap<String, tokio::sync::watch::Sender<bool>>,
    /// Accounts with a request in progress that ends every session (password or KDF change, log
    /// out everywhere, delete). The request reports the logout with its reason, so the live
    /// connection only notes here (true) that the server's LogOut push arrived.
    pub(crate) ending: HashMap<String, bool>,
    pub(crate) logins: HashMap<String, SharedLogin>,
    /// Send links opened by the user (see `crate::sends`).
    pub(crate) receipts: HashMap<String, crate::sends::Receipt>,
    pub(crate) bitwarden: Arc<Store>,
    pub(crate) device: DeviceInfo,
    pub(crate) unlock: LocalUnlockStore,
    known: KnownVaults,
    rollback: HashSet<String>,
    backups: PathBuf,
    /// The app data folder (caches such as website icons live under it).
    pub(crate) data_dir: PathBuf,
    pub(crate) generator_history: Vec<GeneratorHistoryEntry>,
    /// Passkey requests from Windows waiting for the user (see `crate::passkeys`).
    pub(crate) passkeys: HashMap<String, crate::passkeys::Pending>,
    /// The autofill list of passkeys (DPAPI-sealed).
    pub(crate) passkey_index_path: PathBuf,
    /// This PC's TPM for `.pw0vault` files tied to it (none in tests or without a TPM).
    device_guard: Option<Arc<dyn PinGuard>>,
}

impl Vaults {
    /// `tpm_pins`: keep saved PINs' secrets in the TPM (off only in tests). `hello`: seal
    /// Bitwarden sign-in secrets with Windows Hello when it is set up (off only in tests).
    pub(crate) fn new(data_dir: &Path, tpm_pins: bool, hello: bool) -> Self {
        let mut unlock = LocalUnlockStore::new(data_dir.join("unlock"), Box::new(Dpapi));
        if tpm_pins {
            unlock = unlock.with_pin_guard(Box::new(Tpm));
        }
        // .pw0vault files tied to this PC need its TPM (off in tests, like saved PINs).
        let device_guard: Option<Arc<dyn PinGuard>> =
            (tpm_pins && passw0rd_win::tpm::is_available()).then(|| Arc::new(Tpm) as _);
        // Accounts' protected user keys go behind the TPM too, so a copied record can't be used
        // to guess the master password offline.
        let mut store = Store::new(data_dir.join("bitwarden"), Arc::new(Dpapi));
        if hello {
            store = store.with_presence(Arc::new(HelloPresence));
        }
        if let Some(guard) = &device_guard {
            store = store.with_guard(Arc::clone(guard));
        }
        let bitwarden = Arc::new(store);
        // A device id is needed for every server request; fall back to a per-run id if the data
        // folder is not writable (requests still work, the server just sees a new device).
        let device_id = bitwarden
            .device_id()
            .or_else(|_| passw0rd_crypto::uuid_v4().map_err(|_| ()))
            .unwrap_or_default();
        let device = DeviceInfo::new(device_id);
        let accounts = bitwarden
            .load_all()
            .into_iter()
            .take(MAX_ACCOUNTS)
            .filter_map(|r| {
                Account::from_record(r, Arc::clone(&bitwarden), device.clone())
                    .ok()
                    .map(|a| (a.user_id().to_owned(), Arc::new(Mutex::new(a))))
            })
            .collect();
        Self {
            open: BTreeMap::new(),
            accounts,
            hubs: HashMap::new(),
            ending: HashMap::new(),
            logins: HashMap::new(),
            receipts: HashMap::new(),
            bitwarden,
            device,
            unlock,
            known: KnownVaults::load(data_dir.join("known-vaults.bin")),
            rollback: HashSet::new(),
            backups: data_dir.join("backups"),
            data_dir: data_dir.to_owned(),
            generator_history: Vec::new(),
            passkeys: HashMap::new(),
            passkey_index_path: data_dir.join("passkey-index.bin"),
            device_guard,
        }
    }

    pub(crate) fn backups(&self) -> PathBuf {
        self.backups.clone()
    }

    pub(crate) fn get(&self, id: &str) -> Result<&LocalFile> {
        self.open.get(id).ok_or(VaultError::NotFound)
    }

    pub(crate) fn get_mut(&mut self, id: &str) -> Result<&mut LocalFile> {
        self.open.get_mut(id).ok_or(VaultError::NotFound)
    }

    /// Whether `id` names an open local vault or a logged-in Bitwarden account.
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.open.contains_key(id) || self.accounts.contains_key(id)
    }

    /// The Bitwarden account with this vault id, if it is one.
    pub(crate) fn account(&self, id: &str) -> Option<SharedAccount> {
        self.accounts.get(id).cloned()
    }

    pub(crate) fn find_by_path(&self, path: &Path) -> Option<&LocalFile> {
        let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_owned());
        let target = canon(path);
        self.open.values().find(|v| canon(v.path()) == target)
    }

    pub(crate) fn insert(&mut self, mut vault: LocalFile) -> Result<String> {
        let id = vault.id().to_owned();
        if let (LocalFile::Pw0(v), Some(guard)) = (&mut vault, &self.device_guard) {
            v.set_device_guard(Arc::clone(guard));
        }
        if self.open.contains_key(&id) || self.accounts.contains_key(&id) {
            return Err(VaultError::Invalid(
                "a vault with the same identity is already open (a copy of the same file?)".into(),
            ));
        }
        self.open.insert(id.clone(), vault);
        Ok(id)
    }

    pub(crate) fn remove(&mut self, id: &str) -> Option<LocalFile> {
        self.rollback.remove(id);
        crate::ssh::forget_keys(&[id.to_owned()]);
        self.open.remove(id)
    }

    /// Local vaults first (in id order), then accounts.
    pub(crate) fn ids(&self) -> Vec<String> {
        self.open
            .keys()
            .chain(self.accounts.keys())
            .cloned()
            .collect()
    }

    /// Records the authenticated generation after an unlock; flags older-than-seen files.
    pub(crate) fn observe_generation(&mut self, id: &str) -> Result<()> {
        if self.accounts.contains_key(id) {
            return Ok(());
        }
        let v = self.get(id)?;
        if v.kind() == VaultKind::Kdbx {
            // KeePass files carry no generation counter.
            return Ok(());
        }
        let generation = v.generation();
        if self.known.observe(id, generation)? {
            self.rollback.insert(id.to_owned());
        }
        Ok(())
    }

    pub(crate) fn info(&self, id: &str) -> Result<VaultInfo> {
        if let Some(a) = self.accounts.get(id) {
            let (pin, hello) = self.unlock.status(id);
            let mut info = account_info(&lock_account(a), pin, hello);
            let hardware = self.hardware_unlock_kind(id);
            info.hardware_unlock_enabled = hardware.is_some();
            info.hardware_unlock_kind = hardware.map_or(0, |h| h as i32);
            info.pin_storage = pin_storage(&self.unlock, id);
            return Ok(info);
        }
        let v = self.get(id)?;
        let (pin, hello) = self.unlock.status(id);
        let hardware = self.hardware_unlock_kind(id);
        let item_count = v
            .doc()
            .map(|d| d.items.iter().filter(|i| i.deleted_date == 0).count())
            .unwrap_or(0);
        Ok(VaultInfo {
            id: id.to_owned(),
            kind: v.kind() as i32,
            name: v.name(),
            path: v.path().display().to_string(),
            unlocked: v.is_unlocked(),
            pin_enabled: pin,
            hello_enabled: hello,
            item_count: u32::try_from(item_count).unwrap_or(u32::MAX),
            last_saved: v.saved_at(),
            generation: v.generation(),
            rollback_detected: self.rollback.contains(id),
            format: v.format(),
            hardware_key: v.uses_hardware_key(),
            hardware_unlock_enabled: hardware.is_some(),
            hardware_unlock_kind: hardware.map_or(0, |h| h as i32),
            hardware_slots: v.hardware_slots(),
            requires_hardware_key: v.requires_hardware(),
            pin_storage: pin_storage(&self.unlock, id),
            device_bound: v.is_device_bound(),
            device_binding_available: matches!(v, LocalFile::Pw0(_)) && self.device_guard.is_some(),
            recycle_bin_disabled: v
                .doc()
                .is_ok_and(|d| !passw0rd_kdbx::map::recycle_bin_enabled(d)),
            has_recovery_key: v.has_recovery_key(),
            can_verify_password: v.can_verify_password(),
            ..VaultInfo::default()
        })
    }

    /// The kind of the device-local hardware key of a vault, if one is set up.
    pub(crate) fn hardware_unlock_kind(
        &self,
        id: &str,
    ) -> Option<passw0rd_proto::v1::HardwareKind> {
        self.unlock
            .hardware_challenge(id)
            .ok()
            .flatten()
            .map(|ch| crate::hardware::kind_of(&ch))
    }

    pub(crate) fn push_history(&mut self, value: String) {
        self.generator_history.insert(
            0,
            GeneratorHistoryEntry {
                value,
                created: passw0rd_vault::now_ms(),
            },
        );
        self.generator_history.truncate(GENERATOR_HISTORY_MAX);
    }

    /// Locks one or all vaults; returns the ids that were unlocked before.
    pub(crate) fn lock(&mut self, id: Option<&str>) -> Vec<String> {
        let mut locked = Vec::new();
        for (vid, v) in &mut self.open {
            if id.is_none_or(|i| i == vid) && v.is_unlocked() {
                v.lock();
                locked.push(vid.clone());
            }
        }
        for (vid, a) in &self.accounts {
            if id.is_none_or(|i| i == vid) {
                let mut a = lock_account(a);
                if a.is_unlocked() {
                    a.lock();
                    locked.push(vid.clone());
                }
            }
        }
        for vid in &locked {
            if let Some(stop) = self.hubs.remove(vid) {
                let _ = stop.send(true);
            }
        }
        // SSH keys opened from KeePass entries (KeeAgent) go with the vault.
        crate::ssh::forget_keys(&locked);
        let any_unlocked = self.open.values().any(LocalFile::is_unlocked)
            || self
                .accounts
                .values()
                .any(|a| lock_account(a).is_unlocked());
        if !any_unlocked {
            self.generator_history.clear();
        }
        locked
    }

    /// Drops logins that were abandoned.
    pub(crate) fn prune_logins(&mut self) {
        self.logins
            .retain(|_, l| l.try_lock().map_or(true, |l| !l.expired()));
    }
}

/// The vault list entry of a Bitwarden account.
pub(crate) fn account_info(a: &Account, pin: bool, hello: bool) -> VaultInfo {
    let item_count = a
        .doc()
        .map(|d| {
            d.items
                .iter()
                .filter(|i| i.deleted_date == 0 && i.archived_date == 0)
                .count()
        })
        .unwrap_or(0);
    let name = if a.email().is_empty() {
        "Bitwarden".to_owned()
    } else {
        a.email().to_owned()
    };
    VaultInfo {
        id: a.user_id().to_owned(),
        kind: VaultKind::Bitwarden as i32,
        name,
        path: format!("bitwarden:{}", a.user_id()),
        unlocked: a.is_unlocked(),
        pin_enabled: pin,
        hello_enabled: hello,
        item_count: u32::try_from(item_count).unwrap_or(u32::MAX),
        last_saved: a.last_sync(),
        generation: 0,
        rollback_detected: false,
        account_email: a.email().to_owned(),
        server: a.environment().display_host(),
        last_sync: a.last_sync(),
        offline: a.status.offline,
        offline_since: a.status.offline_since,
        offline_error: a.status.last_error.clone().unwrap_or_default(),
        live_updates: a.status.live,
        policy: Some(a.policies().summary()),
        format: String::new(),
        hardware_key: false,
        hardware_unlock_enabled: false,
        hardware_unlock_kind: 0,
        hardware_slots: Vec::new(),
        requires_hardware_key: false,
        // Filled in by `Vaults::info`, which has the unlock store.
        pin_storage: 0,
        device_bound: false,
        device_binding_available: false,
        recycle_bin_disabled: false,
        has_recovery_key: false,
        can_verify_password: a.is_unlocked() && a.has_master_password(),
    }
}
