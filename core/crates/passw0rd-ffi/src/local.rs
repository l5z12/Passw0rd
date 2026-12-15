//! A local vault file: Passw0rd's own `.pw0vault` or a KeePass `.kdbx`, behind one interface.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use passw0rd_crypto::{ProtectedKey, Zeroizing};
use passw0rd_kdbx::KdbxVault;
use passw0rd_kdbx::key::{CompositeKey, Responder};
use passw0rd_kdbx::placeholders::Placeholders;
use passw0rd_proto::v1::{HardwareKeyRef, VaultDocument, VaultKind};
use passw0rd_vault::session::LocalVault;
use passw0rd_vault::{Result, VaultError};

// Few of these exist at a time; boxing would only add indirection.
#[allow(clippy::large_enum_variant)]
pub(crate) enum LocalFile {
    Pw0(LocalVault),
    Kdbx(KdbxVault),
}

/// A YubiKey challenge-response for KeePass databases.
pub(crate) fn yubikey_responder(key: &HardwareKeyRef) -> Responder {
    let (serial, slot) = (key.serial, key.slot);
    Box::new(move |challenge: &[u8]| {
        passw0rd_win::yubikey::hmac_sha1(serial, slot, challenge)
            .map(|r| Zeroizing::new(r.to_vec()))
            .map_err(|e| VaultError::Invalid(e.to_string()))
    })
}

/// The composite key for a KeePass database.
pub(crate) fn kdbx_key(
    password: &[u8],
    key_file: Option<&Path>,
    hardware: Option<&HardwareKeyRef>,
) -> Result<CompositeKey> {
    let kf = key_file.map(std::fs::read).transpose()?.map(Zeroizing::new);
    let mut key = CompositeKey::new(Some(password), kf.as_deref().map(|v| v.as_slice()))?;
    if let Some(h) = hardware {
        key = key.with_responder(yubikey_responder(h));
    }
    Ok(key)
}

impl LocalFile {
    /// Opens a file (locked), choosing the format by its first bytes.
    pub(crate) fn open(path: &Path, backups: PathBuf) -> Result<Self> {
        let mut head = [0u8; 12];
        let n = {
            use std::io::Read;
            let mut f = std::fs::File::open(path)?;
            f.read(&mut head)?
        };
        if passw0rd_kdbx::is_kdbx(&head[..n]) {
            Ok(Self::Kdbx(KdbxVault::open(path, Some(backups))?))
        } else {
            Ok(Self::Pw0(LocalVault::open(path, Some(backups))?))
        }
    }

    pub(crate) fn kind(&self) -> VaultKind {
        match self {
            Self::Pw0(_) => VaultKind::Local,
            Self::Kdbx(_) => VaultKind::Kdbx,
        }
    }

    pub(crate) fn format(&self) -> String {
        match self {
            Self::Pw0(_) => "Passw0rd vault".into(),
            Self::Kdbx(v) => format!("KeePass KDBX {}", v.format_version()),
        }
    }

    /// .pw0vault files: the hardware key slots.
    pub(crate) fn hardware_slots(&self) -> Vec<passw0rd_proto::v1::HardwareSlot> {
        match self {
            Self::Pw0(v) => v
                .hardware_slots()
                .iter()
                .map(|ch| passw0rd_proto::v1::HardwareSlot {
                    kind: crate::hardware::kind_of(ch) as i32,
                    serial: ch.yubikey_serial,
                    slot: ch.yubikey_slot,
                })
                .collect(),
            Self::Kdbx(_) => Vec::new(),
        }
    }

    pub(crate) fn requires_hardware(&self) -> bool {
        match self {
            Self::Pw0(v) => v.requires_hardware(),
            Self::Kdbx(_) => false,
        }
    }

    pub(crate) fn uses_hardware_key(&self) -> bool {
        matches!(self, Self::Kdbx(v) if v.uses_hardware_key())
    }

    pub(crate) fn is_device_bound(&self) -> bool {
        matches!(self, Self::Pw0(v) if v.is_device_bound())
    }

    pub(crate) fn has_recovery_key(&self) -> bool {
        matches!(self, Self::Pw0(v) if v.has_recovery_key())
    }

    pub(crate) fn can_verify_password(&self) -> bool {
        match self {
            Self::Pw0(v) => v.can_verify_password(),
            Self::Kdbx(v) => v.can_verify_password(),
        }
    }

    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Pw0(v) => v.id(),
            Self::Kdbx(v) => v.id(),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        match self {
            Self::Pw0(v) => v.path(),
            Self::Kdbx(v) => v.path(),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        match self {
            Self::Pw0(v) => v.generation(),
            Self::Kdbx(v) => v.generation(),
        }
    }

    pub(crate) fn saved_at(&self) -> i64 {
        match self {
            Self::Pw0(v) => v.saved_at(),
            Self::Kdbx(v) => v.saved_at(),
        }
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        match self {
            Self::Pw0(v) => v.is_unlocked(),
            Self::Kdbx(v) => v.is_unlocked(),
        }
    }

    pub(crate) fn name(&self) -> String {
        match self {
            Self::Pw0(v) => v.name(),
            Self::Kdbx(v) => v.name(),
        }
    }

    pub(crate) fn doc(&self) -> Result<&VaultDocument> {
        match self {
            Self::Pw0(v) => v.doc(),
            Self::Kdbx(v) => v.doc(),
        }
    }

    /// KeePass placeholders and field references for an unlocked KeePass database's items;
    /// `None` for Passw0rd's own format, which has neither.
    pub(crate) fn placeholders(&self) -> Option<Placeholders<'_>> {
        let Self::Kdbx(v) = self else {
            return None;
        };
        let p = Placeholders::new(v.doc().ok()?).with_path(v.path());
        Some(match passw0rd_win::clock::local_now() {
            Some(t) => p.with_local_time(t),
            None => p,
        })
    }

    /// Items the browser extension doesn't see: in KeePass databases, those KeePassXC's "hide
    /// from the browser extension" hides.
    pub(crate) fn browser_hidden(&self) -> HashSet<String> {
        match self {
            Self::Kdbx(v) => v
                .doc()
                .map(passw0rd_kdbx::map::browser_hidden)
                .unwrap_or_default(),
            Self::Pw0(_) => HashSet::new(),
        }
    }

    pub(crate) fn lock(&mut self) {
        match self {
            Self::Pw0(v) => v.lock(),
            Self::Kdbx(v) => v.lock(),
        }
    }

    pub(crate) fn modify<R>(
        &mut self,
        f: impl FnOnce(&mut VaultDocument) -> Result<R>,
    ) -> Result<(R, bool)> {
        match self {
            Self::Pw0(v) => v.modify(f),
            Self::Kdbx(v) => v.modify(f),
        }
    }

    pub(crate) fn sync(&mut self) -> Result<bool> {
        match self {
            Self::Pw0(v) => v.sync(),
            Self::Kdbx(v) => v.sync(),
        }
    }

    pub(crate) fn rename(&mut self, name: &str) -> Result<()> {
        match self {
            Self::Pw0(v) => v.rename(name),
            Self::Kdbx(v) => v.rename(name),
        }
    }

    pub(crate) fn verify_password(&self, password: &[u8]) -> Result<()> {
        match self {
            Self::Pw0(v) => v.verify_password(password),
            Self::Kdbx(v) => v.verify_password(password),
        }
    }

    pub(crate) fn verify_recovery_key(&self, recovery_key: &str) -> Result<()> {
        match self {
            Self::Pw0(v) => v.verify_recovery_key(recovery_key),
            Self::Kdbx(_) => Err(VaultError::Unsupported(
                "recovery keys (KeePass databases have none)",
            )),
        }
    }

    /// Unlocks with the master password (and, for KeePass databases, a key file / YubiKey).
    pub(crate) fn unlock_password(
        &mut self,
        password: &[u8],
        key_file: Option<&Path>,
        hardware: Option<&HardwareKeyRef>,
        hwnd: u64,
    ) -> Result<()> {
        match self {
            Self::Pw0(v) => {
                if key_file.is_some() {
                    return Err(VaultError::Invalid(
                        "Passw0rd vaults do not use key files".into(),
                    ));
                }
                // Hardware slots know their key; the core asks it.
                v.unlock_password_with(password, &mut |ch| crate::hardware::respond(ch, hwnd))
            }
            Self::Kdbx(v) => v.unlock(kdbx_key(password, key_file, hardware)?),
        }
    }

    pub(crate) fn unlock_recovery(&mut self, recovery_key: &str) -> Result<()> {
        match self {
            Self::Pw0(v) => v.unlock_recovery(recovery_key),
            Self::Kdbx(_) => Err(VaultError::Unsupported(
                "recovery keys (KeePass databases have none)",
            )),
        }
    }

    /// Unlocks with what PIN / Windows Hello kept.
    pub(crate) fn unlock_with_key(&mut self, key: ProtectedKey<32>) -> Result<()> {
        match self {
            Self::Pw0(v) => v.unlock_with_key(key),
            Self::Kdbx(v) => {
                let raw = key.expose(|k| Zeroizing::new(*k));
                v.unlock(CompositeKey::from_raw(raw))
            }
        }
    }

    /// What PIN / Windows Hello keep for this vault.
    pub(crate) fn quick_unlock_key(&self) -> Result<ProtectedKey<32>> {
        match self {
            Self::Pw0(v) => Ok(v.vault_key()?.duplicate()),
            Self::Kdbx(v) => {
                let secret = v.quick_unlock_secret()?.ok_or(VaultError::Unsupported(
                    "PIN and Windows Hello for a database that needs a YubiKey",
                ))?;
                Ok(ProtectedKey::<32>::from_fn(|k| {
                    k.copy_from_slice(&secret[..])
                }))
            }
        }
    }

    /// Returns the new recovery key of a `.pw0vault` file that had one (its vault key is
    /// replaced, and the old recovery key with it).
    pub(crate) fn change_password(
        &mut self,
        password: &[u8],
        hwnd: u64,
    ) -> Result<Option<Zeroizing<String>>> {
        match self {
            Self::Pw0(v) => v
                .change_password_with(password, None, &mut |ch| crate::hardware::respond(ch, hwnd))
                .map(|c| c.recovery_key),
            Self::Kdbx(v) => v
                .change_credentials(
                    Some(password),
                    passw0rd_kdbx::key::KeyFileChange::Keep,
                    passw0rd_kdbx::session::HardwareChange::Keep,
                )
                .map(|()| None),
        }
    }

    pub(crate) fn regenerate_recovery_key(&mut self) -> Result<Zeroizing<String>> {
        match self {
            Self::Pw0(v) => v.regenerate_recovery_key(),
            Self::Kdbx(_) => Err(VaultError::Unsupported(
                "recovery keys (KeePass databases have none)",
            )),
        }
    }
}
