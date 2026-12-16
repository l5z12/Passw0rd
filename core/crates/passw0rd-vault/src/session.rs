//! An open `.pw0vault` file.
//!
//! Every mutation is written immediately (atomic replace + rotating backup). Before writing, the
//! file on disk is compared with what this session last read or wrote; if another program changed
//! it (a second device through a sync client), the two documents are merged first.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use passw0rd_crypto::kdf::Argon2Params;
use passw0rd_crypto::{ProtectedKey, Zeroizing, fill_random, random_array, sha256, uuid_v4};
use passw0rd_proto::v1::VaultDocument;

use crate::document::{self, merge};
use crate::format::{self, FileHeader, SlotKind, VaultFile};
use crate::local_unlock::{GuardError, HardwareChallenge, PinGuard};
use crate::{Result, VaultError, now_ms, recovery};

/// Backups kept per vault.
pub const BACKUPS_KEPT: usize = 10;

/// What a password change did besides the password ([`LocalVault::change_password_with`]).
pub struct PasswordChange {
    /// Hardware key slots removed because their key didn't answer.
    pub hardware_removed: usize,
    /// SECRET: the new recovery key, if the vault had one (the old one no longer opens it).
    pub recovery_key: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for PasswordChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordChange")
            .field("hardware_removed", &self.hardware_removed)
            .field("recovery_key", &self.recovery_key.as_ref().map(|_| "…"))
            .finish()
    }
}

struct Unlocked {
    vault_key: ProtectedKey<32>,
    doc: VaultDocument,
    /// Key slots / KDF changed locally since the last write (wins over the disk copy on merge).
    slots_dirty: bool,
    /// Set when unlocked with the master password: checks it again later.
    password_check: Option<ProtectedKey<32>>,
}

pub struct LocalVault {
    path: PathBuf,
    header: FileHeader,
    disk_hash: [u8; 32],
    unlocked: Option<Unlocked>,
    backups: Option<PathBuf>,
    /// This PC's TPM, for [`SlotKind::PasswordDevice`] slots (none: such slots can't be used).
    device_guard: Option<Arc<dyn PinGuard>>,
}

impl std::fmt::Debug for LocalVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVault")
            .field("path", &self.path)
            .field("id", &self.header.vault_id)
            .field("unlocked", &self.unlocked.is_some())
            .finish_non_exhaustive()
    }
}

/// Sorted by id so that equal documents encode identically (used to avoid redundant writes).
fn canonicalize(doc: &mut VaultDocument) {
    doc.items.sort_by(|a, b| a.id.cmp(&b.id));
    doc.folders.sort_by(|a, b| a.id.cmp(&b.id));
    doc.tombstones.sort_by(|a, b| a.id.cmp(&b.id));
}

impl LocalVault {
    /// Creates a new vault file. Returns the session (unlocked) and the printable recovery key.
    pub fn create(
        path: &Path,
        name: &str,
        password: &[u8],
        kdf: Argon2Params,
        backups: Option<PathBuf>,
    ) -> Result<(Self, Zeroizing<String>)> {
        let doc = VaultDocument {
            name: name.trim().to_owned(),
            created: now_ms(),
            ..VaultDocument::default()
        };
        Self::create_with_document(path, doc, password, kdf, backups)
    }

    /// Creates a new vault file pre-populated with `doc`. Returns the session (unlocked) and the
    /// printable recovery key.
    pub fn create_with_document(
        path: &Path,
        mut doc: VaultDocument,
        password: &[u8],
        kdf: Argon2Params,
        backups: Option<PathBuf>,
    ) -> Result<(Self, Zeroizing<String>)> {
        if password.is_empty() {
            return Err(VaultError::Invalid("enter a master password".into()));
        }
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        doc.name = doc.name.trim().to_owned();
        if doc.created <= 0 {
            doc.created = now_ms();
        }
        canonicalize(&mut doc);
        let mut header = format::new_header(uuid_v4()?, kdf)?;
        let vault_key = ProtectedKey::<32>::from_fn(|k| {
            // A failure here leaves zeros, caught by the explicit check below.
            let _ = fill_random(k);
        });
        if vault_key.expose(|k| k.iter().all(|&b| b == 0)) {
            return Err(VaultError::Crypto(passw0rd_crypto::CryptoError::Rng));
        }
        let kek = format::password_kek(&header, password)?;
        header.slots.push(format::wrap_slot(
            &kek,
            &vault_key,
            &header.vault_id,
            SlotKind::Password,
        )?);
        let rk = Zeroizing::new(random_array::<32>()?);
        let rk_kek = format::recovery_kek(&header, &rk)?;
        header.slots.push(format::wrap_slot(
            &rk_kek,
            &vault_key,
            &header.vault_id,
            SlotKind::Recovery,
        )?);
        format::next_generation(&mut header, 0)?;
        let bytes = format::encode_file(&header, &vault_key, &doc)?;
        write_new_atomic(path, &bytes)?;
        let vault = Self {
            path: path.to_owned(),
            header,
            disk_hash: sha256(&bytes),
            unlocked: Some(Unlocked {
                vault_key,
                doc,
                slots_dirty: false,
                password_check: None,
            }),
            backups,
            device_guard: None,
        };
        Ok((vault, recovery::encode(&rk)))
    }

    /// Opens a vault file (locked). Only the header is parsed.
    pub fn open(path: &Path, backups: Option<PathBuf>) -> Result<Self> {
        let bytes = fs::read(path)?;
        let file = VaultFile::parse(&bytes)?;
        Ok(Self {
            path: path.to_owned(),
            header: file.header,
            disk_hash: sha256(&bytes),
            unlocked: None,
            backups,
            device_guard: None,
        })
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.header.vault_id
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.header.generation
    }

    #[must_use]
    pub fn saved_at(&self) -> i64 {
        self.header.saved_at
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// The vault's display name (the file name while locked).
    #[must_use]
    pub fn name(&self) -> String {
        match &self.unlocked {
            Some(u) if !u.doc.name.is_empty() => u.doc.name.clone(),
            _ => self
                .path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }
    }

    fn read_disk(&self) -> Result<(VaultFile, [u8; 32])> {
        let bytes = fs::read(&self.path)?;
        let file = VaultFile::parse(&bytes)?;
        if file.header.vault_id != self.header.vault_id {
            return Err(VaultError::Conflict);
        }
        Ok((file, sha256(&bytes)))
    }

    pub fn unlock_password(&mut self, password: &[u8]) -> Result<()> {
        self.unlock_password_with(password, &mut no_hardware)
    }

    /// Unlocks with the master password, asking `respond` for a hardware key's answer when the
    /// vault has hardware slots (tried after any plain password slot).
    pub fn unlock_password_with(
        &mut self,
        password: &[u8],
        respond: HardwareResponder<'_>,
    ) -> Result<()> {
        let (file, hash) = self.read_disk()?;
        let ikm = format::password_ikm(&file.header, password)?;
        let vk = open_with_password(&file.header, &ikm, respond, self.device_guard.as_deref())?;
        self.finish_unlock(file, hash, vk)?;
        if let Some(u) = self.unlocked.as_mut() {
            u.password_check = Some(password_check(&ikm));
        }
        Ok(())
    }

    /// The hardware key slots in the file (readable while locked).
    #[must_use]
    pub fn hardware_slots(&self) -> Vec<HardwareChallenge> {
        self.header
            .slots
            .iter()
            .filter_map(|s| s.hardware.clone())
            .collect()
    }

    /// The password alone does not open the vault: a hardware key must answer too.
    #[must_use]
    pub fn requires_hardware(&self) -> bool {
        !self.header.has_slot(SlotKind::Password) && !self.hardware_slots().is_empty()
    }

    /// Whether the file has a recovery key slot.
    #[must_use]
    pub fn has_recovery_key(&self) -> bool {
        self.header.has_slot(SlotKind::Recovery)
    }

    /// Whether [`Self::verify_password`] can check the master password in this session.
    #[must_use]
    pub fn can_verify_password(&self) -> bool {
        self.unlocked.as_ref().is_some_and(|u| {
            u.password_check.is_some()
                || self.header.has_slot(SlotKind::Password)
                || (self.is_device_bound() && self.device_guard.is_some())
        })
    }

    /// Checks the master password of an unlocked vault (item re-prompt) without changing state.
    pub fn verify_password(&self, password: &[u8]) -> Result<()> {
        let u = self.unlocked()?;
        if let Some(check) = &u.password_check {
            let ikm = format::password_ikm(&self.header, password)?;
            let fresh = password_check(&ikm);
            let same = check.expose(|a| fresh.expose(|b| passw0rd_crypto::ct_eq(a, b)));
            return if same {
                Ok(())
            } else {
                Err(VaultError::Authentication)
            };
        }
        let vk = if self.header.has_slot(SlotKind::Password) {
            let kek = format::password_kek(&self.header, password)?;
            format::unwrap_slots(&self.header, &kek, SlotKind::Password)?
        } else if self.is_device_bound() {
            let ikm = format::password_ikm(&self.header, password)?;
            open_device(&self.header, &ikm, self.device_guard.as_deref())?
        } else {
            return Err(VaultError::Invalid(
                "unlock with the master password and security key first".into(),
            ));
        };
        let same = vk.expose(|a| u.vault_key.expose(|b| passw0rd_crypto::ct_eq(a, b)));
        if same {
            Ok(())
        } else {
            Err(VaultError::Authentication)
        }
    }

    /// Checks the recovery key of an unlocked vault without changing state.
    pub fn verify_recovery_key(&self, recovery_key: &str) -> Result<()> {
        let u = self.unlocked()?;
        let rk = recovery::decode(recovery_key)?;
        let kek = format::recovery_kek(&self.header, &rk)?;
        let vk = format::unwrap_slots(&self.header, &kek, SlotKind::Recovery)?;
        let same = vk.expose(|a| u.vault_key.expose(|b| passw0rd_crypto::ct_eq(a, b)));
        if same {
            Ok(())
        } else {
            Err(VaultError::Authentication)
        }
    }

    /// This PC's TPM, which [`SlotKind::PasswordDevice`] slots need (set when the PC has one).
    pub fn set_device_guard(&mut self, guard: Arc<dyn PinGuard>) {
        self.device_guard = Some(guard);
    }

    /// The file opens only on this PC (with the master password), or with the recovery key.
    #[must_use]
    pub fn is_device_bound(&self) -> bool {
        self.header.has_slot(SlotKind::PasswordDevice)
    }

    /// A new [`SlotKind::PasswordDevice`] slot: a random secret sealed to a new TPM key whose use
    /// needs [`format::device_auth`] of the password.
    fn device_slot(
        header: &FileHeader,
        ikm: &[u8; 32],
        guard: &dyn PinGuard,
        vault_key: &ProtectedKey<32>,
    ) -> Result<format::KeySlot> {
        let secret = Zeroizing::new(random_array::<32>()?);
        let auth = format::device_auth(header, ikm)?;
        let tag = u32::from_le_bytes(random_array::<4>()?);
        let key_name = format!("Passw0rd vault {} {tag:08x}", header.vault_id);
        let sealed = guard
            .seal(&key_name, &auth, &secret)
            .map_err(device_error)?;
        let kek = format::device_kek(header, ikm, &*secret)?;
        let mut slot =
            format::wrap_slot(&kek, vault_key, &header.vault_id, SlotKind::PasswordDevice)?;
        slot.device = Some(format::DeviceSeal { key_name, sealed });
        Ok(slot)
    }

    fn device_key_names(header: &FileHeader) -> Vec<String> {
        header
            .slots
            .iter()
            .filter_map(|s| s.device.as_ref().map(|d| d.key_name.clone()))
            .collect()
    }

    /// Ties the file to this PC: afterwards the master password opens it only together with a
    /// secret that this PC's TPM releases for a value derived from the password. A copy of the
    /// file (a backup, a synced folder) can't be guessed offline, and every wrong password counts
    /// towards the TPM's lockout. The plain password slot goes; the recovery key still opens the
    /// file anywhere. Needs [`Self::set_device_guard`].
    pub fn bind_to_device(&mut self, password: &[u8]) -> Result<()> {
        self.verify_password(password)?;
        if self.is_device_bound() {
            return Ok(());
        }
        let guard = self.device_guard.clone().ok_or_else(|| {
            VaultError::Invalid("this PC has no usable security chip (TPM)".into())
        })?;
        let mut header = self.header.clone();
        if header.slots.len() >= 16 {
            return Err(VaultError::Invalid("too many keys for this vault".into()));
        }
        let ikm = format::password_ikm(&header, password)?;
        let slot = Self::device_slot(&header, &ikm, guard.as_ref(), self.vault_key()?)?;
        let new_name = slot.device.as_ref().map(|d| d.key_name.clone());
        header.slots.push(slot);
        header.slots.retain(|s| s.kind != SlotKind::Password as i32);
        if let Err(e) = self.replace_slots(header) {
            if let Some(name) = new_name {
                guard.delete(&name);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Undoes [`Self::bind_to_device`]: the master password alone opens the file again (unless
    /// a hardware key is required), anywhere. The TPM key is deleted.
    pub fn unbind_from_device(&mut self, password: &[u8]) -> Result<()> {
        self.verify_password(password)?;
        let mut header = self.header.clone();
        let old_names = Self::device_key_names(&header);
        header
            .slots
            .retain(|s| s.kind != SlotKind::PasswordDevice as i32);
        let any_hardware = header.slots.iter().any(|s| s.hardware.is_some());
        if !any_hardware && !header.has_slot(SlotKind::Password) {
            let ikm = format::password_ikm(&header, password)?;
            let kek = format::password_kek_from(&header, &ikm)?;
            header.slots.push(format::wrap_slot(
                &kek,
                self.vault_key()?,
                &header.vault_id,
                SlotKind::Password,
            )?);
        }
        self.replace_slots(header)?;
        if let Some(guard) = &self.device_guard {
            for name in old_names {
                guard.delete(&name);
            }
        }
        Ok(())
    }

    /// Adds a hardware key slot: the master password and this key's answer open the vault.
    /// With `require`, the password alone stops opening it (the recovery key still does).
    pub fn add_hardware_slot(
        &mut self,
        password: &[u8],
        challenge: HardwareChallenge,
        response: &[u8],
        require: bool,
    ) -> Result<()> {
        self.verify_password(password)?;
        let kind = hardware_kind(challenge.kind)?;
        if challenge.challenge.len() != 32 || response.len() < 20 {
            return Err(VaultError::Invalid(
                "unexpected answer from the hardware key".into(),
            ));
        }
        let mut header = self.header.clone();
        if header.slots.len() >= 16 {
            return Err(VaultError::Invalid("too many keys for this vault".into()));
        }
        let ikm = format::password_ikm(&header, password)?;
        let kek = format::hardware_kek(&header, &ikm, kind, response)?;
        let mut slot = format::wrap_slot(&kek, self.vault_key()?, &header.vault_id, kind)?;
        slot.hardware = Some(challenge);
        header.slots.push(slot);
        if require {
            header.slots.retain(|s| s.kind != SlotKind::Password as i32);
        }
        self.replace_slots(header)
    }

    /// Removes hardware slot number `index` (in [`Self::hardware_slots`] order). Without any
    /// hardware slot left, the password alone opens the vault again.
    pub fn remove_hardware_slot(&mut self, password: &[u8], index: usize) -> Result<()> {
        self.verify_password(password)?;
        let mut header = self.header.clone();
        let position = header
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.hardware.is_some())
            .nth(index)
            .map(|(i, _)| i)
            .ok_or(VaultError::NotFound)?;
        header.slots.remove(position);
        let any_hardware = header.slots.iter().any(|s| s.hardware.is_some());
        // Tied to this PC, the device slot stays the way in; no plain password slot comes back.
        if !any_hardware
            && !header.has_slot(SlotKind::Password)
            && !header.has_slot(SlotKind::PasswordDevice)
        {
            let ikm = format::password_ikm(&header, password)?;
            let kek = format::password_kek_from(&header, &ikm)?;
            header.slots.push(format::wrap_slot(
                &kek,
                self.vault_key()?,
                &header.vault_id,
                SlotKind::Password,
            )?);
        }
        self.replace_slots(header)
    }

    /// Whether the password alone opens the vault (`false`: a hardware key must answer too).
    pub fn set_password_only_allowed(&mut self, password: &[u8], allowed: bool) -> Result<()> {
        self.verify_password(password)?;
        let mut header = self.header.clone();
        if allowed {
            if header.has_slot(SlotKind::Password) {
                return Ok(());
            }
            if self.is_device_bound() {
                return Err(VaultError::Invalid(
                    "this vault opens only on this PC; turn that off to let the password alone open it".into(),
                ));
            }
            let ikm = format::password_ikm(&header, password)?;
            let kek = format::password_kek_from(&header, &ikm)?;
            header.slots.push(format::wrap_slot(
                &kek,
                self.vault_key()?,
                &header.vault_id,
                SlotKind::Password,
            )?);
        } else {
            if !header.slots.iter().any(|s| s.hardware.is_some()) {
                return Err(VaultError::Invalid("add a security key first".into()));
            }
            header.slots.retain(|s| s.kind != SlotKind::Password as i32);
        }
        self.replace_slots(header)
    }

    pub fn unlock_recovery(&mut self, recovery_key: &str) -> Result<()> {
        let rk = recovery::decode(recovery_key)?;
        let (file, hash) = self.read_disk()?;
        let kek = format::recovery_kek(&file.header, &rk)?;
        let vk = format::unwrap_slots(&file.header, &kek, SlotKind::Recovery)?;
        self.finish_unlock(file, hash, vk)
    }

    /// Unlocks with a vault key recovered from device-local material (PIN / Windows Hello). The key
    /// is verified by decrypting the body.
    pub fn unlock_with_key(&mut self, vault_key: ProtectedKey<32>) -> Result<()> {
        let (file, hash) = self.read_disk()?;
        self.finish_unlock(file, hash, vault_key)
    }

    fn finish_unlock(
        &mut self,
        file: VaultFile,
        hash: [u8; 32],
        vault_key: ProtectedKey<32>,
    ) -> Result<()> {
        let mut doc = file.decrypt(&vault_key)?;
        canonicalize(&mut doc);
        self.header = file.header;
        self.disk_hash = hash;
        self.unlocked = Some(Unlocked {
            vault_key,
            doc,
            slots_dirty: false,
            password_check: None,
        });
        Ok(())
    }

    /// Drops the decrypted document and the vault key (both are wiped on drop).
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    fn unlocked(&self) -> Result<&Unlocked> {
        self.unlocked.as_ref().ok_or(VaultError::Locked)
    }

    fn unlocked_mut(&mut self) -> Result<&mut Unlocked> {
        self.unlocked.as_mut().ok_or(VaultError::Locked)
    }

    pub fn doc(&self) -> Result<&VaultDocument> {
        Ok(&self.unlocked()?.doc)
    }

    pub fn vault_key(&self) -> Result<&ProtectedKey<32>> {
        Ok(&self.unlocked()?.vault_key)
    }

    /// Applies `f` to the document and writes the result. On error nothing is written and the
    /// in-memory document is restored. Returns `f`'s value and whether external changes were merged.
    pub fn modify<R>(
        &mut self,
        f: impl FnOnce(&mut VaultDocument) -> Result<R>,
    ) -> Result<(R, bool)> {
        let u = self.unlocked_mut()?;
        let snapshot = u.doc.clone();
        let result = match f(&mut u.doc) {
            Ok(r) => r,
            Err(e) => {
                u.doc = snapshot;
                return Err(e);
            }
        };
        document::purge_trash(&mut u.doc, true);
        match self.save() {
            Ok(merged) => Ok((result, merged)),
            Err(e) => {
                if let Some(u) = self.unlocked.as_mut() {
                    u.doc = snapshot;
                }
                Err(e)
            }
        }
    }

    /// Writes the vault, merging external changes first. Returns whether a merge happened.
    pub fn save(&mut self) -> Result<bool> {
        let mut merged = false;
        let mut min_generation = self.header.generation;
        let previous = match fs::read(&self.path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if let Some(bytes) = &previous
            && sha256(bytes) != self.disk_hash
        {
            let file = VaultFile::parse(bytes)?;
            if file.header.vault_id != self.header.vault_id {
                return Err(VaultError::Conflict);
            }
            let slots_dirty = {
                let u = self.unlocked_mut()?;
                let theirs = file
                    .decrypt(&u.vault_key)
                    .map_err(|_| VaultError::Conflict)?;
                merged = merge(&mut u.doc, &theirs);
                u.slots_dirty
            };
            if !slots_dirty {
                self.header.slots.clone_from(&file.header.slots);
                self.header.kdf.clone_from(&file.header.kdf);
            }
            min_generation = min_generation.max(file.header.generation);
        }
        let u = self.unlocked_mut()?;
        canonicalize(&mut u.doc);
        let mut header = self.header.clone();
        format::next_generation(&mut header, min_generation)?;
        let u = self.unlocked()?;
        let bytes = format::encode_file(&header, &u.vault_key, &u.doc)?;
        if let (Some(prev), Some(dir)) = (&previous, &self.backups) {
            // A failed backup must not block saving the user's change.
            let _ = backup(
                dir,
                &self.header.vault_id,
                self.header.generation,
                prev,
                "pw0vault",
            );
        }
        write_atomic(&self.path, &bytes)?;
        self.header = header;
        self.disk_hash = sha256(&bytes);
        if let Some(u) = self.unlocked.as_mut() {
            u.slots_dirty = false;
        }
        Ok(merged)
    }

    /// Picks up changes another program made to the file. Writes only if the merge produced
    /// something the disk copy lacks (so two devices never ping-pong rewrites).
    pub fn sync(&mut self) -> Result<bool> {
        let (file, hash) = self.read_disk()?;
        if hash == self.disk_hash {
            return Ok(false);
        }
        let u = self.unlocked_mut()?;
        let mut theirs = file
            .decrypt(&u.vault_key)
            .map_err(|_| VaultError::Conflict)?;
        canonicalize(&mut theirs);
        let changed = merge(&mut u.doc, &theirs);
        canonicalize(&mut u.doc);
        let needs_write = u.doc != theirs || u.slots_dirty;
        if needs_write {
            self.save()?;
        } else {
            self.header = file.header;
            self.disk_hash = hash;
        }
        Ok(changed)
    }

    pub fn rename(&mut self, name: &str) -> Result<()> {
        let name = name.trim().to_owned();
        if name.is_empty() {
            return Err(VaultError::Invalid("enter a name".into()));
        }
        self.modify(|doc| {
            doc.name = name;
            Ok(())
        })
        .map(|_| ())
    }

    /// Changes the master password (fresh KDF salt) and replaces the vault key, so that a copy
    /// of the file the old password opens (a backup, a synced folder's history, a copy someone
    /// took) shows only what it held then: nothing saved from now on. See
    /// [`Self::change_password_with`].
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        kdf: Option<Argon2Params>,
    ) -> Result<PasswordChange> {
        self.change_password_with(new_password, kdf, &mut no_hardware)
    }

    /// [`Self::change_password`] for a vault with hardware slots: each key is asked again
    /// (`respond`) and its slot wraps the new vault key. Slots whose key does not answer are
    /// removed. A vault with a recovery key gets a new one (the old one stops working), returned
    /// for the user to keep. What holds the old vault key stops working: PIN, Windows Hello and
    /// hardware-key unlock records on every device (the caller forgets this device's), and
    /// sessions on other devices, which must open the file again.
    pub fn change_password_with(
        &mut self,
        new_password: &[u8],
        kdf: Option<Argon2Params>,
        respond: HardwareResponder<'_>,
    ) -> Result<PasswordChange> {
        if new_password.is_empty() {
            return Err(VaultError::Invalid("enter a master password".into()));
        }
        // What another device saved meanwhile is merged first, with the key it was saved with.
        self.sync()?;
        let new_key = ProtectedKey::<32>::from_fn(|k| {
            // A failure here leaves zeros, caught by the explicit check below.
            let _ = fill_random(k);
        });
        if new_key.expose(|k| k.iter().all(|&b| b == 0)) {
            return Err(VaultError::Crypto(passw0rd_crypto::CryptoError::Rng));
        }
        let mut header = self.header.clone();
        let params = match kdf {
            Some(p) => p,
            None => header.argon2()?.0,
        };
        let salt = random_array::<32>()?.to_vec();
        header.kdf = Some(format::KdfParams {
            memory_kib: params.memory_kib,
            iterations: params.iterations,
            parallelism: params.parallelism,
            salt,
        });
        let ikm = format::password_ikm(&header, new_password)?;
        let password_slot = header.has_slot(SlotKind::Password);
        let hardware: Vec<format::KeySlot> = header
            .slots
            .iter()
            .filter(|s| s.hardware.is_some())
            .cloned()
            .collect();
        // Tied to this PC: a new TPM key behind the new password replaces the old one.
        let old_device_names = Self::device_key_names(&header);
        let device_guard = if old_device_names.is_empty() {
            None
        } else {
            Some(self.device_guard.clone().ok_or_else(|| {
                VaultError::Invalid("this PC's security chip (TPM) isn't available".into())
            })?)
        };
        let had_recovery = header.has_slot(SlotKind::Recovery);
        header.slots.clear();
        let mut dropped = 0;
        for old in hardware {
            let (Some(ch), Ok(kind)) = (old.hardware.clone(), SlotKind::try_from(old.kind)) else {
                continue;
            };
            match respond(&ch) {
                Ok(response) => {
                    let kek = format::hardware_kek(&header, &ikm, kind, &response)?;
                    let mut slot = format::wrap_slot(&kek, &new_key, &header.vault_id, kind)?;
                    slot.hardware = Some(ch);
                    header.slots.push(slot);
                }
                Err(_) => dropped += 1,
            }
        }
        let mut new_device_name = None;
        if let Some(guard) = &device_guard {
            let slot = Self::device_slot(&header, &ikm, guard.as_ref(), &new_key)?;
            new_device_name = slot.device.as_ref().map(|d| d.key_name.clone());
            header.slots.push(slot);
        }
        let any_hardware = header.slots.iter().any(|s| s.hardware.is_some());
        if password_slot || (!any_hardware && device_guard.is_none()) {
            let kek = format::password_kek_from(&header, &ikm)?;
            header.slots.push(format::wrap_slot(
                &kek,
                &new_key,
                &header.vault_id,
                SlotKind::Password,
            )?);
        }
        let mut recovery_key = None;
        if had_recovery {
            let rk = Zeroizing::new(random_array::<32>()?);
            let kek = format::recovery_kek(&header, &rk)?;
            header.slots.push(format::wrap_slot(
                &kek,
                &new_key,
                &header.vault_id,
                SlotKind::Recovery,
            )?);
            recovery_key = Some(recovery::encode(&rk));
        }
        let old_key = std::mem::replace(&mut self.unlocked_mut()?.vault_key, new_key);
        let saved = self.replace_slots(header);
        if saved.is_err()
            && let Some(u) = self.unlocked.as_mut()
        {
            u.vault_key = old_key;
        }
        if let Some(guard) = &device_guard {
            // Keep the TPM key the file now names; drop the other.
            let unused = if saved.is_ok() {
                old_device_names
            } else {
                new_device_name.into_iter().collect()
            };
            for name in unused {
                guard.delete(&name);
            }
        }
        saved?;
        if let Some(u) = self.unlocked.as_mut() {
            u.password_check = Some(password_check(&ikm));
        }
        Ok(PasswordChange {
            hardware_removed: dropped,
            recovery_key,
        })
    }

    /// Replaces the recovery key. The old one stops working once the file is saved.
    pub fn regenerate_recovery_key(&mut self) -> Result<Zeroizing<String>> {
        let mut header = self.header.clone();
        let rk = Zeroizing::new(random_array::<32>()?);
        let kek = format::recovery_kek(&header, &rk)?;
        let slot = format::wrap_slot(
            &kek,
            self.vault_key()?,
            &header.vault_id,
            SlotKind::Recovery,
        )?;
        header.slots.retain(|s| s.kind != SlotKind::Recovery as i32);
        header.slots.push(slot);
        self.replace_slots(header)?;
        Ok(recovery::encode(&rk))
    }

    fn replace_slots(&mut self, header: FileHeader) -> Result<()> {
        let old = std::mem::replace(&mut self.header, header);
        self.unlocked_mut()?.slots_dirty = true;
        if let Err(e) = self.save() {
            self.header = old;
            return Err(e);
        }
        Ok(())
    }
}

/// Asks a hardware key for its answer to a slot's challenge.
pub type HardwareResponder<'a> =
    &'a mut dyn FnMut(&HardwareChallenge) -> Result<Zeroizing<Vec<u8>>>;

fn no_hardware(_: &HardwareChallenge) -> Result<Zeroizing<Vec<u8>>> {
    Err(VaultError::Invalid(
        "this vault needs its security key too".into(),
    ))
}

fn hardware_kind(kind: u32) -> Result<SlotKind> {
    match kind {
        crate::local_unlock::HARDWARE_YUBIKEY => Ok(SlotKind::PasswordYubiKey),
        crate::local_unlock::HARDWARE_FIDO2 => Ok(SlotKind::PasswordFido2),
        _ => Err(VaultError::Invalid("unknown kind of hardware key".into())),
    }
}

/// What the session keeps to check the master password later (re-prompt) when the password
/// alone opens no slot.
fn password_check(ikm: &[u8; 32]) -> ProtectedKey<32> {
    ProtectedKey::from_fn(|k| {
        *k = sha256(&[b"pw0vault/v1/password-check".as_slice(), ikm].concat())
    })
}

/// Opens the vault key with the password: a plain password slot first, then hardware slots.
fn open_with_password(
    header: &FileHeader,
    ikm: &[u8; 32],
    respond: HardwareResponder<'_>,
    guard: Option<&dyn PinGuard>,
) -> Result<ProtectedKey<32>> {
    if header.has_slot(SlotKind::Password) {
        let kek = format::password_kek_from(header, ikm)?;
        if let Ok(vk) = format::unwrap_slots(header, &kek, SlotKind::Password) {
            return Ok(vk);
        }
    }
    let mut last = VaultError::Authentication;
    if header.has_slot(SlotKind::PasswordDevice) {
        match open_device(header, ikm, guard) {
            Ok(vk) => return Ok(vk),
            Err(e) => last = e,
        }
    }
    for slot in header.slots.iter().filter(|s| s.hardware.is_some()) {
        let (Some(ch), Ok(kind)) = (slot.hardware.as_ref(), SlotKind::try_from(slot.kind)) else {
            continue;
        };
        match respond(ch) {
            Ok(response) => {
                let kek = format::hardware_kek(header, ikm, kind, &response)?;
                match format::unwrap_one(header, &kek, slot) {
                    Ok(vk) => return Ok(vk),
                    Err(_) => last = VaultError::Authentication,
                }
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Opens a [`SlotKind::PasswordDevice`] slot: this PC's TPM releases the slot's secret for the
/// password-derived value (a wrong one counts towards its lockout).
fn open_device(
    header: &FileHeader,
    ikm: &[u8; 32],
    guard: Option<&dyn PinGuard>,
) -> Result<ProtectedKey<32>> {
    let guard = guard.ok_or_else(|| device_error(GuardError::Unavailable))?;
    let auth = format::device_auth(header, ikm)?;
    let mut last = VaultError::Authentication;
    for slot in header
        .slots
        .iter()
        .filter(|s| s.kind == SlotKind::PasswordDevice as i32)
    {
        let Some(seal) = &slot.device else {
            continue;
        };
        match guard.unseal(&seal.key_name, &auth, &seal.sealed) {
            Ok(secret) => {
                let kek = format::device_kek(header, ikm, &secret)?;
                match format::unwrap_one(header, &kek, slot) {
                    Ok(vk) => return Ok(vk),
                    Err(_) => last = VaultError::Authentication,
                }
            }
            Err(e) => last = device_error(e),
        }
    }
    Err(last)
}

fn device_error(e: GuardError) -> VaultError {
    match e {
        GuardError::WrongPin => VaultError::Authentication,
        GuardError::LockedOut => VaultError::Invalid(
            "this PC's security chip (TPM) is refusing password checks for a while after too many wrong attempts; try again later, or use the recovery key".into(),
        ),
        GuardError::KeyMissing | GuardError::Unavailable => VaultError::Invalid(
            "this vault opens only on the PC it was tied to, and this PC's security chip (TPM) doesn't have its key; use the recovery key".into(),
        ),
        GuardError::Failed(m) => {
            VaultError::Invalid(format!("the security chip (TPM) failed: {m}"))
        }
    }
}

/// Writes `bytes` to a temporary file next to `path`, flushes it and renames it over `path`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into());
    let tag = u64::from_le_bytes(random_array::<8>()?);
    let tmp = dir.join(format!(".{name}.{tag:016x}.tmp"));
    let written = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    })();
    // `rename` replaces the destination atomically on the same NTFS volume (MoveFileExW).
    let result = written.and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(Into::into)
}

/// Writes `bytes` to a brand-new file at `path` without ever overwriting an existing destination.
/// Uses a temporary sibling file plus `hard_link` when supported (atomic publish with no replace),
/// falling back to `create_new` on filesystems without hard links.
pub fn write_new_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into());
    let tag = u64::from_le_bytes(random_array::<8>()?);
    let tmp = dir.join(format!(".{name}.{tag:016x}.tmp"));
    let written = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    match fs::hard_link(&tmp, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            Err(VaultError::AlreadyExists)
        }
        Err(_) => {
            let _ = fs::remove_file(&tmp);
            // Filesystems without hard links (e.g. FAT32/exFAT): create_new still refuses to
            // overwrite an existing destination atomically.
            let mut f = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    return Err(VaultError::AlreadyExists);
                }
                Err(e) => return Err(e.into()),
            };
            let res = f.write_all(bytes).and_then(|()| f.sync_all());
            drop(f);
            if let Err(e) = res {
                let _ = fs::remove_file(path);
                return Err(e.into());
            }
            Ok(())
        }
    }
}

/// Keeps a copy of the previous file in `dir/<vault_id>`, rotating out all but the newest
/// [`BACKUPS_KEPT`].
pub fn backup(dir: &Path, vault_id: &str, generation: u64, bytes: &[u8], ext: &str) -> Result<()> {
    let dir = dir.join(vault_id);
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{generation:012}-{}.{ext}", now_ms()));
    write_atomic(&path, bytes)?;
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == ext))
        .collect();
    entries.sort();
    let excess = entries.len().saturating_sub(BACKUPS_KEPT);
    for old in entries.into_iter().take(excess) {
        let _ = fs::remove_file(old);
    }
    Ok(())
}
