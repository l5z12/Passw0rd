//! An open `.kdbx` file, with the same shape as `passw0rd_vault::session::LocalVault`.
//!
//! * The session keeps the composite key (and the KDF output for the file's parameters), so
//!   saving needs no password; each save gets a fresh master seed, IV and inner stream key, and
//!   keeps the KDF seed until the key changes.
//! * Before writing, the file on disk is compared with what this session last read or wrote. If
//!   another program saved it (KeePassXC, a sync client), its version is decrypted (KeePassXC
//!   re-seeds the KDF on every save, so this runs the KDF, and challenges a hardware key) and
//!   merged first.
//! * Edits push the previous version into the entry's KeePass history, as KeePass does.
//! * Items in the recycle bin are not purged after 30 days: KeePass users empty it themselves.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use passw0rd_crypto::{Zeroizing, random_array, sha256};
use passw0rd_vault::document::merge;
use passw0rd_vault::session::{backup, write_atomic, write_new_atomic};
use passw0rd_vault::{Result, VaultDocument, VaultError, now_ms};

use crate::format::{self, Database, Probe, Settings};
use crate::key::{CompositeKey, KeyFileChange, Responder};
use crate::map;

/// KeePassXC's `Meta/CustomData` key for a database's decryption time (milliseconds).
pub const DECRYPTION_TIME_KEY: &str = "KPXC_DECRYPTION_TIME_PREFERENCE";

/// The current time in whole seconds (KeePass's precision), as Unix milliseconds.
pub(crate) fn now_seconds() -> i64 {
    now_ms().div_euclid(1000) * 1000
}

struct Unlocked {
    key: CompositeKey,
    settings: Settings,
    doc: VaultDocument,
    /// The key or KDF changed locally since the last write (wins over the disk copy's).
    settings_dirty: bool,
}

pub struct KdbxVault {
    path: PathBuf,
    id: String,
    probe: Probe,
    disk_hash: [u8; 32],
    saved_at: i64,
    unlocked: Option<Unlocked>,
    backups: Option<PathBuf>,
}

impl std::fmt::Debug for KdbxVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdbxVault")
            .field("path", &self.path)
            .field("id", &self.id)
            .field("unlocked", &self.unlocked.is_some())
            .finish_non_exhaustive()
    }
}

fn modified_ms(path: &Path) -> i64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Encrypts `doc` and returns the file and the document as it reads back.
fn encode(
    doc: &VaultDocument,
    settings: &Settings,
    key: &mut CompositeKey,
) -> Result<(Vec<u8>, VaultDocument)> {
    let (root, binaries) = map::from_document(doc)?;
    let db = Database {
        settings: settings.clone(),
        root,
        binaries,
    };
    let bytes = format::write(&db, key)?;
    let mut back = map::to_document(&db.root, &db.binaries)?;
    map::sort(&mut back);
    Ok((bytes, back))
}

fn decode(bytes: &[u8], key: &mut CompositeKey) -> Result<(Settings, VaultDocument)> {
    let db = format::read(bytes, key)?;
    let mut doc = map::to_document(&db.root, &db.binaries)?;
    map::sort(&mut doc);
    Ok((db.settings, doc))
}

/// Merges another copy of the file in. A group this side moved to the recycle bin stays there
/// rather than coming back from the other copy.
fn merge_kdbx(ours: &mut VaultDocument, theirs: &VaultDocument) -> bool {
    let merged = merge(ours, theirs);
    map::settle_bin(ours) || merged
}

impl KdbxVault {
    /// The id Passw0rd uses for the database at `path` (stable while the file stays there).
    #[must_use]
    pub fn vault_id_for(path: &Path) -> String {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
        let text = canon.to_string_lossy().to_lowercase();
        let h = sha256(text.as_bytes());
        let hex: String = h[..16].iter().map(|b| format!("{b:02x}")).collect();
        format!("kdbx-{hex}")
    }

    /// Creates a new KDBX 4.1 database (AES-256, Argon2id). Returns the session, unlocked.
    pub fn create(
        path: &Path,
        name: &str,
        key: CompositeKey,
        backups: Option<PathBuf>,
    ) -> Result<Self> {
        Self::create_with(path, name, key, backups, Settings::new_default()?, None)
    }

    /// [`Self::create`] with these settings; `decryption_time` as for [`Self::set_encryption`].
    pub fn create_with(
        path: &Path,
        name: &str,
        key: CompositeKey,
        backups: Option<PathBuf>,
        settings: Settings,
        decryption_time: Option<u32>,
    ) -> Result<Self> {
        let doc = VaultDocument {
            name: name.to_owned(),
            ..VaultDocument::default()
        };
        Self::create_with_document(path, doc, key, backups, settings, decryption_time)
    }

    /// [`Self::create_with`] pre-populated with `doc`'s folders and items.
    pub fn create_with_document(
        path: &Path,
        mut doc: VaultDocument,
        mut key: CompositeKey,
        backups: Option<PathBuf>,
        settings: Settings,
        decryption_time: Option<u32>,
    ) -> Result<Self> {
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let name = match doc.name.trim() {
            "" => path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Passwords".into()),
            n => n.to_owned(),
        };
        let now = now_seconds();
        let created = if doc.created > 0 { doc.created } else { now };
        let template = map::new_document(&name, created, random_array()?);
        doc.name = name;
        doc.created = created;
        doc.extensions = template.extensions;
        if let Some(ms) = decryption_time {
            map::set_meta_custom_data(&mut doc, DECRYPTION_TIME_KEY, Some(&ms.to_string()), now);
        }
        let meta_doc = VaultDocument {
            name: doc.name.clone(),
            created: doc.created,
            extensions: doc.extensions.clone(),
            ..VaultDocument::default()
        };
        for item in &mut doc.items {
            map::seed_password_history(item, &meta_doc)?;
        }
        let (bytes, doc) = encode(&doc, &settings, &mut key)?;
        write_new_atomic(path, &bytes)?;
        Ok(Self {
            path: path.to_owned(),
            id: Self::vault_id_for(path),
            probe: format::probe(&bytes)?,
            disk_hash: sha256(&bytes),
            saved_at: modified_ms(path),
            unlocked: Some(Unlocked {
                key,
                settings,
                doc,
                settings_dirty: false,
            }),
            backups,
        })
    }

    /// Opens a database (locked). Only the header is read.
    pub fn open(path: &Path, backups: Option<PathBuf>) -> Result<Self> {
        let bytes = fs::read(path)?;
        let probe = format::probe(&bytes)?;
        Ok(Self {
            path: path.to_owned(),
            id: Self::vault_id_for(path),
            probe,
            disk_hash: sha256(&bytes),
            saved_at: modified_ms(path),
            unlocked: None,
            backups,
        })
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// KDBX files have no generation counter (no rollback detection).
    #[must_use]
    pub fn generation(&self) -> u64 {
        0
    }

    #[must_use]
    pub fn saved_at(&self) -> i64 {
        self.saved_at
    }

    /// The format version of the file as last read ("4.1", "3.1").
    #[must_use]
    pub fn format_version(&self) -> String {
        format!("{}.{}", self.probe.major, self.probe.minor)
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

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

    /// Unlocks with a composite key. A wrong key is [`VaultError::Authentication`].
    pub fn unlock(&mut self, mut key: CompositeKey) -> Result<()> {
        let bytes = fs::read(&self.path)?;
        let (settings, doc) = decode(&bytes, &mut key)?;
        self.probe = format::probe(&bytes)?;
        self.disk_hash = sha256(&bytes);
        self.saved_at = modified_ms(&self.path);
        self.unlocked = Some(Unlocked {
            key,
            settings,
            doc,
            settings_dirty: false,
        });
        Ok(())
    }

    /// Whether [`Self::verify_password`] can check a master password in this session.
    #[must_use]
    pub fn can_verify_password(&self) -> bool {
        self.unlocked
            .as_ref()
            .is_some_and(|u| u.key.can_verify_password())
    }

    /// Checks the master password of an unlocked database (item re-prompt).
    pub fn verify_password(&self, password: &[u8]) -> Result<()> {
        match self.unlocked()?.key.password_matches(password) {
            Some(true) => Ok(()),
            Some(false) => Err(VaultError::Authentication),
            None => Err(VaultError::Unsupported(
                "re-prompting: this database has no master password",
            )),
        }
    }

    /// What PIN / Windows Hello keep to reopen this database (`None` with a hardware key).
    pub fn quick_unlock_secret(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        Ok(self.unlocked()?.key.quick_unlock_secret())
    }

    #[must_use]
    pub fn uses_hardware_key(&self) -> bool {
        self.unlocked
            .as_ref()
            .is_some_and(|u| u.key.has_hardware_key())
    }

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

    pub fn settings(&self) -> Result<&Settings> {
        Ok(&self.unlocked()?.settings)
    }

    /// Applies `f` and writes the result (merging external changes first). On error nothing is
    /// written and the document is restored. Returns `f`'s value and whether a merge happened.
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
        for item in &mut u.doc.items {
            if let Some(old) = snapshot.items.iter().find(|o| o.id == item.id)
                && item.revision_date != old.revision_date
                && map::content_differs(old, item)
                && let Err(e) = map::push_history(item, old, &snapshot)
            {
                u.doc = snapshot;
                return Err(e);
            }
        }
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

    /// Reads the file on disk with this session's key.
    fn read_theirs(&mut self, bytes: &[u8]) -> Result<(Settings, VaultDocument)> {
        let u = self.unlocked_mut()?;
        decode(bytes, &mut u.key).map_err(|e| match e {
            VaultError::Authentication => VaultError::Conflict,
            other => other,
        })
    }

    /// Writes the database, merging external changes first. Returns whether a merge happened.
    pub fn save(&mut self) -> Result<bool> {
        let mut merged = false;
        let previous = match fs::read(&self.path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if let Some(bytes) = &previous
            && sha256(bytes) != self.disk_hash
        {
            let (their_settings, theirs) = self.read_theirs(bytes)?;
            let u = self.unlocked_mut()?;
            merged = merge_kdbx(&mut u.doc, &theirs);
            if !u.settings_dirty {
                u.settings = their_settings;
            }
        }
        let u = self.unlocked_mut()?;
        let (bytes, back) = encode(&u.doc, &u.settings, &mut u.key)?;
        if let (Some(prev), Some(dir)) = (&previous, &self.backups) {
            // A failed backup must not block saving the user's change.
            let _ = backup(dir, &self.id, 0, prev, "kdbx");
        }
        write_atomic(&self.path, &bytes)?;
        let u = self.unlocked_mut()?;
        u.doc = back;
        u.settings_dirty = false;
        self.probe = format::probe(&bytes)?;
        self.disk_hash = sha256(&bytes);
        self.saved_at = modified_ms(&self.path);
        Ok(merged)
    }

    /// Picks up changes another program saved. Writes only if the merge produced something the
    /// disk copy lacks.
    pub fn sync(&mut self) -> Result<bool> {
        let bytes = fs::read(&self.path)?;
        let hash = sha256(&bytes);
        if hash == self.disk_hash {
            return Ok(false);
        }
        let (their_settings, theirs) = self.read_theirs(&bytes)?;
        let u = self.unlocked_mut()?;
        let changed = merge_kdbx(&mut u.doc, &theirs);
        u.doc = map::canonical(&u.doc)?;
        let needs_write = u.doc != map::canonical(&theirs)? || u.settings_dirty;
        if needs_write {
            self.save()?;
        } else {
            u.settings = their_settings;
            self.probe = format::probe(&bytes)?;
            self.disk_hash = hash;
            self.saved_at = modified_ms(&self.path);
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

    /// Checks that a credential change is valid without touching the database or hardware key.
    pub fn check_credential_change(
        &self,
        password: Option<&[u8]>,
        key_file: KeyFileChange<'_>,
        hardware_after: Option<bool>,
    ) -> Result<()> {
        let u = self.unlocked()?;
        let key = u.key.changed(password, key_file)?;
        let will_have_hardware = hardware_after.unwrap_or_else(|| u.key.has_hardware_key());
        if !key.has_any_part() && !will_have_hardware {
            return Err(VaultError::Invalid(
                "a KeePass database needs a password, a key file or a hardware key".into(),
            ));
        }
        Ok(())
    }

    /// Changes the password (`Some`; empty = none) and/or key file and/or hardware key. The KDF
    /// gets a fresh seed.
    pub fn change_credentials(
        &mut self,
        password: Option<&[u8]>,
        key_file: KeyFileChange<'_>,
        hardware: HardwareChange,
    ) -> Result<()> {
        let u = self.unlocked_mut()?;
        let mut key = u.key.changed(password, key_file)?;
        let keep = matches!(hardware, HardwareChange::Keep);
        let will_have_hardware = match &hardware {
            HardwareChange::Keep => u.key.has_hardware_key(),
            HardwareChange::Remove => false,
            HardwareChange::Set(_) => true,
        };
        if !key.has_any_part() && !will_have_hardware {
            return Err(VaultError::Invalid(
                "a KeePass database needs a password, a key file or a hardware key".into(),
            ));
        }
        match hardware {
            HardwareChange::Keep => {
                if let Some(r) = u.key.take_responder() {
                    key = key.with_responder(r);
                }
            }
            HardwareChange::Remove => {}
            HardwareChange::Set(r) => key = key.with_responder(r),
        }
        let mut old_key = std::mem::replace(&mut u.key, key);
        let old_settings = u.settings.clone();
        let old_doc = u.doc.clone();
        u.settings.kdf = u.settings.kdf.reseeded()?;
        u.settings_dirty = true;
        map::touch_master_key(&mut u.doc, now_seconds());
        if let Err(e) = self.save() {
            if let Some(u) = self.unlocked.as_mut() {
                if keep && let Some(r) = u.key.take_responder() {
                    old_key = old_key.with_responder(r);
                }
                u.key = old_key;
                u.settings = old_settings;
                u.doc = old_doc;
                u.settings_dirty = false;
            }
            return Err(e);
        }
        Ok(())
    }

    /// The decryption time chosen for this database, in Passw0rd or KeePassXC (milliseconds).
    /// `None` when its KDF parameters were set by hand or by another program.
    pub fn decryption_time(&self) -> Result<Option<u32>> {
        Ok(
            map::meta_custom_data(&self.unlocked()?.doc, DECRYPTION_TIME_KEY)
                .and_then(|v| v.trim().parse::<u32>().ok())
                .map(|ms| ms.max(crate::kdf::DECRYPTION_TIME_MIN_MS)),
        )
    }

    /// Changes the cipher, compression or KDF (fresh seed) and saves. `decryption_time` is the
    /// time `settings.kdf` was benchmarked for ([`crate::kdf::Kdf::benchmarked`]), kept where
    /// KeePassXC keeps it; `None` (parameters chosen by hand) removes it, as KeePassXC does.
    pub fn set_encryption(
        &mut self,
        mut settings: Settings,
        decryption_time: Option<u32>,
    ) -> Result<()> {
        settings.kdf = settings.kdf.reseeded()?;
        let u = self.unlocked_mut()?;
        let old_settings = std::mem::replace(&mut u.settings, settings);
        let old_doc = u.doc.clone();
        let old_dirty = u.settings_dirty;
        u.settings_dirty = true;
        let value = decryption_time.map(|ms| ms.to_string());
        map::set_meta_custom_data(
            &mut u.doc,
            DECRYPTION_TIME_KEY,
            value.as_deref(),
            now_seconds(),
        );
        if let Err(e) = self.save() {
            if let Some(u) = self.unlocked.as_mut() {
                u.settings = old_settings;
                u.doc = old_doc;
                u.settings_dirty = old_dirty;
            }
            return Err(e);
        }
        Ok(())
    }

    /// Changes the cipher, compression or KDF (fresh seed). Saved immediately.
    pub fn change_settings(&mut self, settings: Settings) -> Result<()> {
        let u = self.unlocked_mut()?;
        let old = std::mem::replace(&mut u.settings, settings);
        u.settings.kdf = u.settings.kdf.reseeded()?;
        u.settings_dirty = true;
        if let Err(e) = self.save() {
            if let Some(u) = self.unlocked.as_mut() {
                u.settings = old;
            }
            return Err(e);
        }
        Ok(())
    }
}

/// How a key change treats the hardware key.
pub enum HardwareChange {
    Keep,
    Remove,
    Set(Responder),
}
