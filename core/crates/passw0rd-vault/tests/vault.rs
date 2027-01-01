#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use passw0rd_crypto::kdf::Argon2Params;
use passw0rd_crypto::{ProtectedKey, Zeroizing};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::item_filter::Kind;
use passw0rd_proto::v1::{
    Attachment, Card, CustomField, CustomFieldType, FieldKind, FieldRef, Folder, Item, ItemFilter,
    Login, LoginUri, SecureNote,
};
use passw0rd_vault::document::{self, PASSWORD_HISTORY_MAX};
use passw0rd_vault::local_unlock::{
    DeviceProtector, GuardError, HARDWARE_FIDO2, HARDWARE_YUBIKEY, HardwareChallenge,
    LocalUnlockStore, PIN_MAX_ATTEMPTS, PinGuard, PinStorage,
};
use passw0rd_vault::session::LocalVault;
use passw0rd_vault::{Result, VaultError, format::VaultFile};

/// Cheapest parameters the bounded constructor accepts, to keep tests fast.
const FAST: Argon2Params = Argon2Params {
    memory_kib: Argon2Params::MIN_MEMORY_KIB,
    iterations: Argon2Params::MIN_ITERATIONS,
    parallelism: 1,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "pw0-test-{tag}-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn join(&self, s: &str) -> PathBuf {
        self.0.join(s)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn login(name: &str, user: &str, pw: &str) -> Item {
    Item {
        name: name.into(),
        data: Some(Data::Login(Login {
            username: user.into(),
            password: pw.into(),
            uris: vec![LoginUri {
                uri: format!("https://{}.example", name.to_lowercase()),
                r#match: 0,
            }],
            ..Login::default()
        })),
        ..Item::default()
    }
}

fn create(dir: &TempDir, name: &str) -> (LocalVault, Zeroizing<String>, PathBuf) {
    let path = dir.join(&format!("{name}.pw0vault"));
    let (v, rk) = LocalVault::create(
        &path,
        name,
        b"correct horse",
        FAST,
        Some(dir.join("backups")),
    )
    .unwrap();
    (v, rk, path)
}

fn password_of(v: &LocalVault, id: &str) -> String {
    match &document::find(v.doc().unwrap(), id).unwrap().data {
        Some(Data::Login(l)) => l.password.clone(),
        _ => panic!("not a login"),
    }
}

#[test]
fn create_lock_unlock_round_trip() {
    let dir = TempDir::new("roundtrip");
    let (mut v, rk, path) = create(&dir, "Personal");
    let (id, _) = v
        .modify(|d| document::upsert_item(d, login("GitHub", "octo", "s3cret!"), false))
        .unwrap();
    assert_eq!(v.generation(), 2);
    v.lock();
    assert!(matches!(v.doc(), Err(VaultError::Locked)));

    // Fresh session from disk.
    let mut v2 = LocalVault::open(&path, None).unwrap();
    assert!(matches!(
        v2.unlock_password(b"wrong"),
        Err(VaultError::Authentication)
    ));
    v2.unlock_password(b"correct horse").unwrap();
    assert_eq!(v2.name(), "Personal");
    assert_eq!(password_of(&v2, &id), "s3cret!");

    // Recovery key works, with sloppy formatting.
    let mut v3 = LocalVault::open(&path, None).unwrap();
    v3.unlock_recovery(&rk.to_lowercase().replace('-', ""))
        .unwrap();
    assert_eq!(password_of(&v3, &id), "s3cret!");

    // Unlocking with the raw key (PIN / Hello path) verifies the key against the body.
    let key = v3.vault_key().unwrap().duplicate();
    let mut v4 = LocalVault::open(&path, None).unwrap();
    v4.unlock_with_key(key).unwrap();
    let mut v5 = LocalVault::open(&path, None).unwrap();
    assert!(matches!(
        v5.unlock_with_key(ProtectedKey::from_slice(&[7u8; 32])),
        Err(VaultError::Authentication)
    ));
}

#[test]
fn every_byte_is_authenticated() {
    let dir = TempDir::new("tamper");
    let (mut v, _, path) = create(&dir, "T");
    v.modify(|d| document::upsert_item(d, login("A", "a", "pw"), false))
        .unwrap();
    let key = v.vault_key().unwrap().duplicate();
    let good = std::fs::read(&path).unwrap();

    // Flip one bit at a spread of offsets: header, slots, body.
    let step = (good.len() / 97).max(1);
    for offset in (0..good.len()).step_by(step) {
        let mut bad = good.clone();
        bad[offset] ^= 0x01;
        let ok = VaultFile::parse(&bad).and_then(|f| f.decrypt(&key)).is_ok();
        assert!(!ok, "flipping byte {offset} went unnoticed");
    }
    // Truncation and extension.
    for bad in [&good[..good.len() - 1], &good[..good.len() - 17]] {
        assert!(VaultFile::parse(bad).and_then(|f| f.decrypt(&key)).is_err());
    }
    let mut longer = good.clone();
    longer.extend_from_slice(&[0u8; 16]);
    assert!(
        VaultFile::parse(&longer)
            .and_then(|f| f.decrypt(&key))
            .is_err()
    );
}

#[test]
fn bodies_across_chunk_boundaries() {
    let dir = TempDir::new("chunks");
    let (mut v, _, path) = create(&dir, "C");
    // Attachments of sizes around the 64 KiB chunk size force 1..4 chunk bodies.
    for size in [0usize, 65_000, 65_536, 131_072 + 7] {
        let mut item = Item {
            name: format!("note {size}"),
            data: Some(Data::SecureNote(SecureNote::default())),
            ..Item::default()
        };
        if size > 0 {
            item.attachments.push(Attachment {
                file_name: "blob.bin".into(),
                data: (0..size).map(|i| (i % 251) as u8).collect(),
                ..Attachment::default()
            });
        }
        v.modify(|d| document::upsert_item(d, item, false)).unwrap();
        let key = v.vault_key().unwrap().duplicate();
        let bytes = std::fs::read(&path).unwrap();
        let doc = VaultFile::parse(&bytes).unwrap().decrypt(&key).unwrap();
        assert_eq!(&doc, v.doc().unwrap());
    }
}

#[test]
fn item_operations_history_and_redaction() {
    let dir = TempDir::new("items");
    let (mut v, _, _) = create(&dir, "I");
    let folder = v
        .modify(|d| {
            document::upsert_folder(
                d,
                Folder {
                    name: "Work/Servers".into(),
                    ..Folder::default()
                },
            )
        })
        .unwrap()
        .0;
    let mut item = login("Mail", "me@example.com", "first");
    item.folder_id = folder.id.clone();
    item.fields.push(CustomField {
        name: "PIN".into(),
        value: "1234".into(),
        r#type: CustomFieldType::Hidden as i32,
        linked_id: 0,
    });
    let (id, _) = v.modify(|d| document::upsert_item(d, item, false)).unwrap();

    // Change the password six times: history keeps the last five previous passwords.
    for n in 0..6 {
        let mut edit = document::for_edit(document::find(v.doc().unwrap(), &id).unwrap());
        if let Some(Data::Login(l)) = &mut edit.data {
            l.password = format!("pw{n}");
        }
        v.modify(|d| document::upsert_item(d, edit, false)).unwrap();
    }
    let stored = document::find(v.doc().unwrap(), &id).unwrap().clone();
    assert_eq!(stored.password_history.len(), PASSWORD_HISTORY_MAX);
    assert_eq!(stored.password_history[0].password, "pw4");
    assert_eq!(password_of(&v, &id), "pw5");

    // Redaction hides secrets and reports which exist.
    let (red, present) = document::redacted(&stored);
    let Some(Data::Login(l)) = &red.data else {
        panic!()
    };
    assert!(l.password.is_empty());
    assert!(red.fields[0].value.is_empty());
    assert!(red.password_history.iter().all(|h| h.password.is_empty()));
    assert!(present.contains(&FieldKind::Password));
    assert!(present.contains(&FieldKind::CustomField));
    assert!(present.contains(&FieldKind::PasswordHistory));

    // Saving the redacted copy with keep_blank_secrets keeps every secret.
    let mut fav = red.clone();
    fav.favorite = true;
    v.modify(|d| document::upsert_item(d, fav, true)).unwrap();
    let after = document::find(v.doc().unwrap(), &id).unwrap();
    assert!(after.favorite);
    assert_eq!(after.fields[0].value, "1234");
    assert_eq!(password_of(&v, &id), "pw5");
    assert_eq!(after.password_history.len(), PASSWORD_HISTORY_MAX);

    // Field access.
    let field = |kind: FieldKind, index: u32| {
        document::field_value(
            document::find(v.doc().unwrap(), &id).unwrap(),
            &FieldRef {
                kind: kind as i32,
                index,
            },
        )
        .map(|z| z.to_string())
    };
    assert_eq!(field(FieldKind::Password, 0).unwrap(), "pw5");
    assert_eq!(field(FieldKind::CustomField, 0).unwrap(), "1234");
    assert_eq!(field(FieldKind::Uri, 0).unwrap(), "https://mail.example");
    assert!(field(FieldKind::CardNumber, 0).is_err());

    // Search and filters.
    let all = document::list(v.doc().unwrap(), None, "MAIL");
    assert_eq!(all.items.len(), 1);
    assert_eq!(all.items[0].subtitle, "me@example.com");
    let in_folder = document::list(
        v.doc().unwrap(),
        Some(&ItemFilter {
            kind: Some(Kind::FolderId(folder.id.clone())),
        }),
        "",
    );
    assert_eq!(in_folder.items.len(), 1);

    // Trash, restore, delete folder (item moves to no folder), permanent delete.
    v.modify(|d| document::trash_item(d, &id)).unwrap();
    let trash = ItemFilter {
        kind: Some(Kind::Trash(true)),
    };
    assert_eq!(
        document::list(v.doc().unwrap(), Some(&trash), "")
            .items
            .len(),
        1
    );
    assert_eq!(document::list(v.doc().unwrap(), None, "").items.len(), 0);
    v.modify(|d| document::restore_item(d, &id)).unwrap();
    v.modify(|d| document::delete_folder(d, &folder.id))
        .unwrap();
    assert!(
        document::find(v.doc().unwrap(), &id)
            .unwrap()
            .folder_id
            .is_empty()
    );
    v.modify(|d| document::delete_permanently(d, &id)).unwrap();
    assert!(document::find(v.doc().unwrap(), &id).is_err());
    assert_eq!(v.doc().unwrap().tombstones.len(), 2);

    // Invalid edits are rejected and leave the document untouched.
    let gen_before = v.generation();
    let bad = Item {
        name: "  ".into(),
        data: Some(Data::Card(Card::default())),
        ..Item::default()
    };
    assert!(v.modify(|d| document::upsert_item(d, bad, false)).is_err());
    assert_eq!(v.generation(), gen_before);
}

#[test]
fn concurrent_devices_merge_without_losing_changes() {
    let dir = TempDir::new("merge");
    let (mut a, _, path) = create(&dir, "Shared");
    let (shared_id, _) = a
        .modify(|d| document::upsert_item(d, login("Bank", "alice", "v1"), false))
        .unwrap();

    // Device B opens the same file.
    let mut b = LocalVault::open(&path, None).unwrap();
    b.unlock_password(b"correct horse").unwrap();

    // A adds an item and changes the shared password; B (stale) adds another item.
    a.modify(|d| document::upsert_item(d, login("Mail", "alice", "m"), false))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut edit = document::for_edit(document::find(a.doc().unwrap(), &shared_id).unwrap());
    if let Some(Data::Login(l)) = &mut edit.data {
        l.password = "v2".into();
    }
    a.modify(|d| document::upsert_item(d, edit, false)).unwrap();
    let (_, merged) = b
        .modify(|d| document::upsert_item(d, login("Shop", "alice", "s"), false))
        .unwrap();
    assert!(merged, "B must notice A's write");

    // Both sides converge on the union with A's newer password.
    a.sync().unwrap();
    for v in [&a, &b] {
        let names: Vec<String> = document::list(v.doc().unwrap(), None, "")
            .items
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, ["Bank", "Mail", "Shop"]);
        assert_eq!(password_of(v, &shared_id), "v2");
    }
    // A second sync with nothing new must not write again (no ping-pong).
    let g = a.generation();
    assert!(!a.sync().unwrap());
    assert_eq!(a.generation(), g);

    // A deletes permanently; B's stale copy must not resurrect it.
    a.modify(|d| document::delete_permanently(d, &shared_id))
        .unwrap();
    b.sync().unwrap();
    assert!(document::find(b.doc().unwrap(), &shared_id).is_err());

    // A password change on one device replaces the vault key: the other device can't save into
    // the file any more and has to open it again, with the new password.
    let old_copy = std::fs::read(&path).unwrap();
    a.change_password(b"new horse", None).unwrap();
    assert!(matches!(
        b.modify(|d| document::upsert_item(d, login("After", "x", "y"), false)),
        Err(VaultError::Conflict)
    ));
    let mut b = LocalVault::open(&path, None).unwrap();
    assert!(b.unlock_password(b"correct horse").is_err());
    b.unlock_password(b"new horse").unwrap();
    b.modify(|d| document::upsert_item(d, login("After", "x", "y"), false))
        .unwrap();
    let mut c = LocalVault::open(&path, None).unwrap();
    c.unlock_password(b"new horse").unwrap();
    assert!(document::list(c.doc().unwrap(), None, "after").items.len() == 1);

    // A copy from before (a backup) still opens with the old password, but its key opens
    // nothing saved since.
    let old_path = dir.join("old-copy.pw0vault");
    std::fs::write(&old_path, &old_copy).unwrap();
    let mut old = LocalVault::open(&old_path, None).unwrap();
    old.unlock_password(b"correct horse").unwrap();
    let old_key = old.vault_key().unwrap().duplicate();
    assert!(
        LocalVault::open(&path, None)
            .unwrap()
            .unlock_with_key(old_key)
            .is_err()
    );

    // Backups were rotated into the backup directory.
    let backups = std::fs::read_dir(dir.join("backups").join(a.id()))
        .unwrap()
        .count();
    assert!(backups > 0 && backups <= passw0rd_vault::session::BACKUPS_KEPT);
}

#[test]
fn recovery_key_regeneration_revokes_the_old_key() {
    let dir = TempDir::new("rk");
    let (mut v, old_rk, path) = create(&dir, "R");
    let new_rk = v.regenerate_recovery_key().unwrap();
    let mut a = LocalVault::open(&path, None).unwrap();
    assert!(a.unlock_recovery(&old_rk).is_err());
    a.unlock_recovery(&new_rk).unwrap();
}

#[test]
fn refuses_to_overwrite_and_rejects_foreign_files() {
    let dir = TempDir::new("misc");
    let (_, _, path) = create(&dir, "M");
    assert!(matches!(
        LocalVault::create(&path, "M", b"x", FAST, None),
        Err(VaultError::AlreadyExists)
    ));
    let junk = dir.join("junk.pw0vault");
    std::fs::write(&junk, b"definitely not a vault").unwrap();
    assert!(matches!(
        LocalVault::open(&junk, None),
        Err(VaultError::Corrupt(_))
    ));
}

/// Test protector: XOR with a constant (DPAPI in production).
struct XorProtector;

impl DeviceProtector for XorProtector {
    fn protect(&self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(data.iter().map(|b| b ^ 0x5a).collect())
    }
    fn unprotect(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(data.iter().map(|b| b ^ 0x5a).collect()))
    }
}

fn store(dir: &Path) -> LocalUnlockStore {
    LocalUnlockStore::new(dir.join("unlock"), Box::new(XorProtector))
}

#[test]
fn pin_unlock_lockout_and_ephemeral_mode() {
    let dir = TempDir::new("pin");
    let (v, _, path) = create(&dir, "P");
    let id = v.id().to_owned();
    let key = v.vault_key().unwrap().duplicate();

    let mut s = store(&dir.0);
    s.set_pin(&id, b"2468", &key, true).unwrap();
    assert_eq!(s.status(&id), (true, false));
    // A new store instance (app restart) still has the persistent PIN.
    let mut s = store(&dir.0);
    let vk = s.unlock_pin(&id, b"2468").unwrap();
    let mut opened = LocalVault::open(&path, None).unwrap();
    opened.unlock_with_key(vk).unwrap();

    for _ in 0..PIN_MAX_ATTEMPTS - 1 {
        assert!(matches!(
            s.unlock_pin(&id, b"0000"),
            Err(VaultError::Authentication)
        ));
    }
    assert!(matches!(
        s.unlock_pin(&id, b"0000"),
        Err(VaultError::PinDisabled)
    ));
    assert_eq!(s.status(&id), (false, false));
    assert!(
        s.unlock_pin(&id, b"2468").is_err(),
        "disabled PIN stays disabled"
    );

    // Ephemeral: works now, gone after "restart".
    s.set_pin(&id, b"1357", &key, false).unwrap();
    assert!(s.unlock_pin(&id, b"1357").is_ok());
    let mut restarted = store(&dir.0);
    assert!(restarted.unlock_pin(&id, b"1357").is_err());

    // Hello records round-trip with a deterministic signature.
    let challenge = LocalUnlockStore::new_hello_challenge().unwrap();
    let signature = vec![0x42u8; 256];
    s.enable_hello(&id, &challenge, &signature, &key).unwrap();
    assert_eq!(s.hello_challenge(&id).unwrap(), Some(challenge));
    assert!(s.unlock_hello(&id, &signature).is_ok());
    assert!(matches!(
        s.unlock_hello(&id, &[0x43u8; 256]),
        Err(VaultError::Authentication)
    ));
}

/// Key name → (auth value, sealed secret).
type FakeTpmKeys = std::collections::HashMap<String, (Vec<u8>, Vec<u8>)>;

/// A stand-in TPM: keeps (auth, secret) per key name, counts wrong values, and can be put into
/// lockout or made unavailable.
#[derive(Default)]
struct FakeTpm {
    keys: std::sync::Mutex<FakeTpmKeys>,
    wrong: std::sync::atomic::AtomicU32,
    locked: std::sync::atomic::AtomicBool,
    unavailable: std::sync::atomic::AtomicBool,
}

/// Lets tests keep a handle on the fake while the store owns a box of it.
struct SharedTpm(std::sync::Arc<FakeTpm>);

impl PinGuard for SharedTpm {
    fn seal(
        &self,
        name: &str,
        auth: &[u8; 32],
        secret: &[u8; 32],
    ) -> std::result::Result<Vec<u8>, GuardError> {
        use std::sync::atomic::Ordering;
        if self.0.unavailable.load(Ordering::SeqCst) {
            return Err(GuardError::Unavailable);
        }
        let mut keys = self.0.keys.lock().unwrap();
        assert!(!keys.contains_key(name), "key names are unique");
        keys.insert(name.to_owned(), (auth.to_vec(), secret.to_vec()));
        // The "sealed blob" is opaque to the store; make it useless on its own.
        Ok(b"sealed".to_vec())
    }

    fn unseal(
        &self,
        name: &str,
        auth: &[u8; 32],
        sealed: &[u8],
    ) -> std::result::Result<Zeroizing<Vec<u8>>, GuardError> {
        use std::sync::atomic::Ordering;
        assert_eq!(sealed, b"sealed");
        if self.0.locked.load(Ordering::SeqCst) {
            return Err(GuardError::LockedOut);
        }
        let keys = self.0.keys.lock().unwrap();
        let (good, secret) = keys.get(name).ok_or(GuardError::KeyMissing)?;
        if good.as_slice() != auth {
            self.0.wrong.fetch_add(1, Ordering::SeqCst);
            return Err(GuardError::WrongPin);
        }
        Ok(Zeroizing::new(secret.clone()))
    }

    fn delete(&self, name: &str) {
        self.0.keys.lock().unwrap().remove(name);
    }
}

fn guarded_store(dir: &Path, tpm: &std::sync::Arc<FakeTpm>) -> LocalUnlockStore {
    store(dir).with_pin_guard(Box::new(SharedTpm(std::sync::Arc::clone(tpm))))
}

#[test]
fn pin_secret_lives_in_the_guard() {
    use std::sync::atomic::Ordering;
    let dir = TempDir::new("pin-guard");
    let (v, _, path) = create(&dir, "P");
    let id = v.id().to_owned();
    let key = v.vault_key().unwrap().duplicate();
    let tpm = std::sync::Arc::new(FakeTpm::default());

    let mut s = guarded_store(&dir.0, &tpm);
    s.set_pin(&id, b"2468", &key, true).unwrap();
    assert_eq!(s.pin_storage(&id), PinStorage::Guarded);
    assert_eq!(tpm.keys.lock().unwrap().len(), 1);
    let record = std::fs::read(dir.0.join("unlock").join(format!("{id}.unlock"))).unwrap();

    // Restart: the guard checks the PIN; the right one opens the vault.
    let mut s = guarded_store(&dir.0, &tpm);
    let vk = s.unlock_pin(&id, b"2468").unwrap();
    LocalVault::open(&path, None)
        .unwrap()
        .unlock_with_key(vk)
        .unwrap();

    // Without the guard's secret the saved record is useless, even with the right PIN: an
    // offline attacker can't test guesses against it.
    let mut no_tpm = store(&dir.0);
    assert!(no_tpm.unlock_pin(&id, b"2468").is_err());

    // Wrong PINs are counted by the guard, and the app's own limit still applies.
    for _ in 0..PIN_MAX_ATTEMPTS - 1 {
        assert!(matches!(
            s.unlock_pin(&id, b"0000"),
            Err(VaultError::Authentication)
        ));
    }
    assert_eq!(tpm.wrong.load(Ordering::SeqCst), PIN_MAX_ATTEMPTS - 1);
    assert!(matches!(
        s.unlock_pin(&id, b"0000"),
        Err(VaultError::PinDisabled)
    ));
    assert!(
        tpm.keys.lock().unwrap().is_empty(),
        "the TPM key goes with the record"
    );
    assert_eq!(s.pin_storage(&id), PinStorage::None);

    // Restoring the old record (to reset the attempt counter) gives nothing back: its guard
    // key is gone, so the record is dropped.
    std::fs::write(dir.0.join("unlock").join(format!("{id}.unlock")), &record).unwrap();
    let err = s.unlock_pin(&id, b"2468").unwrap_err();
    assert!(
        matches!(err, VaultError::Invalid(ref m) if m.contains("TPM")),
        "{err}"
    );
    assert_eq!(s.pin_storage(&id), PinStorage::None);

    // Lockout: refused without counting an attempt or dropping the PIN.
    s.set_pin(&id, b"1111", &key, true).unwrap();
    tpm.locked.store(true, Ordering::SeqCst);
    for _ in 0..PIN_MAX_ATTEMPTS + 1 {
        assert!(matches!(
            s.unlock_pin(&id, b"1111"),
            Err(VaultError::Invalid(_))
        ));
    }
    tpm.locked.store(false, Ordering::SeqCst);
    assert!(s.unlock_pin(&id, b"1111").is_ok());

    // Replacing and turning off the PIN delete its TPM keys.
    s.set_pin(&id, b"2222", &key, true).unwrap();
    assert_eq!(tpm.keys.lock().unwrap().len(), 1);
    s.disable_pin(&id).unwrap();
    assert!(tpm.keys.lock().unwrap().is_empty());

    // Memory-only PINs don't use the guard.
    s.set_pin(&id, b"3333", &key, false).unwrap();
    assert_eq!(s.pin_storage(&id), PinStorage::Memory);
    assert!(tpm.keys.lock().unwrap().is_empty());
}

#[test]
fn software_pins_move_into_the_guard() {
    use std::sync::atomic::Ordering;
    let dir = TempDir::new("pin-upgrade");
    let (v, _, path) = create(&dir, "P");
    let id = v.id().to_owned();
    let key = v.vault_key().unwrap().duplicate();

    // A PIN saved before the guard existed (or on a PC without a TPM).
    store(&dir.0).set_pin(&id, b"2468", &key, true).unwrap();
    assert_eq!(store(&dir.0).pin_storage(&id), PinStorage::Software);

    // No usable TPM: a new saved PIN is refused (a short PIN could be guessed from the file),
    // a memory-only one works.
    let tpm = std::sync::Arc::new(FakeTpm::default());
    tpm.unavailable.store(true, Ordering::SeqCst);
    let mut other = guarded_store(&dir.0, &tpm);
    assert!(matches!(
        other.set_pin("other-vault", b"1357", &key, true),
        Err(VaultError::Invalid(_))
    ));
    other.set_pin("other-vault", b"1357", &key, false).unwrap();
    assert_eq!(other.pin_storage("other-vault"), PinStorage::Memory);
    // The old record still opens, once: then it lives in memory only, and leaves the disk.
    let mut s = guarded_store(&dir.0, &tpm);
    assert!(s.unlock_pin(&id, b"2468").is_ok());
    assert_eq!(s.pin_storage(&id), PinStorage::Memory);
    assert!(s.unlock_pin(&id, b"2468").is_ok());
    assert_eq!(store(&dir.0).pin_storage(&id), PinStorage::None);

    // Saved again in software (as before the guard existed).
    store(&dir.0).set_pin(&id, b"2468", &key, true).unwrap();

    // With a TPM, the next successful unlock moves it in.
    tpm.unavailable.store(false, Ordering::SeqCst);
    let mut s = guarded_store(&dir.0, &tpm);
    assert!(matches!(
        s.unlock_pin(&id, b"9999"),
        Err(VaultError::Authentication)
    ));
    assert_eq!(
        s.pin_storage(&id),
        PinStorage::Software,
        "a wrong PIN changes nothing"
    );
    let vk = s.unlock_pin(&id, b"2468").unwrap();
    LocalVault::open(&path, None)
        .unwrap()
        .unlock_with_key(vk)
        .unwrap();
    assert_eq!(s.pin_storage(&id), PinStorage::Guarded);
    let vk = guarded_store(&dir.0, &tpm)
        .unlock_pin(&id, b"2468")
        .unwrap();
    LocalVault::open(&path, None)
        .unwrap()
        .unlock_with_key(vk)
        .unwrap();

    // Forgetting the vault removes its TPM key.
    s.forget(&id).unwrap();
    assert!(tpm.keys.lock().unwrap().is_empty());
}

/// A stand-in YubiKey: SHA-256 of a secret and the challenge (the core only needs a stable
/// answer per challenge).
fn fake_key(secret: &'static [u8]) -> impl FnMut(&HardwareChallenge) -> Result<Zeroizing<Vec<u8>>> {
    move |ch: &HardwareChallenge| {
        Ok(Zeroizing::new(
            passw0rd_crypto::sha256(&[secret, ch.challenge.as_slice()].concat()).to_vec(),
        ))
    }
}

fn challenge() -> HardwareChallenge {
    HardwareChallenge {
        kind: HARDWARE_YUBIKEY,
        challenge: passw0rd_crypto::random_array::<32>().unwrap().to_vec(),
        yubikey_serial: 1234,
        yubikey_slot: 2,
        ..HardwareChallenge::default()
    }
}

#[test]
fn hardware_slots_require_the_key_and_survive_a_password_change() {
    let dir = TempDir::new("hardware");
    let (mut v, rk, path) = create(&dir, "HW");
    let ch = challenge();
    let mut key = fake_key(b"yubikey secret");
    let response = key(&ch).unwrap();
    // A wrong password is refused before anything changes.
    assert!(matches!(
        v.add_hardware_slot(b"wrong", ch.clone(), &response, true),
        Err(VaultError::Authentication)
    ));
    v.add_hardware_slot(b"correct horse", ch, &response, true)
        .unwrap();
    assert!(v.requires_hardware());
    drop(v);

    let mut v = LocalVault::open(&path, None).unwrap();
    assert_eq!(v.hardware_slots().len(), 1);
    assert!(v.unlock_password(b"correct horse").is_err());
    assert!(
        v.unlock_password_with(b"correct horse", &mut fake_key(b"another key"))
            .is_err()
    );
    v.unlock_password_with(b"correct horse", &mut fake_key(b"yubikey secret"))
        .unwrap();
    // Re-prompt works without the key (the session remembers a check of the password).
    v.verify_password(b"correct horse").unwrap();
    assert!(v.verify_password(b"nope").is_err());

    // A new password re-wraps the hardware slot, and replaces the recovery key.
    let change = v
        .change_password_with(
            b"new password!",
            Some(FAST),
            &mut fake_key(b"yubikey secret"),
        )
        .unwrap();
    assert_eq!(change.hardware_removed, 0);
    let old_rk = rk;
    let rk = change.recovery_key.unwrap();
    assert_ne!(*rk, *old_rk);
    v.lock();
    assert!(
        v.unlock_password_with(b"correct horse", &mut fake_key(b"yubikey secret"))
            .is_err()
    );
    v.unlock_password_with(b"new password!", &mut fake_key(b"yubikey secret"))
        .unwrap();

    // The new recovery key opens it without the hardware key; the old one no longer does.
    v.lock();
    assert!(v.unlock_recovery(&old_rk).is_err());
    v.unlock_recovery(&rk).unwrap();
    // Unlocked via recovery key on a hardware-required vault: password check is unavailable,
    // while recovery-key verification succeeds.
    assert!(v.has_recovery_key());
    assert!(!v.can_verify_password());
    v.verify_recovery_key(&rk).unwrap();
    assert!(matches!(
        v.verify_recovery_key(&old_rk),
        Err(VaultError::Authentication)
    ));
    assert!(matches!(
        v.verify_recovery_key("not-a-recovery-key"),
        Err(VaultError::Invalid(_))
    ));

    // Removing the last hardware slot brings back the plain password slot.
    v.unlock_password_with(b"new password!", &mut fake_key(b"yubikey secret"))
        .unwrap();
    v.remove_hardware_slot(b"new password!", 0).unwrap();
    assert!(!v.requires_hardware());
    v.lock();
    v.unlock_password(b"new password!").unwrap();
}

/// "Open only on this PC": the password opens the file only with the TPM's secret; another PC (a
/// TPM without the key) needs the recovery key; a password change keeps the binding with a new
/// TPM key; turning it off brings the plain password slot back and deletes the key.
#[test]
fn device_bound_vault_opens_only_with_this_tpm() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    let dir = TempDir::new("device");
    let (mut v, rk, path) = create(&dir, "Bound");
    let tpm = Arc::new(FakeTpm::default());
    v.set_device_guard(Arc::new(SharedTpm(Arc::clone(&tpm))));

    // Without a guard there's nothing to bind to.
    let mut unguarded = LocalVault::open(&path, None).unwrap();
    unguarded.unlock_password(b"correct horse").unwrap();
    assert!(unguarded.bind_to_device(b"correct horse").is_err());
    drop(unguarded);

    assert!(matches!(
        v.bind_to_device(b"wrong"),
        Err(VaultError::Authentication)
    ));
    v.bind_to_device(b"correct horse").unwrap();
    assert!(v.is_device_bound());
    assert_eq!(tpm.keys.lock().unwrap().len(), 1);

    // This PC: the password opens it; a wrong one is counted by the TPM.
    v.lock();
    assert!(matches!(
        v.unlock_password(b"wrong"),
        Err(VaultError::Authentication)
    ));
    assert_eq!(tpm.wrong.load(Ordering::SeqCst), 1);
    v.unlock_password(b"correct horse").unwrap();
    v.verify_password(b"correct horse").unwrap();

    // Another PC (its TPM lacks the key) or no TPM: only the recovery key opens it.
    for other in [Some(Arc::new(FakeTpm::default())), None] {
        let mut elsewhere = LocalVault::open(&path, None).unwrap();
        if let Some(t) = other {
            elsewhere.set_device_guard(Arc::new(SharedTpm(t)));
        }
        match elsewhere.unlock_password(b"correct horse") {
            Err(VaultError::Invalid(m)) => assert!(m.contains("recovery key"), "{m}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        elsewhere.unlock_recovery(&rk).unwrap();
    }

    // A TPM in lockout says so.
    tpm.locked.store(true, Ordering::SeqCst);
    let mut locked = LocalVault::open(&path, None).unwrap();
    locked.set_device_guard(Arc::new(SharedTpm(Arc::clone(&tpm))));
    match locked.unlock_password(b"correct horse") {
        Err(VaultError::Invalid(m)) => assert!(m.contains("try again later"), "{m}"),
        other => panic!("expected lockout, got {other:?}"),
    }
    tpm.locked.store(false, Ordering::SeqCst);

    // A new password keeps the binding, with a new TPM key replacing the old one.
    let old_key: Vec<String> = tpm.keys.lock().unwrap().keys().cloned().collect();
    v.change_password(b"correct horse battery", None).unwrap();
    assert!(v.is_device_bound());
    let new_key: Vec<String> = tpm.keys.lock().unwrap().keys().cloned().collect();
    assert_eq!(new_key.len(), 1);
    assert_ne!(new_key, old_key);
    v.lock();
    assert!(v.unlock_password(b"correct horse").is_err());
    v.unlock_password(b"correct horse battery").unwrap();

    // Turned off: the password alone opens the file anywhere again, and the key is gone.
    v.unbind_from_device(b"correct horse battery").unwrap();
    assert!(!v.is_device_bound());
    assert!(tpm.keys.lock().unwrap().is_empty());
    let mut anywhere = LocalVault::open(&path, None).unwrap();
    anywhere.unlock_password(b"correct horse battery").unwrap();
}

#[test]
fn new_header_and_next_generation_produce_fresh_random_salts() {
    let mut h1 =
        passw0rd_vault::format::new_header(passw0rd_crypto::uuid_v4().unwrap(), FAST).unwrap();
    let h2 = passw0rd_vault::format::new_header(passw0rd_crypto::uuid_v4().unwrap(), FAST).unwrap();

    let (_, kdf_salt_1) = h1.argon2().unwrap();
    let (_, kdf_salt_2) = h2.argon2().unwrap();
    assert_eq!(kdf_salt_1.len(), 32);
    assert_ne!(kdf_salt_1, kdf_salt_2);
    assert_eq!(h1.body_salt.len(), 32);
    assert!(h1.body_salt.iter().any(|&b| b != 0));
    assert_ne!(h1.body_salt, h2.body_salt);

    let initial_body_salt = h1.body_salt.clone();
    passw0rd_vault::format::next_generation(&mut h1, 0).unwrap();
    assert_eq!(h1.body_salt.len(), 32);
    assert!(h1.body_salt.iter().any(|&b| b != 0));
    assert_ne!(h1.body_salt, initial_body_salt);
    assert_eq!(h1.generation, 1);

    let rotated_body_salt = h1.body_salt.clone();
    h1.body_salt.clear();
    passw0rd_vault::format::next_generation(&mut h1, 1).unwrap();
    assert_eq!(h1.body_salt.len(), 32);
    assert!(h1.body_salt.iter().any(|&b| b != 0));
    assert_ne!(h1.body_salt, rotated_body_salt);
    assert_eq!(h1.generation, 2);
}

/// Stand-in DPAPI protector: rejects records sealed by another user/device or damaged on disk
/// with `VaultError::Corrupt("device record")`, matching `passw0rd_ffi::vaults::Dpapi`.
struct TaggedProtector(&'static [u8]);

impl DeviceProtector for TaggedProtector {
    fn protect(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.0.len() + data.len());
        out.extend_from_slice(self.0);
        out.extend_from_slice(data);
        Ok(out)
    }

    fn unprotect(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let rest = data
            .strip_prefix(self.0)
            .ok_or(VaultError::Corrupt("device record"))?;
        Ok(Zeroizing::new(rest.to_vec()))
    }
}

#[test]
fn corrupt_device_record_recovers_on_enable_and_disable() {
    let dir = TempDir::new("corrupt-unlock");
    let (v, _, path) = create(&dir, "C");
    let id = v.id().to_owned();
    let key = v.vault_key().unwrap().duplicate();
    let unlock_dir = dir.0.join("unlock");
    let record_path = unlock_dir.join(format!("{id}.unlock"));

    let tpm = std::sync::Arc::new(FakeTpm::default());
    let new_store = || {
        LocalUnlockStore::new(unlock_dir.clone(), Box::new(TaggedProtector(b"DPAPI-v1:")))
            .with_pin_guard(Box::new(SharedTpm(std::sync::Arc::clone(&tpm))))
    };

    let write_corrupt = |bytes: &[u8]| {
        std::fs::create_dir_all(&unlock_dir).unwrap();
        std::fs::write(&record_path, bytes).unwrap();
    };

    // Unreadable DPAPI blob (e.g. another Windows user/device or truncated write) and corrupt
    // protobuf payload both report disabled on status queries, fail strict reads, and recover
    // cleanly when enabling or disabling any unlock method.
    for bad in [
        b"other-device-dpapi-blob".as_slice(),
        b"DPAPI-v1:\xff\xff\xff\xff".as_slice(),
    ] {
        let mut s = new_store();
        write_corrupt(bad);
        assert_eq!(s.status(&id), (false, false));
        assert_eq!(s.pin_storage(&id), PinStorage::None);
        assert!(!s.hardware_enabled(&id));
        assert!(matches!(
            s.hello_challenge(&id),
            Err(VaultError::Corrupt(_))
        ));
        assert!(matches!(
            s.unlock_hello(&id, &[0x42u8; 256]),
            Err(VaultError::Corrupt(_))
        ));
        assert!(matches!(
            s.unlock_pin(&id, b"2468"),
            Err(VaultError::Corrupt(_))
        ));
        assert!(matches!(
            s.hardware_challenge(&id),
            Err(VaultError::Corrupt(_))
        ));
        assert!(matches!(
            s.unlock_hardware(&id, &[0x11u8; 32]),
            Err(VaultError::Corrupt(_))
        ));

        // Enabling Windows Hello replaces the unreadable file.
        let hello_ch = LocalUnlockStore::new_hello_challenge().unwrap();
        let sig = vec![0x42u8; 256];
        s.enable_hello(&id, &hello_ch, &sig, &key).unwrap();
        assert_eq!(s.status(&id), (false, true));
        let vk = s.unlock_hello(&id, &sig).unwrap();
        LocalVault::open(&path, None)
            .unwrap()
            .unlock_with_key(vk)
            .unwrap();

        // Setting a persistent PIN replaces an unreadable file.
        write_corrupt(bad);
        s.set_pin(&id, b"2468", &key, true).unwrap();
        assert_eq!(s.status(&id), (true, false));
        assert_eq!(s.pin_storage(&id), PinStorage::Guarded);
        let vk = s.unlock_pin(&id, b"2468").unwrap();
        LocalVault::open(&path, None)
            .unwrap()
            .unlock_with_key(vk)
            .unwrap();
        s.disable_pin(&id).unwrap();
        assert!(tpm.keys.lock().unwrap().is_empty());

        // Setting an ephemeral PIN removes the unreadable file from disk.
        write_corrupt(bad);
        s.set_pin(&id, b"1357", &key, false).unwrap();
        assert!(!record_path.exists());
        assert_eq!(s.pin_storage(&id), PinStorage::Memory);
        assert!(s.unlock_pin(&id, b"1357").is_ok());
        s.disable_pin(&id).unwrap();

        // Enabling hardware unlock replaces an unreadable file.
        write_corrupt(bad);
        let hw_ch = challenge();
        let resp = fake_key(b"hw-secret")(&hw_ch).unwrap();
        s.enable_hardware(&id, hw_ch, &resp, &key).unwrap();
        assert!(s.hardware_enabled(&id));
        let vk = s.unlock_hardware(&id, &resp).unwrap();
        LocalVault::open(&path, None)
            .unwrap()
            .unlock_with_key(vk)
            .unwrap();

        // Disabling any method removes an unreadable file cleanly.
        write_corrupt(bad);
        s.disable_hello(&id).unwrap();
        assert!(!record_path.exists());

        write_corrupt(bad);
        s.disable_pin(&id).unwrap();
        assert!(!record_path.exists());

        write_corrupt(bad);
        s.disable_hardware(&id).unwrap();
        assert!(!record_path.exists());
    }

    // Genuine I/O errors (path is a directory, not a file) still propagate and do not leak TPM keys.
    let mut s = new_store();
    std::fs::create_dir_all(&record_path).unwrap();
    assert!(matches!(
        s.set_pin(&id, b"2468", &key, true),
        Err(VaultError::Io(_))
    ));
    assert!(
        tpm.keys.lock().unwrap().is_empty(),
        "I/O failure must not leak a TPM key"
    );
    let hello_ch = LocalUnlockStore::new_hello_challenge().unwrap();
    assert!(matches!(
        s.enable_hello(&id, &hello_ch, &[0x42u8; 256], &key),
        Err(VaultError::Io(_))
    ));
    assert!(matches!(s.disable_hello(&id), Err(VaultError::Io(_))));
}

#[test]
fn unsafe_vault_ids_cannot_escape_unlock_directory() {
    let dir = TempDir::new("unsafe-id");
    let (v, _, _) = create(&dir, "U");
    let key = v.vault_key().unwrap().duplicate();
    let unlock_dir = dir.0.join("unlock");
    std::fs::create_dir_all(&unlock_dir).unwrap();
    let victim = dir.0.join("victim.unlock");
    std::fs::write(&victim, b"unreadable-outside-file").unwrap();

    let mut s = LocalUnlockStore::new(unlock_dir, Box::new(TaggedProtector(b"DPAPI-v1:")));
    let abs_victim = dir.0.join("victim").display().to_string();
    let hello_ch = LocalUnlockStore::new_hello_challenge().unwrap();

    for bad_id in [
        "../victim",
        "..\\victim",
        abs_victim.as_str(),
        "",
        "a/b",
        "a.b",
    ] {
        assert!(matches!(
            s.disable_hello(bad_id),
            Err(VaultError::Invalid(_))
        ));
        assert!(matches!(s.disable_pin(bad_id), Err(VaultError::Invalid(_))));
        assert!(matches!(
            s.disable_hardware(bad_id),
            Err(VaultError::Invalid(_))
        ));
        assert!(matches!(s.forget(bad_id), Err(VaultError::Invalid(_))));
        assert!(matches!(
            s.enable_hello(bad_id, &hello_ch, &[0x42u8; 256], &key),
            Err(VaultError::Invalid(_))
        ));
        assert!(matches!(
            s.set_pin(bad_id, b"2468", &key, true),
            Err(VaultError::Invalid(_))
        ));
        assert!(matches!(
            s.hello_challenge(bad_id),
            Err(VaultError::Invalid(_))
        ));
        assert!(matches!(
            s.hardware_challenge(bad_id),
            Err(VaultError::Invalid(_))
        ));
        assert!(
            victim.exists(),
            "unsafe vault id {bad_id:?} must not delete outside files"
        );
    }
}

/// Wire-compatible mirrors of `local_unlock`'s internal protobuf types for testing partial record
/// corruption on disk without exposing internal types from the library.
#[derive(Clone, PartialEq, prost::Message)]
struct TestWrappedKey {
    #[prost(bytes = "vec", tag = "1")]
    nonce: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    wrapped: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TestPinRecord {
    #[prost(bytes = "vec", tag = "1")]
    salt: Vec<u8>,
    #[prost(uint32, tag = "2")]
    memory_kib: u32,
    #[prost(uint32, tag = "3")]
    iterations: u32,
    #[prost(uint32, tag = "4")]
    parallelism: u32,
    #[prost(message, optional, tag = "5")]
    key: Option<TestWrappedKey>,
    #[prost(uint32, tag = "6")]
    failed_attempts: u32,
    #[prost(string, tag = "7")]
    guard_key: String,
    #[prost(bytes = "vec", tag = "8")]
    guard_sealed: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TestHelloRecord {
    #[prost(bytes = "vec", tag = "1")]
    challenge: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    key: Option<TestWrappedKey>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TestHardwareRecord {
    #[prost(message, optional, tag = "1")]
    challenge: Option<HardwareChallenge>,
    #[prost(message, optional, tag = "2")]
    key: Option<TestWrappedKey>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TestDeviceRecord {
    #[prost(string, tag = "1")]
    vault_id: String,
    #[prost(message, optional, tag = "2")]
    pin: Option<TestPinRecord>,
    #[prost(message, optional, tag = "3")]
    hello: Option<TestHelloRecord>,
    #[prost(message, optional, tag = "4")]
    hardware: Option<TestHardwareRecord>,
}

fn read_device_record(path: &Path) -> TestDeviceRecord {
    use prost::Message;
    let sealed = std::fs::read(path).unwrap();
    let plain = XorProtector.unprotect(&sealed).unwrap();
    TestDeviceRecord::decode(plain.as_slice()).unwrap()
}

fn write_device_record(path: &Path, rec: &TestDeviceRecord) {
    use prost::Message;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).unwrap();
    }
    let sealed = XorProtector.protect(&rec.encode_to_vec()).unwrap();
    std::fs::write(path, sealed).unwrap();
}

#[test]
fn method_specific_corruption_resets_only_that_method() {
    let dir = TempDir::new("partial-corrupt");
    let (v, _, _) = create(&dir, "P");
    let id = v.id().to_owned();
    let key = v.vault_key().unwrap().duplicate();
    let record_path = dir.0.join("unlock").join(format!("{id}.unlock"));
    let tpm = std::sync::Arc::new(FakeTpm::default());
    let mut s = guarded_store(&dir.0, &tpm);
    let hello_ch = LocalUnlockStore::new_hello_challenge().unwrap();
    let hello_sig = vec![0x42u8; 256];

    // Valid Hello + malformed hardware (unsupported kind) -> disabling hardware preserves Hello.
    s.enable_hello(&id, &hello_ch, &hello_sig, &key).unwrap();
    let mut rec = read_device_record(&record_path);
    rec.hardware = Some(TestHardwareRecord {
        challenge: Some(HardwareChallenge {
            kind: 99,
            challenge: vec![1u8; 32],
            ..HardwareChallenge::default()
        }),
        key: Some(TestWrappedKey {
            nonce: vec![0u8; 12],
            wrapped: vec![0u8; 48],
        }),
    });
    write_device_record(&record_path, &rec);
    assert!(!s.hardware_enabled(&id));
    assert!(matches!(
        s.hardware_challenge(&id),
        Err(VaultError::Corrupt("hardware key record"))
    ));
    s.disable_hardware(&id).unwrap();
    assert_eq!(s.status(&id), (false, true));
    assert!(s.unlock_hello(&id, &hello_sig).is_ok());

    // Valid Hello + malformed PIN with TPM guard key -> disabling PIN deletes the guard key and
    // preserves Hello.
    tpm.keys.lock().unwrap().insert(
        "Passw0rd PIN deadbeef".into(),
        (vec![0u8; 32], vec![0u8; 32]),
    );
    let mut rec = read_device_record(&record_path);
    rec.pin = Some(TestPinRecord {
        salt: vec![1u8; 16],
        memory_kib: 0, // invalid KDF params
        iterations: 0,
        parallelism: 0,
        key: Some(TestWrappedKey {
            nonce: vec![0u8; 12],
            wrapped: vec![0u8; 48],
        }),
        failed_attempts: 0,
        guard_key: "Passw0rd PIN deadbeef".into(),
        guard_sealed: b"sealed".to_vec(),
    });
    write_device_record(&record_path, &rec);
    assert!(matches!(
        s.unlock_pin(&id, b"1234"),
        Err(VaultError::Corrupt("PIN record"))
    ));
    s.disable_pin(&id).unwrap();
    assert!(
        !tpm.keys
            .lock()
            .unwrap()
            .contains_key("Passw0rd PIN deadbeef"),
        "disabling corrupt PIN must delete its TPM guard key"
    );
    assert_eq!(s.status(&id), (false, true));
    assert!(s.unlock_hello(&id, &hello_sig).is_ok());

    // Valid PIN + malformed Hello (short challenge) -> disabling Hello preserves PIN.
    s.set_pin(&id, b"2468", &key, true).unwrap();
    let mut rec = read_device_record(&record_path);
    rec.hello = Some(TestHelloRecord {
        challenge: vec![0u8; 4],
        key: Some(TestWrappedKey {
            nonce: vec![0u8; 12],
            wrapped: vec![0u8; 48],
        }),
    });
    write_device_record(&record_path, &rec);
    assert_eq!(s.status(&id), (true, false));
    assert!(matches!(
        s.hello_challenge(&id),
        Err(VaultError::Corrupt("unlock record"))
    ));
    s.disable_hello(&id).unwrap();
    assert_eq!(s.status(&id), (true, false));
    assert!(s.unlock_pin(&id, b"2468").is_ok());
}

#[test]
fn malformed_hardware_variants_are_rejected_as_corrupt() {
    let dir = TempDir::new("bad-hw");
    let id = "vault-hw";
    let record_path = dir.0.join("unlock").join(format!("{id}.unlock"));
    let s = store(&dir.0);
    let valid_key = Some(TestWrappedKey {
        nonce: vec![0u8; 12],
        wrapped: vec![0u8; 48],
    });
    let cases = [
        TestHardwareRecord {
            challenge: None,
            key: valid_key.clone(),
        },
        TestHardwareRecord {
            challenge: Some(HardwareChallenge {
                kind: HARDWARE_YUBIKEY,
                challenge: vec![1u8; 32],
                yubikey_slot: 1,
                ..HardwareChallenge::default()
            }),
            key: None,
        },
        TestHardwareRecord {
            challenge: Some(HardwareChallenge {
                kind: 42,
                challenge: vec![1u8; 32],
                ..HardwareChallenge::default()
            }),
            key: valid_key.clone(),
        },
        TestHardwareRecord {
            challenge: Some(HardwareChallenge {
                kind: HARDWARE_YUBIKEY,
                challenge: vec![1u8; 32],
                yubikey_slot: 0,
                ..HardwareChallenge::default()
            }),
            key: valid_key.clone(),
        },
        TestHardwareRecord {
            challenge: Some(HardwareChallenge {
                kind: HARDWARE_FIDO2,
                challenge: vec![1u8; 32],
                credential_id: Vec::new(),
                ..HardwareChallenge::default()
            }),
            key: valid_key.clone(),
        },
        TestHardwareRecord {
            challenge: Some(HardwareChallenge {
                kind: HARDWARE_FIDO2,
                challenge: vec![1u8; 16],
                credential_id: vec![2u8; 16],
                ..HardwareChallenge::default()
            }),
            key: valid_key,
        },
    ];

    for hw in cases {
        write_device_record(
            &record_path,
            &TestDeviceRecord {
                vault_id: id.to_owned(),
                hardware: Some(hw),
                ..TestDeviceRecord::default()
            },
        );
        assert!(!s.hardware_enabled(id));
        assert!(matches!(
            s.hardware_challenge(id),
            Err(VaultError::Corrupt("hardware key record"))
        ));
    }
}
