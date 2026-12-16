//! A KeePass database through the C ABI: create with a key file, lock, reopen, unlock, edit,
//! PIN, and the errors for what KeePass databases do not have.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{TempDir, call, expect_error, init, typed};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::set_kdbx_encryption_request::Change;
use passw0rd_proto::v1::{
    BenchmarkKdbxKdfRequest, ChangeVaultPasswordRequest, CloseVaultRequest,
    CreateLocalVaultRequest, DeleteItemRequest, ErrorCode, FieldKind, FieldRef,
    GenerateKeyFileRequest, GetItemRequest, GetKdbxEncryptionRequest, HealthIssueKind,
    HealthReportRequest, Item, KdbxCipher, KdbxEncryption, KdbxKdf, ListItemsRequest,
    ListReferencesRequest, LockVaultRequest, Login, OpenLocalVaultRequest,
    RegenerateRecoveryKeyRequest, RevealFieldRequest, SaveItemRequest, SecureInputRef,
    SetKdbxEncryptionRequest, SetPinRequest, UnlockVaultRequest, VaultFormat, VaultKind,
    unlock_vault_request,
};

fn input(text: &str) -> Option<SecureInputRef> {
    Some(SecureInputRef { id: typed(text) })
}

fn unlock_with(vault_id: &str, password: &str, key_file: &str) -> Op {
    Op::UnlockVault(UnlockVaultRequest {
        vault_id: vault_id.into(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: typed(password),
        })),
        key_file_path: key_file.into(),
        ..Default::default()
    })
}

#[test]
fn keepass_database_over_the_abi() {
    let dir = TempDir::new("kdbx-flow");
    init(&dir.0.join("data"));
    let path = dir.0.join("Team.kdbx");
    let key_path = dir.0.join("Team.keyx");
    let key_file = key_path.display().to_string();

    assert!(matches!(
        call(Op::GenerateKeyFile(GenerateKeyFileRequest {
            path: key_file.clone(),
        })),
        R::Ok(_)
    ));
    // Never overwrites.
    assert_eq!(
        expect_error(Op::GenerateKeyFile(GenerateKeyFileRequest {
            path: key_file.clone(),
        })),
        ErrorCode::AlreadyExists
    );

    let R::CreatedVault(created) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: path.display().to_string(),
        name: "Team".into(),
        password: input("kdbx password"),
        format: VaultFormat::Kdbx as i32,
        key_file_path: key_file.clone(),
        kdbx_decryption_time_ms: 200,
        ..Default::default()
    })) else {
        panic!()
    };
    let vault = created.vault.unwrap();
    assert_eq!(vault.kind, VaultKind::Kdbx as i32);
    assert!(created.recovery_key.is_empty());
    assert!(
        vault.format.starts_with("KeePass KDBX 4"),
        "{}",
        vault.format
    );
    let id = vault.id.clone();

    let R::ItemSaved(_) = call(Op::SaveItem(SaveItemRequest {
        vault_id: id.clone(),
        item: Some(Item {
            name: "Router".into(),
            data: Some(Data::Login(Login {
                username: "admin".into(),
                password: "r0uter!".into(),
                ..Login::default()
            })),
            ..Item::default()
        }),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(
        expect_error(Op::RegenerateRecoveryKey(RegenerateRecoveryKeyRequest {
            vault_id: id.clone(),
            hwnd: 0,
        })),
        ErrorCode::Unsupported
    );

    // Close and reopen: detected as KeePass by its first bytes.
    call(Op::CloseVault(CloseVaultRequest {
        vault_id: id.clone(),
    }));
    let R::Vault(v) = call(Op::OpenLocalVault(OpenLocalVaultRequest {
        path: path.display().to_string(),
    })) else {
        panic!()
    };
    assert_eq!(v.kind, VaultKind::Kdbx as i32);
    assert!(!v.unlocked);

    // The password alone is not enough; with the key file it is.
    assert_eq!(
        expect_error(unlock_with(&id, "kdbx password", "")),
        ErrorCode::AuthenticationFailed
    );
    let R::Vault(v) = call(unlock_with(&id, "kdbx password", &key_file)) else {
        panic!()
    };
    assert!(v.unlocked);
    assert!(!v.has_recovery_key);
    assert!(v.can_verify_password);
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: id.clone(),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(list.items.len(), 1);

    // PIN keeps the composite key, so it reopens without the key file.
    call(Op::SetPin(SetPinRequest {
        vault_id: id.clone(),
        pin: input("4321"),
        persist: true,
    }));
    call(Op::LockVault(LockVaultRequest {
        vault_id: id.clone(),
    }));
    let R::Vault(v) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: id.clone(),
        method: Some(unlock_vault_request::Method::Pin(SecureInputRef {
            id: typed("4321"),
        })),
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(v.unlocked);
    assert!(!v.can_verify_password);

    // Drop the key file (keeping the password): the password alone opens it afterwards.
    assert_eq!(
        expect_error(Op::ChangeVaultPassword(ChangeVaultPasswordRequest {
            vault_id: id.clone(),
            keep_password: true,
            remove_key_file: true,
            ..Default::default()
        })),
        ErrorCode::InvalidArgument,
        "after a PIN unlock the parts of the key are unknown"
    );
    call(Op::LockVault(LockVaultRequest {
        vault_id: id.clone(),
    }));
    call(unlock_with(&id, "kdbx password", &key_file));
    let R::PasswordChanged(changed) = call(Op::ChangeVaultPassword(ChangeVaultPasswordRequest {
        vault_id: id.clone(),
        keep_password: true,
        remove_key_file: true,
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(!changed.vault.unwrap().pin_enabled);
    call(Op::LockVault(LockVaultRequest {
        vault_id: id.clone(),
    }));
    let R::Vault(v) = call(unlock_with(&id, "kdbx password", "")) else {
        panic!()
    };
    assert!(v.unlocked);

    encryption_settings(&id, &dir);
    field_references(&id);
    expiry(&id);
    recycle_bin_off(&dir);
}

/// Expired and soon-expiring entries: found by `is:expired-<days>` and listed by the health check.
fn expiry(id: &str) {
    let now = passw0rd_vault::now_ms();
    for (name, expiry) in [
        ("Expired", now - 2 * 86_400_000),
        ("Soon", now + 5 * 86_400_000),
    ] {
        call(Op::SaveItem(SaveItemRequest {
            vault_id: id.into(),
            item: Some(Item {
                name: name.into(),
                expiry_date: expiry,
                data: Some(Data::Login(Login::default())),
                ..Item::default()
            }),
            ..Default::default()
        }));
    }
    let names = |query: &str| {
        let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
            vault_id: id.into(),
            query: query.into(),
            ..Default::default()
        })) else {
            panic!()
        };
        list.items.into_iter().map(|i| i.name).collect::<Vec<_>>()
    };
    assert_eq!(names("is:expired"), ["Expired"]);
    assert_eq!(names("is:expired-7"), ["Expired", "Soon"]);

    let R::HealthReport(report) = call(Op::HealthReport(HealthReportRequest {
        vault_id: id.into(),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!((report.expired, report.expiring), (1, 1));
    let issue = |name: &str| {
        let e = report
            .entries
            .iter()
            .find(|e| e.item.as_ref().is_some_and(|i| i.name == name))
            .unwrap();
        e.issues
            .iter()
            .find(|i| i.kind != HealthIssueKind::Weak as i32)
            .map(|i| (i.kind, i.value))
            .unwrap()
    };
    assert_eq!(issue("Expired"), (HealthIssueKind::Expired as i32, 2));
    assert_eq!(issue("Soon"), (HealthIssueKind::Expiring as i32, 5));
}

/// A database whose recycle bin is turned off (in KeePass) says so, and deletes for good.
fn recycle_bin_off(dir: &TempDir) {
    let path = dir.0.join("NoBin.kdbx");
    let key = || passw0rd_kdbx::key::CompositeKey::new(Some(b"no bin"), None).unwrap();
    let mut v = passw0rd_kdbx::KdbxVault::create(&path, "NoBin", key(), None).unwrap();
    v.modify(|doc| {
        let meta = doc.extensions.get_mut("kdbx.meta").unwrap();
        let off = meta.replace(
            "<RecycleBinEnabled>True</RecycleBinEnabled>",
            "<RecycleBinEnabled>False</RecycleBinEnabled>",
        );
        assert_ne!(*meta, off);
        *meta = off;
        Ok(())
    })
    .unwrap();
    drop(v);

    let R::Vault(info) = call(Op::OpenLocalVault(OpenLocalVaultRequest {
        path: path.display().to_string(),
    })) else {
        panic!()
    };
    let R::Vault(info) = call(unlock_with(&info.id, "no bin", "")) else {
        panic!()
    };
    assert!(info.recycle_bin_disabled);
    let id = info.id;
    let R::ItemSaved(saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: id.clone(),
        item: Some(Item {
            name: "Old".into(),
            data: Some(Data::Login(Login::default())),
            ..Item::default()
        }),
        ..Default::default()
    })) else {
        panic!("not saved")
    };
    call(Op::DeleteItem(DeleteItemRequest {
        vault_id: id.clone(),
        item_id: saved.item.unwrap().id,
        permanent: false,
        ..Default::default()
    }));
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: id.clone(),
        ..Default::default()
    })) else {
        panic!()
    };
    let counts = list.counts.unwrap();
    assert_eq!((counts.all, counts.trash), (0, 0), "deleted, not trashed");
    call(Op::CloseVault(CloseVaultRequest { vault_id: id }));
}

/// `{REF:…}` and placeholders: listed, searched, shown and revealed as resolved; edited as typed.
fn field_references(id: &str) {
    let list = |query: &str| {
        let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
            vault_id: id.into(),
            query: query.into(),
            ..Default::default()
        })) else {
            panic!()
        };
        list.items
    };
    let router = list("")
        .into_iter()
        .find(|i| i.name == "Router")
        .unwrap()
        .id;
    let hex: String = router.chars().filter(|c| *c != '-').collect();
    let R::ItemSaved(saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: id.into(),
        item: Some(Item {
            name: "Guest Wi-Fi".into(),
            notes: "{TITLE} uses {REF:T@I:{REF:I@T:Router}}'s login".into(),
            data: Some(Data::Login(Login {
                username: format!("{{REF:U@I:{hex}}}"),
                password: format!("{{REF:P@I:{}}}", hex.to_uppercase()),
                ..Login::default()
            })),
            ..Item::default()
        }),
        ..Default::default()
    })) else {
        panic!()
    };
    let guest = saved.item.unwrap().id;

    let found = list("admin");
    assert_eq!(found.len(), 2, "searched by the resolved username");
    assert!(found.iter().all(|i| i.subtitle == "admin"));

    let R::ItemDetail(shown) = call(Op::GetItem(GetItemRequest {
        vault_id: id.into(),
        item_id: guest.clone(),
        include_secrets: false,
    })) else {
        panic!()
    };
    assert!(
        shown
            .secret_fields_present
            .contains(&(FieldKind::Password as i32))
    );
    let item = shown.item.unwrap();
    assert_eq!(item.notes, "Guest Wi-Fi uses Router's login");
    let Some(Data::Login(l)) = item.data else {
        panic!()
    };
    assert_eq!(l.username, "admin");
    assert!(l.password.is_empty(), "the view has no secrets");

    let reveal = |kind: FieldKind| {
        let R::RevealedField(f) = call(Op::RevealField(RevealFieldRequest {
            vault_id: id.into(),
            item_id: guest.clone(),
            field: Some(FieldRef {
                kind: kind as i32,
                index: 0,
            }),
        })) else {
            panic!()
        };
        f.value
    };
    assert_eq!(reveal(FieldKind::Password), "r0uter!");
    assert_eq!(reveal(FieldKind::Username), "admin");

    let R::ItemDetail(edit) = call(Op::GetItem(GetItemRequest {
        vault_id: id.into(),
        item_id: guest.clone(),
        include_secrets: true,
    })) else {
        panic!()
    };
    let Some(Data::Login(l)) = edit.item.unwrap().data else {
        panic!()
    };
    assert_eq!(l.username, format!("{{REF:U@I:{hex}}}"));
    assert_eq!(l.password, format!("{{REF:P@I:{}}}", hex.to_uppercase()));

    // Deleting Router for good: KeePassXC asks, and "Overwrite" puts the values in place.
    let R::ItemReferences(refs) = call(Op::ListReferences(ListReferencesRequest {
        vault_id: id.into(),
        item_id: router.clone(),
    })) else {
        panic!()
    };
    assert_eq!(refs.names, ["Guest Wi-Fi"]);
    call(Op::DeleteItem(DeleteItemRequest {
        vault_id: id.into(),
        item_id: router,
        permanent: true,
        replace_references: true,
    }));
    let R::ItemDetail(after) = call(Op::GetItem(GetItemRequest {
        vault_id: id.into(),
        item_id: guest,
        include_secrets: true,
    })) else {
        panic!()
    };
    let after = after.item.unwrap();
    // The title reference nested in a search by title is by UUID too, once resolved; KeePassXC
    // only replaces references whose text names the UUID, and so does Passw0rd.
    assert_eq!(
        after.notes,
        "{TITLE} uses {REF:T@I:{REF:I@T:Router}}'s login"
    );
    let Some(Data::Login(l)) = after.data else {
        panic!()
    };
    assert_eq!(
        (l.username.as_str(), l.password.as_str()),
        ("admin", "r0uter!")
    );
}

fn encryption(id: &str) -> KdbxEncryption {
    let R::KdbxEncryption(e) = call(Op::GetKdbxEncryption(GetKdbxEncryptionRequest {
        vault_id: id.into(),
    })) else {
        panic!()
    };
    e
}

/// KeePassXC's encryption settings: the decryption time a new database was benchmarked for,
/// parameters set by hand, the basic mode re-benchmarking, and the benchmark button.
fn encryption_settings(id: &str, dir: &TempDir) {
    let e = encryption(id);
    assert_eq!(e.decryption_time_ms, 200, "created for 200 ms");
    assert_eq!(e.kdf, KdbxKdf::Argon2id as i32);
    assert_eq!((e.memory_mib, e.parallelism), (64, 2));
    assert!(e.rounds >= 1);
    assert_eq!(e.format_version, "4.1");

    let set = |change| {
        Op::SetKdbxEncryption(SetKdbxEncryptionRequest {
            vault_id: id.into(),
            change: Some(change),
        })
    };
    // By hand: ChaCha20 and AES-KDF. The decryption time no longer applies.
    let R::KdbxEncryption(e) = call(set(Change::Settings(KdbxEncryption {
        cipher: KdbxCipher::Chacha20 as i32,
        kdf: KdbxKdf::Aes as i32,
        rounds: 150_000,
        compressed: true,
        ..Default::default()
    }))) else {
        panic!()
    };
    assert_eq!(
        (e.cipher, e.kdf),
        (KdbxCipher::Chacha20 as i32, KdbxKdf::Aes as i32)
    );
    assert_eq!((e.rounds, e.decryption_time_ms), (150_000, 0));

    // Basic mode keeps the KDF and measures its rounds.
    let R::KdbxEncryption(e) = call(set(Change::DecryptionTimeMs(150))) else {
        panic!()
    };
    assert_eq!((e.kdf, e.decryption_time_ms), (KdbxKdf::Aes as i32, 150));
    assert!(e.rounds > 1000, "{} rounds", e.rounds);
    // Still opens (with the new settings) after a lock.
    call(Op::LockVault(LockVaultRequest {
        vault_id: id.into(),
    }));
    call(unlock_with(id, "kdbx password", ""));
    assert_eq!(encryption(id).decryption_time_ms, 150);

    assert_eq!(
        expect_error(set(Change::DecryptionTimeMs(50))),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        expect_error(set(Change::Settings(KdbxEncryption {
            kdf: KdbxKdf::Argon2id as i32,
            rounds: 3,
            memory_mib: 0,
            parallelism: 2,
            ..Default::default()
        }))),
        ErrorCode::InvalidArgument
    );

    let R::KdbxKdfBenchmark(b) = call(Op::BenchmarkKdbxKdf(BenchmarkKdbxKdfRequest {
        kdf: KdbxKdf::Argon2d as i32,
        memory_mib: 16,
        parallelism: 2,
        decryption_time_ms: 100,
    })) else {
        panic!()
    };
    assert!(b.rounds >= 1);

    // Passw0rd vaults have their own settings.
    let R::CreatedVault(pw0) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: dir.0.join("Own.pw0vault").display().to_string(),
        password: input("own password"),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(
        expect_error(Op::GetKdbxEncryption(GetKdbxEncryptionRequest {
            vault_id: pw0.vault.unwrap().id,
        })),
        ErrorCode::Unsupported
    );
}
