//! Vault conversion through the C ABI (`.pw0vault` <-> `.kdbx`, options, credentials, errors).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::{TempDir, call, expect_error, init, typed};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::item_filter::Kind as FilterKind;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    AddAttachmentRequest, ArchiveItemRequest, Attachment, Card, CloseVaultRequest, ConvertOptions,
    ConvertVaultRequest, CreateLocalVaultRequest, CustomField, CustomFieldType, DeleteItemRequest,
    ErrorCode, Fido2Credential, FieldKind, FieldRef, Folder, GenerateKeyFileRequest,
    GetItemRequest, GetKdbxEncryptionRequest, Item, ItemFilter, ItemType, ListItemsRequest,
    LockVaultRequest, Login, LoginUri, OpenLocalVaultRequest, RevealFieldRequest,
    SaveFolderRequest, SaveItemRequest, SecureInputRef, SecureNote, SshKey, UnlockVaultRequest,
    UriMatch, VaultFormat, VaultKind, unlock_vault_request,
};

fn input(text: &str) -> Option<SecureInputRef> {
    Some(SecureInputRef { id: typed(text) })
}

fn sample_passkey(id: &str) -> Fido2Credential {
    Fido2Credential {
        credential_id: id.into(),
        key_type: "public-key".into(),
        key_algorithm: "ECDSA".into(),
        key_curve: "P-256".into(),
        // Minimal PKCS#8 P-256 structure accepted by the KDBX passkey mapper.
        key_value: "MBMCAQAwDgYHKoZIzj0CAQYIKoZIzj0DAQc".into(),
        rp_id: "example.com".into(),
        user_handle: "dXNlcg".into(),
        user_name: "alice".into(),
        rp_name: "Example".into(),
        discoverable: true,
        creation_date: 1_700_000_050_000,
        ..Fido2Credential::default()
    }
}

fn list_names(vault_id: &str, filter: Option<ItemFilter>) -> Vec<String> {
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: vault_id.into(),
        filter,
        ..Default::default()
    })) else {
        panic!()
    };
    let mut names: Vec<String> = list.items.into_iter().map(|i| i.name).collect();
    names.sort();
    names
}

fn list_all(vault_id: &str) -> passw0rd_proto::v1::ItemList {
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: vault_id.into(),
        filter: Some(ItemFilter {
            kind: Some(FilterKind::All(true)),
        }),
        ..Default::default()
    })) else {
        panic!()
    };
    list
}

fn item_id_by_name(vault_id: &str, name: &str, filter: Option<ItemFilter>) -> String {
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: vault_id.into(),
        filter,
        ..Default::default()
    })) else {
        panic!()
    };
    list.items
        .into_iter()
        .find(|i| i.name == name)
        .map(|i| i.id)
        .unwrap()
}

#[test]
fn convert_pw0vault_and_kdbx_roundtrip_and_options() {
    let dir = TempDir::new("convert-flow");
    init(&dir.0.join("data"));

    // 1. Create a rich .pw0vault source.
    let src_path = dir.0.join("Source.pw0vault");
    let R::CreatedVault(created) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: src_path.display().to_string(),
        name: "My Vault".into(),
        password: input("source master password"),
        format: VaultFormat::Pw0vault as i32,
        ..Default::default()
    })) else {
        panic!()
    };
    let src_id = created.vault.unwrap().id;

    let R::FolderSaved(work_folder) = call(Op::SaveFolder(SaveFolderRequest {
        vault_id: src_id.clone(),
        folder: Some(Folder {
            name: "Work/Servers".into(),
            ..Default::default()
        }),
    })) else {
        panic!()
    };
    let work_folder_id = work_folder.folder.unwrap().id;

    let R::FolderSaved(_) = call(Op::SaveFolder(SaveFolderRequest {
        vault_id: src_id.clone(),
        folder: Some(Folder {
            name: "Empty".into(),
            ..Default::default()
        }),
    })) else {
        panic!()
    };

    // Active login with attachment, custom fields, passkeys (2 -> warns on KDBX), and password history.
    let R::ItemSaved(login_saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: src_id.clone(),
        item: Some(Item {
            name: "Example".into(),
            notes: "my note".into(),
            favorite: true,
            folder_id: work_folder_id.clone(),
            data: Some(Data::Login(Login {
                username: "alice".into(),
                password: "old-password-1".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec![
                    LoginUri {
                        uri: "https://example.com".into(),
                        r#match: UriMatch::Exact as i32,
                    },
                    LoginUri {
                        uri: "https://login.example.com".into(),
                        r#match: UriMatch::Host as i32,
                    },
                ],
                fido2_credentials: vec![
                    sample_passkey("6c7b0f2e-1a3d-4f5e-8a9b-0c1d2e3f4a5b"),
                    sample_passkey("11111111-2222-3333-4444-555555555555"),
                ],
                ..Login::default()
            })),
            fields: vec![CustomField {
                name: "PIN".into(),
                value: "4321".into(),
                r#type: CustomFieldType::Hidden as i32,
                linked_id: 0,
            }],
            attachments: vec![Attachment {
                file_name: "note.txt".into(),
                data: b"attachment body".to_vec(),
                ..Attachment::default()
            }],
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };
    let login_id = login_saved.item.unwrap().id;

    // Update the login password once so password_history records "old-password-1".
    let R::ItemDetail(for_edit) = call(Op::GetItem(GetItemRequest {
        vault_id: src_id.clone(),
        item_id: login_id.clone(),
        include_secrets: true,
    })) else {
        panic!()
    };
    let mut updated_login = for_edit.item.unwrap();
    if let Some(Data::Login(l)) = &mut updated_login.data {
        l.password = "new-password-2".into();
    }
    let R::ItemSaved(_) = call(Op::SaveItem(SaveItemRequest {
        vault_id: src_id.clone(),
        item: Some(updated_login),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };

    // Also attach a valid 0-byte file via AddAttachment (must survive conversion).
    let empty_file = dir.0.join("empty.txt");
    std::fs::write(&empty_file, b"").unwrap();
    let R::ItemSaved(_) = call(Op::AddAttachment(AddAttachmentRequest {
        vault_id: src_id.clone(),
        item_id: login_id.clone(),
        path: empty_file.display().to_string(),
    })) else {
        panic!()
    };

    // SSH key item.
    let R::ItemSaved(_) = call(Op::SaveItem(SaveItemRequest {
        vault_id: src_id.clone(),
        item: Some(Item {
            name: "Deploy Key".into(),
            data: Some(Data::SshKey(SshKey {
                private_key: "PRIVATE-KEY".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                fingerprint: "SHA256:test".into(),
            })),
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };

    // Archived secure note.
    let R::ItemSaved(archived_saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: src_id.clone(),
        item: Some(Item {
            name: "Old Note".into(),
            notes: "archived body".into(),
            data: Some(Data::SecureNote(SecureNote {})),
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };
    let archived_id = archived_saved.item.unwrap().id;
    assert!(matches!(
        call(Op::ArchiveItem(ArchiveItemRequest {
            vault_id: src_id.clone(),
            item_id: archived_id,
            archive: true,
        })),
        R::Ok(_)
    ));

    // Trashed card.
    let R::ItemSaved(card_saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: src_id.clone(),
        item: Some(Item {
            name: "Expired Card".into(),
            data: Some(Data::Card(Card {
                cardholder_name: "Alice".into(),
                number: "4111111111111111".into(),
                ..Card::default()
            })),
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };
    let card_id = card_saved.item.unwrap().id;
    assert!(matches!(
        call(Op::DeleteItem(DeleteItemRequest {
            vault_id: src_id.clone(),
            item_id: card_id,
            permanent: false,
            replace_references: false,
        })),
        R::Ok(_)
    ));

    // 2. Convert .pw0vault -> .kdbx (with key file + decryption time, default options = everything).
    let kdbx_path = dir.0.join("Converted.kdbx");
    let key_file_path = dir.0.join("Converted.keyx");
    assert!(matches!(
        call(Op::GenerateKeyFile(GenerateKeyFileRequest {
            path: key_file_path.display().to_string(),
        })),
        R::Ok(_)
    ));

    let src_bytes_before = std::fs::read(&src_path).unwrap();
    let R::ConvertVault(conv_kdbx) = call(Op::ConvertVault(ConvertVaultRequest {
        source_vault_id: src_id.clone(),
        path: kdbx_path.display().to_string(),
        name: "My KeePass".into(),
        format: VaultFormat::Kdbx as i32,
        password: input("kdbx target password"),
        key_file_path: key_file_path.display().to_string(),
        kdbx_decryption_time_ms: 150,
        ..Default::default()
    })) else {
        panic!()
    };
    let kdbx_info = conv_kdbx.vault.unwrap();
    assert_eq!(kdbx_info.kind, VaultKind::Kdbx as i32);
    assert!(kdbx_info.unlocked);
    assert_eq!(kdbx_info.name, "My KeePass");
    assert!(conv_kdbx.recovery_key.is_empty());
    assert_eq!(conv_kdbx.items, 4);
    assert_eq!(conv_kdbx.folders, 2);
    assert_eq!(conv_kdbx.skipped, 0);
    assert!(
        conv_kdbx
            .warnings
            .iter()
            .any(|w| w.contains("1 additional passkey")),
        "{:?}",
        conv_kdbx.warnings
    );
    // Source file stayed untouched on disk.
    assert_eq!(std::fs::read(&src_path).unwrap(), src_bytes_before);

    let kdbx_id = kdbx_info.id.clone();
    let R::KdbxEncryption(enc) = call(Op::GetKdbxEncryption(GetKdbxEncryptionRequest {
        vault_id: kdbx_id.clone(),
    })) else {
        panic!()
    };
    assert_eq!(enc.decryption_time_ms, 150);

    // Close and reopen .kdbx to prove the file on disk opens cleanly with password + key file.
    call(Op::CloseVault(CloseVaultRequest {
        vault_id: kdbx_id.clone(),
    }));
    let R::Vault(reopened) = call(Op::OpenLocalVault(OpenLocalVaultRequest {
        path: kdbx_path.display().to_string(),
    })) else {
        panic!()
    };
    assert!(!reopened.unlocked);
    assert_eq!(
        expect_error(Op::UnlockVault(UnlockVaultRequest {
            vault_id: kdbx_id.clone(),
            method: Some(unlock_vault_request::Method::Password(SecureInputRef {
                id: typed("kdbx target password"),
            })),
            ..Default::default()
        })),
        ErrorCode::AuthenticationFailed
    );
    let R::Vault(unlocked) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: kdbx_id.clone(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: typed("kdbx target password"),
        })),
        key_file_path: key_file_path.display().to_string(),
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(unlocked.unlocked);

    // Check active items, archived item, trashed item, folders, passkey, attachment, history.
    assert_eq!(list_names(&kdbx_id, None), ["Deploy Key", "Example"]);
    assert_eq!(
        list_names(
            &kdbx_id,
            Some(ItemFilter {
                kind: Some(FilterKind::Archive(true)),
            })
        ),
        ["Old Note"]
    );
    assert_eq!(
        list_names(
            &kdbx_id,
            Some(ItemFilter {
                kind: Some(FilterKind::Trash(true)),
            })
        ),
        ["Expired Card"]
    );
    let kdbx_list = list_all(&kdbx_id);
    assert!(kdbx_list.folders.iter().any(|f| f.name == "Work/Servers"));
    assert!(kdbx_list.folders.iter().any(|f| f.name == "Empty"));

    let kdbx_example_id = item_id_by_name(&kdbx_id, "Example", None);
    let R::ItemDetail(kdbx_detail) = call(Op::GetItem(GetItemRequest {
        vault_id: kdbx_id.clone(),
        item_id: kdbx_example_id.clone(),
        include_secrets: true,
    })) else {
        panic!()
    };
    let kdbx_item = kdbx_detail.item.unwrap();
    assert!(kdbx_item.favorite);
    assert_eq!(kdbx_item.attachments.len(), 2);
    assert_eq!(kdbx_item.attachments[0].file_name, "note.txt");
    assert_eq!(kdbx_item.attachments[0].size, 15);
    assert_eq!(kdbx_item.attachments[1].file_name, "empty.txt");
    assert_eq!(kdbx_item.attachments[1].size, 0);
    assert_eq!(kdbx_item.password_history.len(), 1);
    let R::RevealedField(hist_pw) = call(Op::RevealField(RevealFieldRequest {
        vault_id: kdbx_id.clone(),
        item_id: kdbx_example_id.clone(),
        field: Some(FieldRef {
            kind: FieldKind::PasswordHistory as i32,
            index: 0,
        }),
    })) else {
        panic!()
    };
    assert_eq!(hist_pw.value, "old-password-1");
    let Some(Data::Login(kdbx_login)) = &kdbx_item.data else {
        panic!()
    };
    assert_eq!(kdbx_login.password, "new-password-2");
    assert_eq!(kdbx_login.fido2_credentials.len(), 1);
    assert_eq!(
        kdbx_login.fido2_credentials[0].credential_id,
        "6c7b0f2e-1a3d-4f5e-8a9b-0c1d2e3f4a5b"
    );

    // 3. Add a KeePass field-reference entry into the KDBX database, then convert KDBX -> .pw0vault.
    let ref_hex: String = kdbx_example_id
        .chars()
        .filter(|c| *c != '-')
        .collect::<String>()
        .to_uppercase();
    let R::ItemSaved(_) = call(Op::SaveItem(SaveItemRequest {
        vault_id: kdbx_id.clone(),
        item: Some(Item {
            name: "Aliased".into(),
            data: Some(Data::Login(Login {
                username: format!("{{REF:U@I:{ref_hex}}}"),
                password: format!("{{REF:P@I:{ref_hex}}}"),
                ..Login::default()
            })),
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };

    let pw0_out_path = dir.0.join("BackToPw0.pw0vault");
    let R::ConvertVault(conv_pw0) = call(Op::ConvertVault(ConvertVaultRequest {
        source_vault_id: kdbx_id.clone(),
        path: pw0_out_path.display().to_string(),
        name: "Back to Passw0rd".into(),
        format: VaultFormat::Pw0vault as i32,
        password: input("new pw0vault password"),
        ..Default::default()
    })) else {
        panic!()
    };
    let pw0_info = conv_pw0.vault.unwrap();
    assert_eq!(pw0_info.kind, VaultKind::Local as i32);
    assert!(pw0_info.unlocked);
    assert_eq!(conv_pw0.recovery_key.len(), 64);
    assert_eq!(conv_pw0.items, 5);
    assert_eq!(conv_pw0.skipped, 0);
    assert!(
        conv_pw0.warnings.iter().any(|w| w.contains("30 days")),
        "{:?}",
        conv_pw0.warnings
    );

    // Verify field reference was resolved in the converted .pw0vault!
    let pw0_id = pw0_info.id.clone();
    let aliased_id = item_id_by_name(&pw0_id, "Aliased", None);
    let R::ItemDetail(aliased_detail) = call(Op::GetItem(GetItemRequest {
        vault_id: pw0_id.clone(),
        item_id: aliased_id,
        include_secrets: true,
    })) else {
        panic!()
    };
    let Some(Data::Login(aliased_login)) = aliased_detail.item.unwrap().data else {
        panic!()
    };
    assert_eq!(aliased_login.username, "alice");
    assert_eq!(aliased_login.password, "new-password-2");

    // Verify both attachments (including the 0-byte file) survived the KDBX -> .pw0vault round-trip.
    let pw0_example_id = item_id_by_name(&pw0_id, "Example", None);
    let R::ItemDetail(pw0_example_detail) = call(Op::GetItem(GetItemRequest {
        vault_id: pw0_id.clone(),
        item_id: pw0_example_id,
        include_secrets: false,
    })) else {
        panic!()
    };
    let pw0_example = pw0_example_detail.item.unwrap();
    assert_eq!(pw0_example.attachments.len(), 2);
    assert_eq!(pw0_example.attachments[1].file_name, "empty.txt");
    assert_eq!(pw0_example.attachments[1].size, 0);

    // Verify the converted .pw0vault unlocks with its returned recovery key.
    call(Op::LockVault(LockVaultRequest {
        vault_id: pw0_id.clone(),
    }));
    let R::Vault(rk_unlocked) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: pw0_id.clone(),
        method: Some(unlock_vault_request::Method::RecoveryKey(SecureInputRef {
            id: typed(&conv_pw0.recovery_key),
        })),
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(rk_unlocked.unlocked);

    // 4. Advanced ConvertOptions: exclude folders, archived, trash, attachments, passkeys,
    //    password history, SSH keys & cards, and keep KDBX placeholders unresolved.
    let filtered_path = dir.0.join("Filtered.pw0vault");
    let R::ConvertVault(filtered) = call(Op::ConvertVault(ConvertVaultRequest {
        source_vault_id: kdbx_id.clone(),
        path: filtered_path.display().to_string(),
        name: "Filtered".into(),
        format: VaultFormat::Pw0vault as i32,
        password: input("filtered password"),
        options: Some(ConvertOptions {
            exclude_folders: true,
            exclude_archived: true,
            exclude_trash: true,
            exclude_attachments: true,
            exclude_passkeys: true,
            exclude_password_history: true,
            exclude_types: vec![ItemType::SshKey as i32, ItemType::Card as i32],
            keep_kdbx_placeholders: true,
        }),
        ..Default::default()
    })) else {
        panic!()
    };
    let filt_id = filtered.vault.unwrap().id;
    assert_eq!(filtered.items, 2); // Example + Aliased
    assert_eq!(filtered.folders, 0);
    assert_eq!(filtered.skipped, 3); // Deploy Key (type), Old Note (archived), Expired Card (trash)
    assert!(list_all(&filt_id).folders.is_empty());
    assert!(
        list_names(
            &filt_id,
            Some(ItemFilter {
                kind: Some(FilterKind::Archive(true)),
            })
        )
        .is_empty()
    );
    assert!(
        list_names(
            &filt_id,
            Some(ItemFilter {
                kind: Some(FilterKind::Trash(true)),
            })
        )
        .is_empty()
    );

    let filt_example_id = item_id_by_name(&filt_id, "Example", None);
    let R::ItemDetail(filt_detail) = call(Op::GetItem(GetItemRequest {
        vault_id: filt_id.clone(),
        item_id: filt_example_id,
        include_secrets: true,
    })) else {
        panic!()
    };
    let filt_item = filt_detail.item.unwrap();
    assert!(filt_item.folder_id.is_empty());
    assert!(filt_item.attachments.is_empty());
    assert!(filt_item.password_history.is_empty());
    let Some(Data::Login(filt_login)) = filt_item.data else {
        panic!()
    };
    assert!(filt_login.fido2_credentials.is_empty());

    let filt_aliased_id = item_id_by_name(&filt_id, "Aliased", None);
    let R::ItemDetail(filt_aliased) = call(Op::GetItem(GetItemRequest {
        vault_id: filt_id.clone(),
        item_id: filt_aliased_id,
        include_secrets: true,
    })) else {
        panic!()
    };
    let Some(Data::Login(filt_aliased_login)) = filt_aliased.item.unwrap().data else {
        panic!()
    };
    assert!(filt_aliased_login.username.starts_with("{REF:U@I:"));

    // 5. KDBX with key-file only (no password) succeeds.
    let key_only_path = dir.0.join("KeyOnly.kdbx");
    let R::ConvertVault(key_only) = call(Op::ConvertVault(ConvertVaultRequest {
        source_vault_id: src_id.clone(),
        path: key_only_path.display().to_string(),
        format: VaultFormat::Kdbx as i32,
        key_file_path: key_file_path.display().to_string(),
        kdbx_decryption_time_ms: 100,
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(key_only.vault.unwrap().unlocked);

    // 6. Error cases.
    // Same-format conversions refused.
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: src_id.clone(),
            path: dir.0.join("SamePw0.pw0vault").display().to_string(),
            format: VaultFormat::Pw0vault as i32,
            password: input("some valid password"),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: kdbx_id.clone(),
            path: dir.0.join("SameKdbx.kdbx").display().to_string(),
            format: VaultFormat::Kdbx as i32,
            password: input("some valid password"),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Existing target file is never overwritten.
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: src_id.clone(),
            path: kdbx_path.display().to_string(),
            format: VaultFormat::Kdbx as i32,
            password: input("some valid password"),
            ..Default::default()
        })),
        ErrorCode::AlreadyExists
    );
    // Missing credentials refused.
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: kdbx_id.clone(),
            path: dir.0.join("NoPw.pw0vault").display().to_string(),
            format: VaultFormat::Pw0vault as i32,
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: src_id.clone(),
            path: dir.0.join("NoCred.kdbx").display().to_string(),
            format: VaultFormat::Kdbx as i32,
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Key file for .pw0vault refused.
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: kdbx_id.clone(),
            path: dir.0.join("BadKf.pw0vault").display().to_string(),
            format: VaultFormat::Pw0vault as i32,
            password: input("some valid password"),
            key_file_path: key_file_path.display().to_string(),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Locked source vault refused.
    call(Op::LockVault(LockVaultRequest {
        vault_id: src_id.clone(),
    }));
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: src_id.clone(),
            path: dir.0.join("Locked.kdbx").display().to_string(),
            format: VaultFormat::Kdbx as i32,
            password: input("some valid password"),
            ..Default::default()
        })),
        ErrorCode::Locked
    );
    // Unknown source vault refused.
    assert_eq!(
        expect_error(Op::ConvertVault(ConvertVaultRequest {
            source_vault_id: "does-not-exist".into(),
            path: dir.0.join("Missing.kdbx").display().to_string(),
            format: VaultFormat::Kdbx as i32,
            password: input("some valid password"),
            ..Default::default()
        })),
        ErrorCode::NotFound
    );
}
