//! End-to-end vault workflow through the C ABI.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::{TempDir, call, expect_error, free_input, init, typed};
use passw0rd_core::{p0_secure_input_equals, p0_shutdown};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    ChangeVaultPasswordRequest, CloseVaultRequest, CreateLocalVaultRequest, DeleteItemRequest,
    ErrorCode, FieldKind, FieldRef, GenerateRequest, GeneratorHistoryRequest, GetItemRequest,
    GetTotpRequest, Item, ItemFilter, ListItemsRequest, ListVaultsRequest, LockVaultRequest, Login,
    OpenLocalVaultRequest, PassphraseOptions, PasswordOptions, RegenerateRecoveryKeyRequest,
    RevealFieldRequest, SaveItemRequest, SecureInputRef, SetPinRequest, UnlockVaultRequest,
    VerifyPasswordRequest, VerifySettingsRequest, generate_request, item_filter,
    unlock_vault_request,
};

fn input(id: u64) -> Option<SecureInputRef> {
    Some(SecureInputRef { id })
}

#[test]
fn vault_lifecycle_over_the_abi() {
    let dir = TempDir::new("flow");
    init(&dir.0.join("data"));
    let path = dir.0.join("Personal.pw0vault");

    // Confirm-password check happens in the core, without the shell seeing either text.
    let pw = typed("correct horse battery staple");
    let confirm = typed("correct horse battery staple");
    assert_eq!(p0_secure_input_equals(pw, confirm), 1);
    free_input(confirm);

    let R::CreatedVault(created) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: path.display().to_string(),
        name: "Personal".into(),
        password: input(pw),
        ..Default::default()
    })) else {
        panic!()
    };
    let vault = created.vault.unwrap();
    assert!(vault.unlocked);
    assert_eq!(created.recovery_key.len(), 64);
    let vid = vault.id.clone();

    // Save a login with TOTP.
    let R::ItemSaved(saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: vid.clone(),
        item: Some(Item {
            name: "GitHub".into(),
            data: Some(Data::Login(Login {
                username: "octocat".into(),
                password: "hunter2-but-longer".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                ..Login::default()
            })),
            ..Item::default()
        }),
        keep_blank_secrets: false,
    })) else {
        panic!()
    };
    let item = saved.item.unwrap();
    assert!(item.has_totp && item.has_password);
    assert_eq!(item.subtitle, "octocat");

    // List and search.
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: vid.clone(),
        filter: Some(ItemFilter {
            kind: Some(item_filter::Kind::All(true)),
        }),
        query: "git".into(),
    })) else {
        panic!()
    };
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.counts.unwrap().all, 1);

    // Redacted get, then explicit reveal.
    let R::ItemDetail(detail) = call(Op::GetItem(GetItemRequest {
        vault_id: vid.clone(),
        item_id: item.id.clone(),
        include_secrets: false,
    })) else {
        panic!()
    };
    let Some(Data::Login(l)) = detail.item.unwrap().data else {
        panic!()
    };
    assert!(l.password.is_empty() && l.totp.is_empty());
    assert!(
        detail
            .secret_fields_present
            .contains(&(FieldKind::Password as i32))
    );
    let R::RevealedField(rev) = call(Op::RevealField(RevealFieldRequest {
        vault_id: vid.clone(),
        item_id: item.id.clone(),
        field: Some(FieldRef {
            kind: FieldKind::Password as i32,
            index: 0,
        }),
    })) else {
        panic!()
    };
    assert_eq!(rev.value, "hunter2-but-longer");
    let R::Totp(code) = call(Op::GetTotp(GetTotpRequest {
        vault_id: vid.clone(),
        item_id: item.id.clone(),
    })) else {
        panic!()
    };
    assert_eq!(code.code.len(), 6);
    assert_eq!(code.period, 30);

    // Generator + in-memory history.
    let R::Generated(g) = call(Op::Generate(GenerateRequest {
        options: Some(generate_request::Options::Password(PasswordOptions {
            length: 24,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            min_numbers: 2,
            min_special: 2,
            avoid_ambiguous: true,
        })),
        vault_id: String::new(),
    })) else {
        panic!()
    };
    assert_eq!(g.value.chars().count(), 24);
    let R::Generated(p) = call(Op::Generate(GenerateRequest {
        options: Some(generate_request::Options::Passphrase(PassphraseOptions {
            words: 5,
            separator: "-".into(),
            capitalize: true,
            include_number: false,
        })),
        vault_id: String::new(),
    })) else {
        panic!()
    };
    assert_eq!(p.value.split('-').count(), 5);
    let R::GeneratorHistory(h) = call(Op::GeneratorHistory(GeneratorHistoryRequest {})) else {
        panic!()
    };
    assert_eq!(h.entries.len(), 2);

    // PIN (persistent), lock, wrong password, PIN unlock.
    let pin = typed("482916");
    let R::Vault(v) = call(Op::SetPin(SetPinRequest {
        vault_id: vid.clone(),
        pin: input(pin),
        persist: true,
    })) else {
        panic!()
    };
    assert!(v.pin_enabled);
    call(Op::LockVault(LockVaultRequest {
        vault_id: String::new(),
    }));
    let R::GeneratorHistory(h) = call(Op::GeneratorHistory(GeneratorHistoryRequest {})) else {
        panic!()
    };
    assert!(
        h.entries.is_empty(),
        "history is wiped when everything locks"
    );
    assert_eq!(
        expect_error(Op::ListItems(ListItemsRequest {
            vault_id: vid.clone(),
            ..ListItemsRequest::default()
        })),
        ErrorCode::Locked
    );
    let wrong = typed("not it");
    assert_eq!(
        expect_error(Op::UnlockVault(UnlockVaultRequest {
            vault_id: vid.clone(),
            method: Some(unlock_vault_request::Method::Password(SecureInputRef {
                id: wrong
            })),
            hwnd: 0,
            ..Default::default()
        })),
        ErrorCode::AuthenticationFailed
    );
    free_input(wrong);
    let R::Vault(v) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::Pin(SecureInputRef {
            id: pin,
        })),
        hwnd: 0,
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(v.unlocked && !v.rollback_detected);
    free_input(pin);

    // Trash the item; close and reopen the file from disk; unlock with the password.
    call(Op::DeleteItem(DeleteItemRequest {
        vault_id: vid.clone(),
        item_id: item.id.clone(),
        permanent: false,
        ..Default::default()
    }));
    call(Op::CloseVault(CloseVaultRequest {
        vault_id: vid.clone(),
    }));
    let R::VaultList(vl) = call(Op::ListVaults(ListVaultsRequest {})) else {
        panic!()
    };
    assert!(vl.vaults.is_empty());
    let R::Vault(reopened) = call(Op::OpenLocalVault(OpenLocalVaultRequest {
        path: path.display().to_string(),
    })) else {
        panic!()
    };
    assert!(!reopened.unlocked && reopened.pin_enabled);
    call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: pw,
        })),
        hwnd: 0,
        ..Default::default()
    }));
    free_input(pw);
    let R::ItemList(trash) = call(Op::ListItems(ListItemsRequest {
        vault_id: vid.clone(),
        filter: Some(ItemFilter {
            kind: Some(item_filter::Kind::Trash(true)),
        }),
        query: String::new(),
    })) else {
        panic!()
    };
    assert_eq!(trash.items.len(), 1);

    // Verify the recovery key without changing state (used when Hello isn't set up, or after
    // recovering a forgotten master password).
    let rk_in = typed(&created.recovery_key);
    call(Op::VerifyPassword(VerifyPasswordRequest {
        vault_id: vid.clone(),
        recovery_key: input(rk_in),
        ..Default::default()
    }));
    let bad_rk = typed("not-a-valid-recovery-key");
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            recovery_key: input(bad_rk),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    free_input(bad_rk);
    // Passing both password and recovery key is rejected.
    let pw_both = typed("correct horse battery staple");
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            password: input(pw_both),
            recovery_key: input(rk_in),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Requiring secure desktop rejects normal-desktop SecureInput buffers.
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            password: input(pw_both),
            require_secure_desktop: true,
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            recovery_key: input(rk_in),
            require_secure_desktop: true,
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Verified settings policy enforces secure desktop in core even without request flag.
    let R::SettingsCheck(_) = call(Op::VerifySettings(VerifySettingsRequest {
        data: b"SecureDesktopPassword=True\nSecureDesktopUnlock=True\nSecureDesktopVerify=True\nSecureDesktopRecoveryKey=True\n".to_vec(),
        signature: Vec::new(),
    })) else {
        panic!()
    };
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            password: input(pw_both),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            recovery_key: input(rk_in),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Lock and verify UnlockVault enforces both policy and explicit require_secure_desktop.
    call(Op::LockVault(LockVaultRequest {
        vault_id: vid.clone(),
    }));
    assert_eq!(
        expect_error(Op::UnlockVault(UnlockVaultRequest {
            vault_id: vid.clone(),
            method: Some(unlock_vault_request::Method::Password(SecureInputRef {
                id: pw_both
            })),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        expect_error(Op::UnlockVault(UnlockVaultRequest {
            vault_id: vid.clone(),
            method: Some(unlock_vault_request::Method::RecoveryKey(SecureInputRef {
                id: rk_in
            })),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Per-vault override can exempt this vault even when the global policy is on.
    let exempt_line = format!(
        "SecureDesktopPassword=True\nVaultSecureDesktop=0110:{}\n",
        path.display().to_string().to_uppercase()
    );
    let R::SettingsCheck(_) = call(Op::VerifySettings(VerifySettingsRequest {
        data: exempt_line.into_bytes(),
        signature: Vec::new(),
    })) else {
        panic!()
    };
    let R::Vault(reunlocked_exempt) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: pw_both,
        })),
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(reunlocked_exempt.unlocked);
    // Per-vault override can enforce secure desktop on this vault even when global is off.
    let strict_line = format!(
        "SecureDesktopPassword=False\nVaultSecureDesktop=1111:{}\n",
        path.display().to_string().to_uppercase()
    );
    let R::SettingsCheck(_) = call(Op::VerifySettings(VerifySettingsRequest {
        data: strict_line.into_bytes(),
        signature: Vec::new(),
    })) else {
        panic!()
    };
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            password: input(pw_both),
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    // Disable policy and confirm explicit require_secure_desktop still rejects, while normal succeeds.
    call(Op::LockVault(LockVaultRequest {
        vault_id: vid.clone(),
    }));
    let R::SettingsCheck(_) = call(Op::VerifySettings(VerifySettingsRequest {
        data: b"SecureDesktopPassword=False\n".to_vec(),
        signature: Vec::new(),
    })) else {
        panic!()
    };
    assert_eq!(
        expect_error(Op::UnlockVault(UnlockVaultRequest {
            vault_id: vid.clone(),
            method: Some(unlock_vault_request::Method::Password(SecureInputRef {
                id: pw_both
            })),
            require_secure_desktop: true,
            ..Default::default()
        })),
        ErrorCode::InvalidArgument
    );
    let R::Vault(reunlocked) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: pw_both,
        })),
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(reunlocked.unlocked);
    free_input(pw_both);
    free_input(rk_in);

    // Regenerating the recovery key invalidates the previous one.
    let R::RecoveryKey(regen) = call(Op::RegenerateRecoveryKey(RegenerateRecoveryKeyRequest {
        vault_id: vid.clone(),
        hwnd: 0,
    })) else {
        panic!()
    };
    assert_eq!(regen.recovery_key.len(), 64);
    assert_ne!(regen.recovery_key, created.recovery_key);
    let old_rk = typed(&created.recovery_key);
    assert_eq!(
        expect_error(Op::VerifyPassword(VerifyPasswordRequest {
            vault_id: vid.clone(),
            recovery_key: input(old_rk),
            ..Default::default()
        })),
        ErrorCode::AuthenticationFailed
    );
    free_input(old_rk);

    // Unlock with the recovery key, verify it, and change the master password (the forgotten-
    // password recovery flow).
    call(Op::LockVault(LockVaultRequest {
        vault_id: vid.clone(),
    }));
    let current_rk = typed(&regen.recovery_key);
    let R::Vault(recovered) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::RecoveryKey(SecureInputRef {
            id: current_rk,
        })),
        hwnd: 0,
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(recovered.unlocked);
    assert!(recovered.has_recovery_key);
    assert!(recovered.can_verify_password);
    call(Op::VerifyPassword(VerifyPasswordRequest {
        vault_id: vid.clone(),
        recovery_key: input(current_rk),
        ..Default::default()
    }));
    free_input(current_rk);

    // A new master password replaces the vault key: a new recovery key, and the PIN (which held
    // the old key) is off.
    let new_pw = typed("an entirely new password");
    let R::PasswordChanged(changed) = call(Op::ChangeVaultPassword(ChangeVaultPasswordRequest {
        vault_id: vid.clone(),
        new_password: input(new_pw),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(changed.recovery_key.len(), 64);
    assert_ne!(changed.recovery_key, regen.recovery_key);
    assert!(!changed.vault.unwrap().pin_enabled);
    call(Op::LockVault(LockVaultRequest {
        vault_id: vid.clone(),
    }));
    let R::Vault(v) = call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: new_pw,
        })),
        hwnd: 0,
        ..Default::default()
    })) else {
        panic!()
    };
    assert!(v.unlocked);
    free_input(new_pw);

    // Errors carry codes, not panics.
    assert_eq!(
        expect_error(Op::OpenLocalVault(OpenLocalVaultRequest {
            path: dir.0.join("missing.pw0vault").display().to_string(),
        })),
        ErrorCode::Io
    );
    assert_eq!(p0_shutdown(), 0);
}
