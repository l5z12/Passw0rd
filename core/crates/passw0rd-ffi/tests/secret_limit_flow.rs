//! The copy and reveal limit through the C ABI: secrets from more than 10 different items within
//! 10 minutes need the user's OK (`AllowMoreSecrets`; tests run without Windows Hello).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{TempDir, call, expect_error, init, typed};
use passw0rd_core::p0_shutdown;
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    AllowMoreSecretsRequest, CreateLocalVaultRequest, ErrorCode, FieldKind, FieldRef,
    GetItemRequest, Item, Login, RevealFieldRequest, SaveItemRequest, SecureInputRef,
};

#[test]
fn many_different_items_need_the_users_ok() {
    let dir = TempDir::new("limit");
    init(&dir.0.join("data"));
    let R::CreatedVault(created) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: dir.0.join("Limit.pw0vault").display().to_string(),
        name: "Limit".into(),
        password: Some(SecureInputRef {
            id: typed("correct horse battery staple"),
        }),
        ..Default::default()
    })) else {
        panic!()
    };
    let vid = created.vault.unwrap().id;
    let ids: Vec<String> = (0..11)
        .map(|i| {
            let R::ItemSaved(saved) = call(Op::SaveItem(SaveItemRequest {
                vault_id: vid.clone(),
                item: Some(Item {
                    name: format!("Site {i}"),
                    data: Some(Data::Login(Login {
                        username: format!("user{i}"),
                        password: format!("password {i}"),
                        ..Login::default()
                    })),
                    ..Item::default()
                }),
                keep_blank_secrets: false,
            })) else {
                panic!()
            };
            saved.item.unwrap().id
        })
        .collect();
    let reveal = |id: &str| {
        Op::RevealField(RevealFieldRequest {
            vault_id: vid.clone(),
            item_id: id.to_owned(),
            field: Some(FieldRef {
                kind: FieldKind::Password as i32,
                index: 0,
            }),
        })
    };
    let edit = |id: &str, include_secrets: bool| {
        Op::GetItem(GetItemRequest {
            vault_id: vid.clone(),
            item_id: id.to_owned(),
            include_secrets,
        })
    };

    for id in &ids[..10] {
        let R::RevealedField(_) = call(reveal(id)) else {
            panic!()
        };
    }
    // An eleventh item, shown or opened for editing, waits for the user.
    assert_eq!(expect_error(reveal(&ids[10])), ErrorCode::SecretLimit);
    assert_eq!(expect_error(edit(&ids[10], true)), ErrorCode::SecretLimit);
    // Items already handed out, and items without their secrets, still work.
    let R::RevealedField(again) = call(reveal(&ids[0])) else {
        panic!()
    };
    assert_eq!(again.value, "password 0");
    let R::ItemDetail(_) = call(edit(&ids[10], false)) else {
        panic!()
    };

    // The user allows more.
    let R::Ok(_) = call(Op::AllowMoreSecrets(AllowMoreSecretsRequest { hwnd: 0 })) else {
        panic!()
    };
    let R::RevealedField(eleventh) = call(reveal(&ids[10])) else {
        panic!()
    };
    assert_eq!(eleventh.value, "password 10");
    assert_eq!(p0_shutdown(), 0);
}
