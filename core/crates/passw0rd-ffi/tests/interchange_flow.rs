//! Import, export and transfer through the C ABI (files read and written by the core).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{TempDir, call, init, typed};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    Attachment, CreateLocalVaultRequest, ExportFormat, ExportRequest, GetItemRequest,
    ImportRequest, Item, ListImportFormatsRequest, ListItemsRequest, Login, SaveItemRequest,
    SecureInputRef, TransferItemsRequest, VaultFormat,
};

fn input(text: &str) -> Option<SecureInputRef> {
    Some(SecureInputRef { id: typed(text) })
}

fn create(dir: &TempDir, file: &str, format: VaultFormat) -> String {
    let R::CreatedVault(c) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: dir.0.join(file).display().to_string(),
        name: file.into(),
        password: input("a long enough password"),
        format: format as i32,
        ..Default::default()
    })) else {
        panic!()
    };
    c.vault.unwrap().id
}

fn names(vault_id: &str) -> Vec<String> {
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: vault_id.into(),
        ..Default::default()
    })) else {
        panic!()
    };
    let mut n: Vec<String> = list.items.into_iter().map(|i| i.name).collect();
    n.sort();
    n
}

#[test]
fn import_export_and_transfer() {
    let dir = TempDir::new("interchange");
    init(&dir.0.join("data"));
    let R::ImportFormatList(formats) = call(Op::ListImportFormats(ListImportFormatsRequest {}))
    else {
        panic!()
    };
    assert!(formats.formats.iter().any(|f| f.id == "bitwarden-json"));

    let a = create(&dir, "A.pw0vault", VaultFormat::Pw0vault);
    let csv = dir.0.join("chrome.csv");
    std::fs::write(
        &csv,
        "name,url,username,password,note\nGitHub,https://github.com,octo,pw1,\nMail,https://mail.example,me,pw2,hello\n",
    )
    .unwrap();
    let R::ImportResult(res) = call(Op::Import(ImportRequest {
        vault_id: a.clone(),
        path: csv.display().to_string(),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(res.items, 2);
    assert!(res.format.contains("Chrome"), "{}", res.format);
    assert_eq!(names(&a), ["GitHub", "Mail"]);

    // Password-protected Bitwarden JSON, read back into a second vault.
    let export = dir.0.join("export.json");
    let R::ExportResult(e) = call(Op::Export(ExportRequest {
        vault_id: a.clone(),
        path: export.display().to_string(),
        format: ExportFormat::BitwardenJsonProtected as i32,
        password: input("export password"),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(e.items, 2);
    let text = std::fs::read_to_string(&export).unwrap();
    assert!(!text.contains("octo") && text.contains("passwordProtected"));
    let b = create(&dir, "B.pw0vault", VaultFormat::Pw0vault);
    let R::ImportResult(res) = call(Op::Import(ImportRequest {
        vault_id: b.clone(),
        path: export.display().to_string(),
        password: input("export password"),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(res.items, 2);
    assert_eq!(names(&b), ["GitHub", "Mail"]);

    // An item with an attachment moves from A to a KeePass database.
    let R::ItemSaved(saved) = call(Op::SaveItem(SaveItemRequest {
        vault_id: a.clone(),
        item: Some(Item {
            name: "With file".into(),
            data: Some(Data::Login(Login::default())),
            attachments: vec![Attachment {
                file_name: "f.txt".into(),
                data: b"file body".to_vec(),
                ..Attachment::default()
            }],
            ..Item::default()
        }),
        ..Default::default()
    })) else {
        panic!()
    };
    let moved_id = saved.item.unwrap().id;
    let k = create(&dir, "K.kdbx", VaultFormat::Kdbx);
    let R::TransferResult(t) = call(Op::TransferItems(TransferItemsRequest {
        source_vault_id: a.clone(),
        item_ids: vec![moved_id],
        target_vault_id: k.clone(),
        r#move: true,
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(t.items, 1, "{:?}", t.warnings);
    assert_eq!(names(&a), ["GitHub", "Mail"]);
    assert_eq!(names(&k), ["With file"]);
    let R::ItemList(list) = call(Op::ListItems(ListItemsRequest {
        vault_id: k.clone(),
        ..Default::default()
    })) else {
        panic!()
    };
    let R::ItemDetail(detail) = call(Op::GetItem(GetItemRequest {
        vault_id: k.clone(),
        item_id: list.items[0].id.clone(),
        ..Default::default()
    })) else {
        panic!()
    };
    let item = detail.item.unwrap();
    assert_eq!(item.attachments.len(), 1);
    assert_eq!(item.attachments[0].size, 9);

    // KDBX export of B, readable as a KeePass database (import it back into A).
    let kdbx = dir.0.join("b.kdbx");
    call(Op::Export(ExportRequest {
        vault_id: b.clone(),
        path: kdbx.display().to_string(),
        format: ExportFormat::Kdbx as i32,
        password: input("kdbx export"),
        ..Default::default()
    }));
    let R::ImportResult(res) = call(Op::Import(ImportRequest {
        vault_id: k.clone(),
        path: kdbx.display().to_string(),
        password: input("kdbx export"),
        ..Default::default()
    })) else {
        panic!()
    };
    assert_eq!(res.items, 2);
    assert_eq!(names(&k), ["GitHub", "Mail", "With file"]);
}
