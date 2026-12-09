//! KDBX files written by other programs (pykeepass's test databases), and Passw0rd's own files
//! read back by an independent implementation (the `keepass` crate).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use passw0rd_kdbx::format;
use passw0rd_kdbx::key::CompositeKey;
use passw0rd_kdbx::map;
use passw0rd_kdbx::{KdbxVault, VaultError};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{
    Attachment, Card, CustomField, CustomFieldType, Fido2Credential, Folder, Item, Login, LoginUri,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures/kdbx")
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(name)).unwrap()
}

fn key(password: &str, key_file: Option<&str>) -> CompositeKey {
    let kf = key_file.map(read);
    CompositeKey::new(Some(password.as_bytes()), kf.as_deref()).unwrap()
}

fn login(item: &Item) -> &Login {
    match &item.data {
        Some(Data::Login(l)) => l,
        other => panic!("not a login: {other:?}"),
    }
}

const ALL: &[(&str, &str, Option<&str>)] = &[
    ("test3.kdbx", "password", Some("test3.key")),
    ("test4.kdbx", "password", Some("test4.key")),
    ("test4_aes.kdbx", "password", Some("test4.key")),
    ("test4_aeskdf.kdbx", "password", Some("test4.key")),
    ("test4_chacha20.kdbx", "password", Some("test4.key")),
    ("test4_twofish.kdbx", "password", Some("test4.key")),
    ("test4_hex.kdbx", "password", Some("test4_hex.key")),
    ("test4_aes_uncompressed.kdbx", "password", None),
    ("test4_twofish_uncompressed.kdbx", "password", None),
    ("test4_chacha20_uncompressed.kdbx", "password", None),
    ("test4_argon2id.kdbx", "password", None),
    ("test4_blankpass.kdbx", "", Some("test4.key")),
];

#[test]
fn opens_every_fixture_and_reads_entries() {
    for (file, pw, kf) in ALL {
        let bytes = read(file);
        let db = format::read(&bytes, &mut key(pw, *kf)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let doc = map::to_document(&db.root, &db.binaries).unwrap();
        if !file.starts_with("test3") && *file != "test4.kdbx" {
            continue;
        }
        // pykeepass's main test database (KDBX 3.1 and 4): the same content.
        let titles: Vec<&str> = doc.items.iter().map(|i| i.name.as_str()).collect();
        assert!(titles.contains(&"root_entry"), "{file}: {titles:?}");
        let group = doc
            .folders
            .iter()
            .find(|f| f.name == "foobar_group")
            .unwrap();
        let entry = doc.items.iter().find(|i| i.name == "group_entry").unwrap();
        assert_eq!(entry.folder_id, group.id, "{file}");
        assert!(
            doc.folders
                .iter()
                .any(|f| f.name == "foobar_group/subgroup/subgroup2")
        );
        assert!(titles.contains(&"Тест"), "{file}: {titles:?}");
        assert!(
            doc.items.iter().any(|i| login(i).username == "foobar_user"),
            "{file}"
        );
    }
}

#[test]
fn keyx_v2_key_file() {
    let bytes = read("test4_keyx.kdbx");
    format::read(&bytes, &mut key("password", Some("test4_keyx.keyx"))).unwrap();
}

#[test]
fn wrong_keys_fail_as_authentication() {
    for (file, kf) in [
        ("test3.kdbx", Some("test3.key")),
        ("test4_aes.kdbx", Some("test4.key")),
    ] {
        let bytes = read(file);
        let err = format::read(&bytes, &mut key("wrong", kf)).unwrap_err();
        assert!(matches!(err, VaultError::Authentication), "{file}: {err}");
        // Right password, missing key file.
        let err = format::read(&bytes, &mut key("password", None)).unwrap_err();
        assert!(matches!(err, VaultError::Authentication), "{file}: {err}");
    }
}

#[test]
fn passw0rd_output_opens_in_the_keepass_crate() {
    for (file, pw, kf) in ALL {
        let bytes = read(file);
        let mut k = key(pw, *kf);
        let db = format::read(&bytes, &mut k).unwrap();
        let out = format::write(&db, &mut k).unwrap();

        // Our own reader.
        let back = format::read(&out, &mut key(pw, *kf)).unwrap();
        let a = map::canonical(&map::to_document(&db.root, &db.binaries).unwrap()).unwrap();
        let b = map::canonical(&map::to_document(&back.root, &back.binaries).unwrap()).unwrap();
        assert_eq!(a, b, "{file}");

        // An independent one.
        let mut dk = keepass::DatabaseKey::new();
        if !pw.is_empty() || kf.is_none() {
            dk = dk.with_password(pw);
        } else {
            dk = dk.with_password("");
        }
        if let Some(kf) = kf {
            dk = dk
                .with_keyfile(&mut std::fs::File::open(fixtures().join(kf)).unwrap())
                .unwrap();
        }
        let kdb = keepass::Database::open(&mut &out[..], dk)
            .unwrap_or_else(|e| panic!("{file}: keepass crate: {e}"));
        let mut theirs: Vec<String> = kdb
            .iter_all_entries()
            .map(|e| e.get_title().unwrap_or_default().to_owned())
            .collect();
        let mut ours: Vec<String> = a.items.iter().map(|i| i.name.clone()).collect();
        theirs.sort();
        ours.sort();
        assert_eq!(theirs, ours, "{file}");
    }
}

fn sample_items(folder: &str) -> Vec<Item> {
    let mut login_item = Item {
        id: "0b8f6a52-7d55-4e8e-9d55-0c3b5b8b1e01".into(),
        name: "Example".into(),
        notes: "line 1\r\nline 2 & <tags>".into(),
        favorite: true,
        folder_id: folder.into(),
        creation_date: 1_700_000_000_000,
        revision_date: 1_700_000_100_000,
        data: Some(Data::Login(Login {
            username: "alice".into(),
            password: "s3cret \u{1F511}".into(),
            totp: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
            uris: vec![
                LoginUri {
                    uri: "https://example.com".into(),
                    r#match: 0,
                },
                LoginUri {
                    uri: "https://login.example.com".into(),
                    r#match: 2,
                },
            ],
            fido2_credentials: vec![Fido2Credential {
                credential_id: "6c7b0f2e-1a3d-4f5e-8a9b-0c1d2e3f4a5b".into(),
                key_type: "public-key".into(),
                key_algorithm: "ECDSA".into(),
                key_curve: "P-256".into(),
                // A syntactically valid PKCS#8 wrapper is enough for the mapping.
                key_value: passw0rd_crypto::b64::encode_url_unpadded(&[
                    0x30, 0x13, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE,
                    0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
                ]),
                rp_id: "example.com".into(),
                user_handle: "dXNlcg".into(),
                user_name: "alice".into(),
                rp_name: "Example".into(),
                discoverable: true,
                creation_date: 1_700_000_050_000,
                ..Fido2Credential::default()
            }],
            ..Login::default()
        })),
        fields: vec![
            CustomField {
                name: "PIN".into(),
                value: "1234".into(),
                r#type: CustomFieldType::Hidden as i32,
                linked_id: 0,
            },
            CustomField {
                name: "Remember".into(),
                value: "true".into(),
                r#type: CustomFieldType::Boolean as i32,
                linked_id: 0,
            },
            // Collides with a standard key: written as "Password (2)".
            CustomField {
                name: "Password".into(),
                value: "other".into(),
                r#type: CustomFieldType::Text as i32,
                linked_id: 0,
            },
        ],
        attachments: vec![Attachment {
            id: "a1".into(),
            file_name: "note.txt".into(),
            size: 5,
            data: b"hello".to_vec(),
        }],
        ..Item::default()
    };
    login_item.password_history.clear();
    let card = Item {
        id: "0b8f6a52-7d55-4e8e-9d55-0c3b5b8b1e02".into(),
        name: "Visa".into(),
        creation_date: 1_700_000_000_000,
        revision_date: 1_700_000_000_000,
        deleted_date: 1_700_000_200_000,
        folder_id: folder.into(),
        data: Some(Data::Card(Card {
            cardholder_name: "Alice".into(),
            number: "4111111111111111".into(),
            code: "123".into(),
            ..Card::default()
        })),
        ..Item::default()
    };
    vec![login_item, card]
}

#[test]
fn passw0rd_items_round_trip() {
    let dir = tempdir();
    let path = dir.join("new.kdbx");
    let mut v = KdbxVault::create(&path, "My DB", key("pw", None), None).unwrap();
    let folder_id = "1b8f6a52-7d55-4e8e-9d55-0c3b5b8b1e00".to_owned();
    let items = sample_items(&folder_id);
    v.modify(|doc| {
        doc.folders.push(Folder {
            id: folder_id.clone(),
            name: "Work/Servers".into(),
            revision_date: 1_700_000_000_000,
        });
        doc.items.extend(items.clone());
        Ok(())
    })
    .unwrap();

    let mut fresh = KdbxVault::open(&path, None).unwrap();
    fresh.unlock(key("pw", None)).unwrap();
    let doc = fresh.doc().unwrap();
    assert_eq!(doc.name, "My DB");
    // "Work" is created for the path.
    let names: Vec<&str> = doc.folders.iter().map(|f| f.name.as_str()).collect();
    assert!(
        names.contains(&"Work") && names.contains(&"Work/Servers"),
        "{names:?}"
    );

    let l = doc.items.iter().find(|i| i.name == "Example").unwrap();
    assert_eq!(l.folder_id, folder_id);
    assert!(l.favorite);
    assert_eq!(l.notes, "line 1\r\nline 2 & <tags>");
    let lg = login(l);
    assert_eq!(lg.password, "s3cret \u{1F511}");
    assert_eq!(lg.totp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(lg.uris.len(), 2);
    assert_eq!(lg.uris[1].r#match, 2);
    let pk = &lg.fido2_credentials[0];
    assert_eq!(pk.credential_id, "6c7b0f2e-1a3d-4f5e-8a9b-0c1d2e3f4a5b");
    assert_eq!(
        pk.key_value,
        items[0]
            .data
            .as_ref()
            .map(|d| match d {
                Data::Login(l) => l.fido2_credentials[0].key_value.clone(),
                _ => String::new(),
            })
            .unwrap()
    );
    assert_eq!(pk.rp_name, "Example");
    let fields: Vec<(&str, i32)> = l
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.r#type))
        .collect();
    assert!(
        fields.contains(&("PIN", CustomFieldType::Hidden as i32)),
        "{fields:?}"
    );
    assert!(
        fields.contains(&("Remember", CustomFieldType::Boolean as i32)),
        "{fields:?}"
    );
    assert!(
        fields.contains(&("Password (2)", CustomFieldType::Text as i32)),
        "{fields:?}"
    );
    assert_eq!(l.attachments.len(), 1);
    assert_eq!(l.attachments[0].id, "a1");
    assert_eq!(l.attachments[0].data, b"hello");

    let c = doc.items.iter().find(|i| i.name == "Visa").unwrap();
    assert_eq!(c.deleted_date, 1_700_000_200_000);
    assert_eq!(
        c.folder_id, folder_id,
        "trashed items remember their folder"
    );
    match &c.data {
        Some(Data::Card(card)) => assert_eq!(card.number, "4111111111111111"),
        other => panic!("{other:?}"),
    }

    // The keepass crate sees the same database.
    let dk = keepass::DatabaseKey::new().with_password("pw");
    let kdb = keepass::Database::open(&mut std::fs::File::open(&path).unwrap(), dk).unwrap();
    let e = kdb
        .iter_all_entries()
        .find(|e| e.get_title() == Some("Example"))
        .unwrap();
    assert_eq!(e.get_password(), Some("s3cret \u{1F511}"));
    assert_eq!(e.get("KPEX_PASSKEY_RELYING_PARTY"), Some("example.com"));
    assert_eq!(e.get("KP2A_URL"), Some("https://login.example.com"));
}

fn find_entry_mut<'a>(
    g: &'a mut passw0rd_kdbx::xml::Element,
    id: &str,
) -> Option<&'a mut passw0rd_kdbx::xml::Element> {
    let uuid = passw0rd_crypto::b64::encode(&map::uuid_of(id));
    if g.name == "Entry" && g.child_text("UUID") == uuid {
        return Some(g);
    }
    g.elements_mut().find_map(|c| find_entry_mut(c, id))
}

/// KeePassXC and KeePass keep an entry's strings sorted by name; the custom fields' own order
/// comes back from Passw0rd's note of it.
#[test]
fn field_order_survives_an_app_that_sorts() {
    use passw0rd_kdbx::xml::Node;
    let mut doc = map::new_document("Order", 1_700_000_000_000, [7; 16]);
    let mut item = sample_items("").remove(0);
    let names = |i: &Item| -> Vec<String> { i.fields.iter().map(|f| f.name.clone()).collect() };
    // PIN, Remember, Answer: not in name order.
    item.fields[2].name = "Answer".into();
    doc.items.push(item.clone());
    let (mut root, bins) = map::from_document(&doc).unwrap();
    let entry = find_entry_mut(&mut root, &item.id).unwrap();
    let mut strings: Vec<Node> = entry
        .children
        .iter()
        .filter(|n| matches!(n, Node::Element(e) if e.name == "String"))
        .cloned()
        .collect();
    entry.remove_children("String");
    strings.sort_by_key(|n| match n {
        Node::Element(e) => e.child_text("Key"),
        _ => String::new(),
    });
    entry.children.extend(strings);
    let back = map::to_document(&root, &bins).unwrap();
    assert_eq!(
        names(&back.items[0]),
        ["PIN", "Remember", "Answer"].map(String::from)
    );

    // Sorted already: nothing to note.
    let mut sorted = item;
    sorted.fields.sort_by(|a, b| a.name.cmp(&b.name));
    doc.items = vec![sorted.clone()];
    let (root, _) = map::from_document(&doc).unwrap();
    let text = passw0rd_kdbx::xml::to_store(&root);
    assert!(!text.contains("Passw0rd.FieldOrder"), "{text}");
}

/// KeePassXC's "hide from the browser extension", on entries and inherited down groups.
#[test]
fn browser_hidden_follows_keepassxc() {
    let uuid = |n: u8| passw0rd_crypto::b64::encode(&[n; 16]);
    let hide = |v: &str| {
        format!(
            "<CustomData><Item><Key>BrowserHideEntry</Key><Value>{v}</Value></Item></CustomData>"
        )
    };
    let entry = |n: u8, title: &str, extra: &str| {
        format!(
            "<Entry><UUID>{}</UUID><String><Key>Title</Key><Value>{title}</Value></String>{extra}</Entry>",
            uuid(n)
        )
    };
    let xml = format!(
        "<KeePassFile><Meta><DatabaseName>Hide</DatabaseName></Meta><Root>\
         <Group><UUID>{root}</UUID><Name>Root</Name>{shown}{hidden}\
         <Group><UUID>{g1}</UUID><Name>Private</Name>{hide_true}{private}\
         <Group><UUID>{g2}</UUID><Name>Deeper</Name>{deeper}</Group>\
         <Group><UUID>{g3}</UUID><Name>Shared</Name>{hide_false}{shared}</Group>\
         </Group></Group></Root></KeePassFile>",
        root = uuid(100),
        g1 = uuid(101),
        g2 = uuid(102),
        g3 = uuid(103),
        hide_true = hide("true"),
        hide_false = hide("false"),
        shown = entry(1, "Shown", ""),
        hidden = entry(2, "Hidden itself", &hide("true")),
        private = entry(3, "In Private", ""),
        deeper = entry(4, "Deeper", ""),
        shared = entry(5, "Shared", &hide("true")),
    );
    let (root, bins) = format::read_xml_export(&xml).unwrap();
    let mut doc = map::to_document(&root, &bins).unwrap();
    // A folder made in Passw0rd inside the hidden one inherits it.
    let private = doc
        .folders
        .iter()
        .find(|f| f.name == "Private")
        .unwrap()
        .id
        .clone();
    doc.folders.push(Folder {
        id: "new-folder".into(),
        name: "Private/New".into(),
        revision_date: 0,
    });
    let mut added = sample_items("new-folder").remove(0);
    added.name = "Added".into();
    doc.items.push(added);
    assert!(!private.is_empty());

    let names = |doc: &passw0rd_kdbx::VaultDocument| {
        let hidden = map::browser_hidden(doc);
        let mut n: Vec<String> = doc
            .items
            .iter()
            .filter(|i| hidden.contains(&i.id))
            .map(|i| i.name.clone())
            .collect();
        n.sort();
        n
    };
    let want = ["Added", "Deeper", "Hidden itself", "In Private"].map(String::from);
    assert_eq!(names(&doc), want);
    // The settings are written back, so they still hide after a save.
    let (root, bins) = map::from_document(&doc).unwrap();
    assert_eq!(names(&map::to_document(&root, &bins).unwrap()), want);
}

/// A recycle bin the file turns off stays off, even when an item is written as trashed.
#[test]
fn a_disabled_recycle_bin_stays_disabled() {
    let xml = format!(
        "<KeePassFile><Meta><DatabaseName>NoBin</DatabaseName>\
         <RecycleBinEnabled>False</RecycleBinEnabled></Meta><Root>\
         <Group><UUID>{}</UUID><Name>Root</Name></Group></Root></KeePassFile>",
        passw0rd_crypto::b64::encode(&[9; 16])
    );
    let (root, bins) = format::read_xml_export(&xml).unwrap();
    let mut doc = map::to_document(&root, &bins).unwrap();
    assert!(!map::recycle_bin_enabled(&doc));
    let mut item = sample_items("").remove(0);
    item.deleted_date = 1_700_000_000_000;
    doc.items.push(item);
    let (root, bins) = map::from_document(&doc).unwrap();
    let meta = root.child("Meta").unwrap();
    assert_eq!(meta.child_text("RecycleBinEnabled"), "False");
    let back = map::to_document(&root, &bins).unwrap();
    assert!(!map::recycle_bin_enabled(&back));
    assert_ne!(back.items[0].deleted_date, 0, "still trashed, not lost");

    // Without the setting, and documents that aren't KeePass databases: on.
    assert!(map::recycle_bin_enabled(&map::new_document(
        "Bin",
        1_700_000_000_000,
        [8; 16]
    )));
    assert!(map::recycle_bin_enabled(
        &passw0rd_kdbx::VaultDocument::default()
    ));
}

fn group_named<'a>(
    g: &'a passw0rd_kdbx::xml::Element,
    name: &str,
) -> Option<&'a passw0rd_kdbx::xml::Element> {
    g.children_named("Group")
        .find(|c| c.child_text("Name") == name)
}

fn entry_titles(g: &passw0rd_kdbx::xml::Element) -> Vec<String> {
    g.children_named("Entry")
        .map(|e| {
            e.children_named("String")
                .find(|s| s.child_text("Key") == "Title")
                .map(|s| s.child_text("Value"))
                .unwrap_or_default()
        })
        .collect()
}

/// Deleting a folder deletes the group as KeePass does: into the recycle bin with what's in it.
#[test]
fn deleting_a_folder_moves_the_group_to_the_recycle_bin() {
    let now = 1_700_000_000_000;
    let mut doc = map::new_document("Groups", now, [5; 16]);
    let folder = |id: &str, name: &str| Folder {
        id: id.into(),
        name: name.into(),
        revision_date: now,
    };
    doc.folders = vec![
        folder("11111111-0000-0000-0000-000000000001", "Work"),
        folder("11111111-0000-0000-0000-000000000002", "Work/Servers"),
        folder(
            "11111111-0000-0000-0000-000000000003",
            "Work/Servers/Old/Older",
        ),
        folder("11111111-0000-0000-0000-000000000004", "Home"),
    ];
    let item = |n: u8, name: &str, folder: &str| {
        let mut i = sample_items(folder).remove(0);
        i.id = format!("22222222-0000-0000-0000-0000000000{n:02}");
        i.name = name.into();
        i
    };
    let mut gone_before = item(4, "Deleted before", &doc.folders[0].id);
    gone_before.deleted_date = now - 1000;
    doc.items = vec![
        item(1, "Laptop", &doc.folders[0].id),
        item(2, "Web server", &doc.folders[1].id),
        item(3, "Mainframe", &doc.folders[2].id),
        item(5, "Router", &doc.folders[3].id),
        gone_before,
    ];
    let work = doc.folders[0].id.clone();
    map::delete_group(&mut doc, &work, now + 5000).unwrap();
    assert_eq!(
        doc.folders
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        ["Home"]
    );
    let trashed: Vec<&str> = doc
        .items
        .iter()
        .filter(|i| i.deleted_date != 0)
        .map(|i| i.name.as_str())
        .collect();
    assert_eq!(
        trashed,
        ["Laptop", "Web server", "Mainframe", "Deleted before"]
    );

    // In the file: the group tree inside the bin, entries in their groups.
    let (root, bins) = map::from_document(&doc).unwrap();
    let top = root.child("Root").unwrap().child("Group").unwrap();
    let bin = group_named(top, "Recycle Bin").unwrap();
    let meta = root.child("Meta").unwrap();
    assert_eq!(meta.child_text("RecycleBinUUID"), bin.child_text("UUID"));
    assert!(group_named(top, "Work").is_none());
    let moved = group_named(bin, "Work").unwrap();
    assert_eq!(
        moved.child_text("PreviousParentGroup"),
        top.child_text("UUID")
    );
    assert_eq!(entry_titles(moved), ["Laptop"]);
    let servers = group_named(moved, "Servers").unwrap();
    assert_eq!(entry_titles(servers), ["Web server"]);
    // "Work/Servers/Old" was never a folder of its own: "Older" sits under "Servers".
    assert_eq!(
        entry_titles(group_named(servers, "Older").unwrap()),
        ["Mainframe"]
    );
    assert_eq!(entry_titles(bin), ["Deleted before"]);

    // Read back the same, and emptying the bin empties its groups too.
    let mut back = map::to_document(&root, &bins).unwrap();
    assert_eq!(back.folders.len(), 1);
    assert_eq!(back.items.iter().filter(|i| i.deleted_date != 0).count(), 4);
    passw0rd_vault::document::purge_trash(&mut back, false);
    map::empty_bin(&mut back, now + 9000);
    let (root, _) = map::from_document(&back).unwrap();
    let top = root.child("Root").unwrap().child("Group").unwrap();
    let bin = group_named(top, "Recycle Bin").unwrap();
    assert_eq!(bin.children_named("Group").count(), 0);
    assert_eq!(bin.children_named("Entry").count(), 0);
    let deleted = root.child("Root").unwrap().child("DeletedObjects").unwrap();
    assert_eq!(deleted.children_named("DeletedObject").count(), 4 + 3);

    // With the bin turned off it is all deleted for good.
    let mut doc = map::new_document("NoBin", now, [6; 16]);
    let meta = doc.extensions.get_mut(map::EXT_META).unwrap();
    *meta = meta.replace(
        "<RecycleBinEnabled>True</RecycleBinEnabled>",
        "<RecycleBinEnabled>False</RecycleBinEnabled>",
    );
    doc.folders = vec![folder("11111111-0000-0000-0000-000000000001", "Work")];
    doc.items = vec![item(1, "Laptop", &doc.folders[0].id)];
    map::delete_group(&mut doc, "11111111-0000-0000-0000-000000000001", now).unwrap();
    assert!(doc.folders.is_empty() && doc.items.is_empty());
    assert_eq!(doc.tombstones.len(), 2);
    assert!(!doc.extensions.contains_key(map::EXT_BIN));
}

/// KeePass's expiry is the item's `expiry_date`; turning it off keeps the stored time, as
/// KeePass does.
#[test]
fn expiry_round_trips() {
    let mut doc = map::new_document("Expiry", 1_700_000_000_000, [4; 16]);
    let mut item = sample_items("").remove(0);
    item.expiry_date = 1_800_000_000_000;
    doc.items.push(item);
    let (root, bins) = map::from_document(&doc).unwrap();
    let mut back = map::to_document(&root, &bins).unwrap();
    assert_eq!(back.items[0].expiry_date, 1_800_000_000_000);

    back.items[0].expiry_date = 0;
    let (root, bins) = map::from_document(&back).unwrap();
    let text = passw0rd_kdbx::xml::to_store(&root);
    assert!(text.contains("<Expires>False</Expires>"), "{text}");
    let back = map::to_document(&root, &bins).unwrap();
    assert_eq!(back.items[0].expiry_date, 0);
    let mut again = back.clone();
    again.items[0].expiry_date = 1_900_000_000_000;
    let (root, bins) = map::from_document(&again).unwrap();
    assert_eq!(
        map::to_document(&root, &bins).unwrap().items[0].expiry_date,
        1_900_000_000_000
    );
}

#[test]
fn edits_keep_history_and_external_changes_merge() {
    let dir = tempdir();
    let path = dir.join("merge.kdbx");
    let mut a = KdbxVault::create(&path, "M", key("pw", None), None).unwrap();
    let items = sample_items("");
    a.modify(|doc| {
        doc.items.push(items[0].clone());
        Ok(())
    })
    .unwrap();
    // Change the password: the old version goes to the KeePass history.
    a.modify(|doc| {
        let i = &mut doc.items[0];
        if let Some(Data::Login(l)) = &mut i.data {
            l.password = "new password".into();
        }
        i.revision_date = 1_700_000_300_000;
        Ok(())
    })
    .unwrap();
    let doc = a.doc().unwrap();
    assert!(doc.items[0].extensions.contains_key(map::EXT_HISTORY));
    assert_eq!(
        doc.items[0].password_history[0].password,
        "s3cret \u{1F511}"
    );

    // A second session (another device) adds an item.
    let mut b = KdbxVault::open(&path, None).unwrap();
    b.unlock(key("pw", None)).unwrap();
    b.modify(|doc| {
        let mut other = items[0].clone();
        other.id = "0b8f6a52-7d55-4e8e-9d55-0c3b5b8b1e09".into();
        other.name = "From B".into();
        other.extensions.clear();
        doc.items.push(other);
        Ok(())
    })
    .unwrap();

    // The first session notices, merges, and has both.
    assert!(a.sync().unwrap());
    let names: Vec<&str> = a
        .doc()
        .unwrap()
        .items
        .iter()
        .map(|i| i.name.as_str())
        .collect();
    assert!(
        names.contains(&"From B") && names.contains(&"Example"),
        "{names:?}"
    );
    // Nothing left to write: a second sync is quiet.
    assert!(!a.sync().unwrap());
}

/// KeePassXC's "decryption time": the KDF benchmarked to it, the choice kept in `Meta` under
/// KeePassXC's key, and dropped when parameters are set by hand.
#[test]
fn decryption_time_is_benchmarked_and_kept_as_keepassxc_keeps_it() {
    use passw0rd_kdbx::cipher::Cipher;
    use passw0rd_kdbx::kdf::Kdf;
    let dir = tempdir();
    let path = dir.join("time.kdbx");
    let mut settings = format::Settings::new_default().unwrap();
    settings.kdf = Kdf::new_default().unwrap().benchmarked(300).unwrap();
    let v = KdbxVault::create_with(&path, "T", key("pw", None), None, settings, Some(300)).unwrap();
    assert_eq!(v.decryption_time().unwrap(), Some(300));

    let mut fresh = KdbxVault::open(&path, None).unwrap();
    let start = std::time::Instant::now();
    fresh.unlock(key("pw", None)).unwrap();
    let ms = start.elapsed().as_millis();
    assert!(
        (75..1200).contains(&ms),
        "{ms} ms to open, benchmarked for 300"
    );
    assert_eq!(fresh.decryption_time().unwrap(), Some(300));
    assert_eq!(
        map::meta_custom_data(fresh.doc().unwrap(), "KPXC_DECRYPTION_TIME_PREFERENCE").as_deref(),
        Some("300")
    );

    // Parameters set by hand: no decryption time any more.
    let mut s = fresh.settings().unwrap().clone();
    s.cipher = Cipher::ChaCha20;
    fresh.set_encryption(s, None).unwrap();
    assert_eq!(fresh.decryption_time().unwrap(), None);
    let mut again = KdbxVault::open(&path, None).unwrap();
    again.unlock(key("pw", None)).unwrap();
    assert_eq!(again.settings().unwrap().cipher, Cipher::ChaCha20);
    assert_eq!(again.decryption_time().unwrap(), None);
}

#[test]
fn hardware_key_response_joins_the_composite() {
    let dir = tempdir();
    let path = dir.join("cr.kdbx");
    let secret = b"0123456789abcdefghij".to_vec();
    let responder = |secret: Vec<u8>| -> passw0rd_kdbx::key::Responder {
        Box::new(move |challenge: &[u8]| {
            Ok(passw0rd_crypto::Zeroizing::new(
                hmac_sha1(&secret, challenge).to_vec(),
            ))
        })
    };
    let k = key("pw", None).with_responder(responder(secret.clone()));
    KdbxVault::create(&path, "CR", k, None).unwrap();

    let mut v = KdbxVault::open(&path, None).unwrap();
    assert!(matches!(
        v.unlock(key("pw", None)).unwrap_err(),
        VaultError::Authentication
    ));
    let wrong = key("pw", None).with_responder(responder(b"another secret 12345".to_vec()));
    assert!(v.unlock(wrong).is_err());
    v.unlock(key("pw", None).with_responder(responder(secret)))
        .unwrap();
    assert!(v.quick_unlock_secret().unwrap().is_none());
}

#[test]
fn rejects_keepass1_and_garbage() {
    let mut kdb = vec![0x03, 0xD9, 0xA2, 0x9A, 0x65, 0xFB, 0x4B, 0xB5];
    kdb.extend_from_slice(&[0; 64]);
    assert!(matches!(
        format::probe(&kdb).unwrap_err(),
        VaultError::Unsupported(_)
    ));
    assert!(format::probe(b"not a database at all").is_err());
}

/// HMAC-SHA1 (what a YubiKey slot computes), for the challenge-response test.
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    k[..key.len()].copy_from_slice(key);
    let mut inner = Vec::new();
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = passw0rd_crypto::sha1(&inner);
    let mut outer = Vec::new();
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    passw0rd_crypto::sha1(&outer)
}

fn tempdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "passw0rd-kdbx-{}",
        u64::from_le_bytes(passw0rd_crypto::random_array().unwrap())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}
