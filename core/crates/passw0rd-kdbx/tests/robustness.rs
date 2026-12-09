//! Hostile input never panics: random bytes, and valid files with bytes changed. (The nightly
//! fuzz target `core/fuzz/fuzz_targets/kdbx_read.rs` does the same at scale.)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use passw0rd_crypto::raw::Argon2Variant;
use passw0rd_kdbx::format::{self, Database, Settings};
use passw0rd_kdbx::kdf::Kdf;
use passw0rd_kdbx::key::CompositeKey;
use passw0rd_kdbx::map;
use proptest::prelude::*;

fn key() -> CompositeKey {
    CompositeKey::new(Some(b"pw"), None).unwrap()
}

/// A small valid database with a cheap KDF.
fn sample() -> Vec<u8> {
    let mut doc = map::new_document("Fuzz", 1_700_000_000_000, [7; 16]);
    doc.items.push(passw0rd_proto::v1::Item {
        id: "0b8f6a52-7d55-4e8e-9d55-0c3b5b8b1e01".into(),
        name: "Entry".into(),
        notes: "notes".into(),
        ..Default::default()
    });
    let (root, binaries) = map::from_document(&doc).unwrap();
    let mut settings = Settings::new_default().unwrap();
    settings.kdf = Kdf::Argon2 {
        variant: Argon2Variant::Id,
        salt: vec![1; 32],
        memory: 1024 * 1024,
        iterations: 1,
        parallelism: 1,
        version: 0x13,
        secret: Vec::new(),
        associated: Vec::new(),
    };
    format::write(
        &Database {
            settings,
            root,
            binaries,
        },
        &mut key(),
    )
    .unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn random_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = format::probe(&data);
        let _ = format::read(&data, &mut key());
        let _ = passw0rd_kdbx::key::key_file_key(&data);
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = format::read_xml_export(text);
        }
    }

    #[test]
    fn mutated_valid_file(edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8)) {
        let mut bytes = sample();
        for (at, value) in edits {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        // Either it is still the same database (an edit that changed nothing) or it is refused.
        if let Ok(db) = format::read(&bytes, &mut key()) {
            map::to_document(&db.root, &db.binaries).unwrap();
        }
    }

    #[test]
    fn random_xml(text in r"\PC{0,400}") {
        let _ = passw0rd_kdbx::xml::parse_plain(&text);
        let wrapped = format!("<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{text}</Group></Root></KeePassFile>");
        if let Ok((root, bins)) = format::read_xml_export(&wrapped) {
            let _ = map::to_document(&root, &bins);
        }
    }
}
