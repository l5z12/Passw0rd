//! Every importer survives hostile input (random bytes, broken CSV / JSON / zip) without
//! panicking. (The nightly fuzz target `core/fuzz/fuzz_targets/importers.rs` does the same at
//! scale.)

use passw0rd_interchange::{Format, detect, import};
use proptest::prelude::*;

const SEEDS: &[&str] = &[
    "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nf,1,login,n,,a: b,0,https://x,u,p,\n",
    "url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,\"NoteType:Credit Card\nNumber:1\",n,g,1\n",
    "{\"encrypted\":false,\"folders\":[{\"id\":\"1\",\"name\":\"f\"}],\"items\":[{\"type\":1,\"name\":\"n\",\"folderId\":\"1\",\"login\":{\"uris\":[{\"uri\":\"u\",\"match\":3}]}}]}",
    "{\"encrypted\":true,\"passwordProtected\":true,\"salt\":\"c2FsdA==\",\"kdfType\":0,\"kdfIterations\":5000,\"encKeyValidation_DO_NOT_EDIT\":\"2.AAAA|BBBB|CCCC\",\"data\":\"2.AAAA|BBBB|CCCC\"}",
    "{\"version\":\"1\",\"encrypted\":false,\"vaults\":{\"v\":{\"name\":\"x\",\"items\":[{\"state\":1,\"data\":{\"type\":\"creditCard\",\"metadata\":{\"name\":\"c\"},\"content\":{\"expirationDate\":\"2027-1\"}}}]}}}",
    "{\"folders\":[],\"items\":[{\"title\":\"t\",\"category\":\"creditcard\",\"fields\":[{\"type\":\"ccExpiry\",\"value\":\"1/2\"}]}]}",
    "<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID></Entry></Group></Root></KeePassFile>",
];

fn all(data: &[u8]) {
    let _ = detect(data);
    for f in Format::ALL {
        let _ = import(f, data, Some(b"password"));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn random_bytes(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
        all(&data);
    }

    #[test]
    fn mutated_seeds(seed in 0..SEEDS.len(), edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6), cut in any::<prop::sample::Index>()) {
        let mut bytes = SEEDS[seed].as_bytes().to_vec();
        for (at, value) in edits {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        let keep = cut.index(bytes.len() + 1);
        bytes.truncate(keep);
        all(&bytes);
    }

    #[test]
    fn random_zip_entries(name in "[a-z/.]{1,20}", body in proptest::collection::vec(any::<u8>(), 0..300)) {
        // A stored (uncompressed) single-entry archive with random content and name.
        let mut z = b"PK\x03\x04".to_vec();
        z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(body.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&body);
        let cd = z.len() as u32;
        let mut c = b"PK\x01\x02".to_vec();
        c.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        c.extend_from_slice(&(body.len() as u32).to_le_bytes());
        c.extend_from_slice(&(body.len() as u32).to_le_bytes());
        c.extend_from_slice(&(name.len() as u16).to_le_bytes());
        c.extend_from_slice(&[0; 12]);
        c.extend_from_slice(&0u32.to_le_bytes());
        c.extend_from_slice(name.as_bytes());
        let len = c.len() as u32;
        z.extend_from_slice(&c);
        z.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&cd.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        all(&z);
    }
}
