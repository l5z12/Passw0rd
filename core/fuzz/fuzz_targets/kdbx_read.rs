#![no_main]
//! Any bytes as a KDBX file, with a fixed key: parsing must fail cleanly, never panic.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = passw0rd_kdbx::format::probe(data);
    if let Ok(mut key) = passw0rd_kdbx::key::CompositeKey::new(Some(b"fuzz"), None) {
        let _ = passw0rd_kdbx::format::read(data, &mut key);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = passw0rd_kdbx::format::read_xml_export(text);
        let _ = passw0rd_kdbx::xml::parse_plain(text);
    }
    let _ = passw0rd_kdbx::key::key_file_key(data);
});
