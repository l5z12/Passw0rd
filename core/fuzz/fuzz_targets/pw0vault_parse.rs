#![no_main]
//! Any bytes as a .pw0vault file header.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = passw0rd_vault::format::VaultFile::parse(data);
});
