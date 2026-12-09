#![no_main]
//! Any bytes into format detection and every importer.

use libfuzzer_sys::fuzz_target;
use passw0rd_interchange::{Format, detect, import};

fuzz_target!(|data: &[u8]| {
    let _ = detect(data);
    for f in Format::ALL {
        let _ = import(f, data, Some(b"fuzz"));
    }
});
