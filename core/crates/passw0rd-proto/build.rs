//! Compiles `proto/passw0rd/v1/*.proto` with the pure-Rust `protox` compiler (no protoc needed).

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../../proto").canonicalize()?;
    let package_dir = proto_root.join("passw0rd").join("v1");

    let mut files = Vec::new();
    for entry in std::fs::read_dir(&package_dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "proto") {
            println!("cargo:rerun-if-changed={}", path.display());
            files.push(path);
        }
    }
    files.sort();
    println!("cargo:rerun-if-changed={}", package_dir.display());

    let fds = protox::compile(&files, [&proto_root])?;
    prost_build::Config::new().compile_fds(fds)?;
    Ok(())
}
