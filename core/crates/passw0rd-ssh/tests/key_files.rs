//! Key files as KeeAgent and KeePassXC read them: PEM RSA keys (plain and legacy-encrypted) and
//! passphrase-protected OpenSSH keys, opened with the entry's password.
#![allow(clippy::unwrap_used)]

use passw0rd_ssh::{FLAG_RSA_SHA2_256, SshError, agent, load, load_file};

const PEM: &str = include_str!("pem_rsa_key");
const PEM_AES128: &str = include_str!("pem_rsa_aes128_key");
const PEM_AES256: &str = include_str!("pem_rsa_aes256_key");
const PEM_DES3: &str = include_str!("pem_rsa_des3_key");
const PEM_PUB: &str = include_str!("pem_rsa_key.pub");
const ED: &str = include_str!("ed25519_passphrase_key");
const ED_PUB: &str = include_str!("ed25519_passphrase_key.pub");

/// The `type base64` part of a public key line.
fn public(line: &str) -> String {
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn pem_rsa_keys_plain_and_encrypted() {
    let plain = load_file(PEM, None, "me@id_rsa").unwrap();
    assert_eq!(public(&plain.public_openssh), public(PEM_PUB));
    assert_eq!(plain.comment, "me@id_rsa", "PEM keys carry no comment");
    for text in [PEM_AES128, PEM_AES256] {
        let key = load_file(text, Some("keepass"), "me@id_rsa").unwrap();
        assert_eq!(key.public_blob, plain.public_blob);
        let data = b"session data";
        let sig = key.sign(data, FLAG_RSA_SHA2_256).unwrap();
        assert!(agent::verify(&key.public_blob, data, &sig));
        assert_eq!(
            load_file(text, Some("wrong"), "x").unwrap_err(),
            SshError::Passphrase
        );
        assert_eq!(
            load_file(text, None, "x").unwrap_err(),
            SshError::Passphrase
        );
    }
    assert!(matches!(
        load_file(PEM_DES3, Some("keepass"), "x").unwrap_err(),
        SshError::Unsupported(_)
    ));
}

#[test]
fn openssh_keys_with_a_passphrase() {
    let key = load_file(ED, Some("keepass"), "fallback").unwrap();
    assert_eq!(public(&key.public_openssh), public(ED_PUB));
    assert_eq!(key.comment, "alice@laptop", "the key's own comment");
    let sig = key.sign(b"x", 0).unwrap();
    assert!(agent::verify(&key.public_blob, b"x", &sig));
    assert_eq!(
        load_file(ED, Some("nope"), "x").unwrap_err(),
        SshError::Passphrase
    );
    assert_eq!(load_file(ED, None, "x").unwrap_err(), SshError::Passphrase);
    // SSH key items (Bitwarden's format) still refuse protected keys.
    assert_eq!(load(ED, "x").unwrap_err(), SshError::Encrypted);
    // And an unprotected OpenSSH key needs no passphrase.
    let plain = load_file(include_str!("ec_test_key"), Some("ignored"), "ec").unwrap();
    assert_eq!(
        public(&plain.public_openssh),
        public(include_str!("ec_test_key.pub"))
    );
}
