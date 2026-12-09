//! Cross-implementation known-answer tests: vectors.txt was produced by .NET / Windows CNG
//! (tools/gen-crypto-vectors.ps1), an implementation independent of aws-lc-rs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use passw0rd_crypto::bitwarden::{self, HashPurpose, Kdf};
use passw0rd_crypto::encstring::EncString;
use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{CryptoError, ProtectedKey, aead, kdf};

fn vectors() -> HashMap<String, String> {
    include_str!("vectors.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())))
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn bitwarden_pbkdf2_master_key_hashes_and_stretch() {
    let v = vectors();
    let password = v["bw.password.utf8"].as_bytes();
    let kdf = Kdf::Pbkdf2 {
        iterations: v["bw.iterations"].parse().unwrap(),
    };
    // Mixed case and whitespace are normalized away before salting.
    let mk = bitwarden::derive_master_key(password, "  User@Example.COM ", &kdf).unwrap();
    mk.expose(|k| assert_eq!(k.as_slice(), hex(&v["bw.master_key"])));

    assert_eq!(
        bitwarden::master_password_hash(&mk, password, HashPurpose::ServerAuthorization).unwrap(),
        v["bw.server_hash.b64"]
    );
    assert_eq!(
        bitwarden::master_password_hash(&mk, password, HashPurpose::LocalAuthorization).unwrap(),
        v["bw.local_hash.b64"]
    );

    let stretched = bitwarden::stretch_master_key(&mk).unwrap();
    let bytes = stretched.to_bytes();
    assert_eq!(&bytes[..32], hex(&v["bw.stretched_enc"]));
    assert_eq!(&bytes[32..], hex(&v["bw.stretched_mac"]));
}

#[test]
fn kdf_bounds_are_enforced() {
    assert!(Kdf::Pbkdf2 { iterations: 1000 }.validate().is_err());
    assert!(
        Kdf::Argon2id {
            memory_mib: 8,
            iterations: 3,
            parallelism: 4
        }
        .validate()
        .is_err()
    );
    assert!(
        Kdf::Argon2id {
            memory_mib: 64,
            iterations: 3,
            parallelism: 4
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn encstring_type2_decrypts_cng_ciphertext_and_round_trips() {
    let v = vectors();
    let key =
        SymmetricKey::from_bytes(&[hex(&v["enc2.enc_key"]), hex(&v["enc2.mac_key"])].concat())
            .unwrap();
    let enc: EncString = v["enc2.string"].parse().unwrap();
    assert_eq!(
        enc.to_string(),
        v["enc2.string"],
        "parse/format is lossless"
    );
    assert_eq!(
        key.decrypt(&enc).unwrap().as_slice(),
        v["enc2.plain.utf8"].as_bytes()
    );

    let fresh = key.encrypt(b"round trip").unwrap();
    assert_eq!(key.decrypt(&fresh).unwrap().as_slice(), b"round trip");
}

#[test]
fn encstring_tampering_and_downgrade_are_rejected() {
    let v = vectors();
    let key =
        SymmetricKey::from_bytes(&[hex(&v["enc2.enc_key"]), hex(&v["enc2.mac_key"])].concat())
            .unwrap();
    let EncString::AesCbc256HmacSha256 { iv, data, mac } =
        v["enc2.string"].parse::<EncString>().unwrap()
    else {
        panic!("expected type 2");
    };

    let mut bad_mac = mac;
    bad_mac[0] ^= 1;
    let tampered = EncString::AesCbc256HmacSha256 {
        iv,
        data: data.clone(),
        mac: bad_mac,
    };
    assert_eq!(key.decrypt(&tampered), Err(CryptoError::Decrypt));

    let mut bad_data = data.clone();
    bad_data[0] ^= 1;
    let tampered = EncString::AesCbc256HmacSha256 {
        iv,
        data: bad_data,
        mac,
    };
    assert_eq!(key.decrypt(&tampered), Err(CryptoError::Decrypt));

    // MAC stripping: a type-0 string must not be accepted by a key that has a MAC key.
    let stripped = EncString::AesCbc256 { iv, data };
    assert_eq!(key.decrypt(&stripped), Err(CryptoError::Decrypt));

    // And a MAC-less key cannot produce unauthenticated ciphertext.
    let legacy = SymmetricKey::from_bytes(&hex(&v["enc2.enc_key"])).unwrap();
    assert!(legacy.encrypt(b"x").is_err());
}

#[test]
fn hkdf_matches_cng() {
    let v = vectors();
    let mut out = [0u8; 32];
    kdf::hkdf_sha256(
        &hex(&v["hkdf.ikm"]),
        &hex(&v["hkdf.salt"]),
        &hex(&v["hkdf.info"]),
        &mut out,
    )
    .unwrap();
    assert_eq!(out.as_slice(), hex(&v["hkdf.okm"]));
}

#[test]
fn chacha20poly1305_matches_cng() {
    let v = vectors();
    let key = ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&hex(&v["chacha.key"])));
    let nonce: [u8; 12] = hex(&v["chacha.nonce"]).try_into().unwrap();
    let aad = hex(&v["chacha.aad"]);
    let sealed = aead::seal(&key, &nonce, &aad, &hex(&v["chacha.plain"])).unwrap();
    assert_eq!(sealed, hex(&v["chacha.sealed"]));
    assert_eq!(
        aead::open(&key, &nonce, &aad, &sealed).unwrap().as_slice(),
        hex(&v["chacha.plain"])
    );
    let mut bad = sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        aead::open(&key, &nonce, &aad, &bad),
        Err(CryptoError::Decrypt)
    );
    assert_eq!(
        aead::open(&key, &nonce, b"other aad", &sealed),
        Err(CryptoError::Decrypt)
    );
}

#[test]
fn rsa_oaep_decrypts_cng_ciphertexts_and_round_trips() {
    let v = vectors();
    let private = RsaPrivateKey::from_pkcs8(&hex(&v["rsa.pkcs8"])).unwrap();
    let plain = hex(&v["rsa.plain"]);
    for key in ["rsa.enc4", "rsa.enc3"] {
        let enc: EncString = v[key].parse().unwrap();
        assert_eq!(enc.to_string(), v[key]);
        assert_eq!(private.decrypt(&enc).unwrap().as_slice(), plain, "{key}");
    }
    let public = RsaPublicKey::from_spki(&hex(&v["rsa.spki"])).unwrap();
    let fresh = public.encrypt_sha1(b"org key").unwrap();
    assert_eq!(private.decrypt(&fresh).unwrap().as_slice(), b"org key");
}
