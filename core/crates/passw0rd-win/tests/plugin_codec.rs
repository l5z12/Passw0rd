//! The passkey provider codec in this Windows' webauthn.dll: decoding CTAP2 requests and encoding
//! responses. Nothing is registered and no prompt appears; skipped where the API is missing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use passw0rd_fido2::cbor::{self, Value};
use passw0rd_win::plugin;

fn t(s: &str) -> Value {
    Value::text(s)
}

fn make_credential_request() -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (Value::Int(1), Value::Bytes(vec![0x11; 32])),
        (
            Value::Int(2),
            Value::Map(vec![(t("id"), t("example.com")), (t("name"), t("Example"))]),
        ),
        (
            Value::Int(3),
            Value::Map(vec![
                (t("id"), Value::Bytes(vec![1, 2, 3])),
                (t("name"), t("alice@example.com")),
                (t("displayName"), t("Alice")),
            ]),
        ),
        (
            Value::Int(4),
            Value::Array(vec![
                Value::Map(vec![
                    (t("alg"), Value::Int(-7)),
                    (t("type"), t("public-key")),
                ]),
                Value::Map(vec![
                    (t("alg"), Value::Int(-257)),
                    (t("type"), t("public-key")),
                ]),
            ]),
        ),
        (
            Value::Int(5),
            Value::Array(vec![Value::Map(vec![
                (t("id"), Value::Bytes(vec![0xaa, 0xbb])),
                (t("type"), t("public-key")),
            ])]),
        ),
        (
            Value::Int(7),
            Value::Map(vec![
                (t("rk"), Value::Bool(true)),
                (t("uv"), Value::Bool(false)),
            ]),
        ),
    ]))
}

fn get_assertion_request() -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (Value::Int(1), t("example.com")),
        (Value::Int(2), Value::Bytes(vec![0x22; 32])),
        (
            Value::Int(3),
            Value::Array(vec![Value::Map(vec![
                (t("id"), Value::Bytes(vec![9, 8, 7])),
                (t("type"), t("public-key")),
            ])]),
        ),
        (
            Value::Int(5),
            Value::Map(vec![(t("uv"), Value::Bool(true))]),
        ),
    ]))
}

/// Decodes `request` as Windows' decoder accepts it: with or without the CTAP command byte.
fn decode<T>(request: &[u8], command: u8, f: fn(&[u8]) -> Result<T, plugin::PluginError>) -> T {
    match f(request) {
        Ok(v) => {
            eprintln!("decoded without the command byte");
            v
        }
        Err(plain) => {
            let framed = [&[command][..], request].concat();
            f(&framed).unwrap_or_else(|e| panic!("neither framing decodes: {plain} / {e}"))
        }
    }
}

#[test]
fn decodes_requests_and_encodes_responses() {
    if !plugin::available() {
        eprintln!("skipped: this Windows has no passkey provider API");
        return;
    }
    let make = decode(
        &make_credential_request(),
        0x01,
        plugin::decode_make_credential,
    );
    assert_eq!(make.rp_id, "example.com");
    assert_eq!(make.rp_name, "Example");
    assert_eq!(make.user_id, [1, 2, 3]);
    assert_eq!(make.user_name, "alice@example.com");
    assert_eq!(make.user_display_name, "Alice");
    assert_eq!(make.client_data_hash, [0x11; 32]);
    assert_eq!(make.algorithms, [-7, -257]);
    assert_eq!(make.exclude, [vec![0xaa, 0xbb]]);
    assert_eq!(make.resident_key, Some(true));
    assert_eq!(make.user_verification, Some(false));

    let get = decode(&get_assertion_request(), 0x02, plugin::decode_get_assertion);
    assert_eq!(get.rp_id, "example.com");
    assert_eq!(get.client_data_hash, [0x22; 32]);
    assert_eq!(get.allow, [vec![9, 8, 7]]);
    assert_eq!(get.user_verification, Some(true));

    assert!(plugin::decode_make_credential(b"\xff\x00garbage").is_err());

    // The make-credential response: {fmt, authData, attStmt}, without a CTAP status byte.
    let made = passw0rd_fido2::passkey::register(
        &passw0rd_fido2::passkey::NewPasskey {
            rp_id: "example.com",
            rp_name: "Example",
            user_id: &[1, 2, 3],
            user_name: "alice@example.com",
            user_display_name: "Alice",
            discoverable: true,
        },
        true,
        0,
    )
    .unwrap();
    let auth_data = made.auth_data;
    let encoded = plugin::encode_make_credential_response(&auth_data, true).unwrap();
    eprintln!(
        "make-credential response: {:02x?}",
        &encoded[..encoded.len().min(16)]
    );
    // A plugin response is the bare map (Windows' decoder fails on a leading status byte) and
    // matches passw0rd-fido2's CBOR encoder byte-for-byte.
    assert_eq!(encoded[0], 0xa3);
    assert_eq!(
        encoded,
        passw0rd_fido2::make_credential_response(&auth_data)
    );
    assert_eq!(
        plugin::encode_make_credential_response(&auth_data, false).unwrap(),
        encoded
    );
    let response = cbor::decode(&encoded).unwrap();
    assert_eq!(response.get_int(1), Some(&t("none")));
    assert_eq!(response.get_int(2).unwrap().as_bytes().unwrap(), auth_data);
    assert_eq!(response.get_int(3), Some(&Value::Map(Vec::new())));
}

#[test]
fn state_of_an_unregistered_provider() {
    if !plugin::available() {
        return;
    }
    // A random class ID nobody registered.
    assert_eq!(
        plugin::state(0x5f0c_31f6_8e1d_4b8f_a0f3_9f2e_42b1_c7d9).unwrap(),
        None
    );
}
