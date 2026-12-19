//! Passw0rd's passkey authenticator.
//!
//! Passkeys live in the vaults as Bitwarden `fido2Credentials` (an ES256 key in PKCS#8, a
//! credential ID that is a UUID, the relying party and user), so a passkey made here works in
//! Bitwarden's apps and the other way round. This crate does the authenticator's part of
//! WebAuthn on them:
//! - [`passkey::register`] makes a new passkey and its authenticator data (attestation "none");
//! - [`passkey::sign`] answers a sign-in with an existing passkey;
//! - [`authenticator_info`] describes the authenticator to Windows (CTAP `authenticatorGetInfo`);
//! - [`operation_key`] checks the signature Windows puts on every request it sends to a passkey
//!   provider.
//!
//! This crate encodes the CBOR responses, decodes CTAP2 requests, and handles the CBOR structures
//! inside them (public keys, getInfo) via [`cbor`].

pub mod cbor;
pub mod operation_key;
pub mod passkey;

use cbor::Value;

/// Passw0rd's authenticator model ID (AAGUID): 877aaf80-54c9-4f40-af41-fd38cfa4fbfa.
pub const AAGUID: [u8; 16] = [
    0x87, 0x7a, 0xaf, 0x80, 0x54, 0xc9, 0x4f, 0x40, 0xaf, 0x41, 0xfd, 0x38, 0xcf, 0xa4, 0xfb, 0xfa,
];

/// COSE algorithm ES256 (ECDSA on P-256 with SHA-256), the only one Passw0rd makes.
pub const ES256: i64 = -7;

/// Authenticator data flags (WebAuthn §6.1).
pub mod flags {
    /// User present.
    pub const UP: u8 = 0x01;
    /// User verified.
    pub const UV: u8 = 0x04;
    /// Backup eligible: the passkey can be synced.
    pub const BE: u8 = 0x08;
    /// Backed up: the passkey is synced (vaults are).
    pub const BS: u8 = 0x10;
    /// Attested credential data included.
    pub const AT: u8 = 0x40;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed data: {0}")]
    Malformed(&'static str),
    #[error("not supported: {0}")]
    Unsupported(&'static str),
    #[error("the passkey is damaged: {0}")]
    BadPasskey(&'static str),
    #[error("the request's signature is not valid")]
    BadSignature,
    #[error(transparent)]
    Crypto(#[from] passw0rd_crypto::CryptoError),
}

pub type Result<T> = std::result::Result<T, Error>;

/// A decoded CTAP2 `authenticatorMakeCredential` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MakeCredentialRequest {
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub client_data_hash: Vec<u8>,
    /// COSE algorithms the relying party accepts, most preferred first (`None` only when
    /// `pubKeyCredParams` itself was empty, which WebAuthn L3 defaults to ES256/RS256;
    /// `Some(vec![])` means the RP sent entries none of which were supported `public-key` algs).
    pub algorithms: Option<Vec<i32>>,
    /// The user's existing credentials: holding one of them refuses the request.
    pub exclude: Vec<Vec<u8>>,
    /// The `rk` option (`None`: not given).
    pub resident_key: Option<bool>,
    /// The `uv` option (`None`: not given).
    pub user_verification: Option<bool>,
}

/// A decoded CTAP2 `authenticatorGetAssertion` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetAssertionRequest {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    /// The credentials the relying party accepts (`None`: any discoverable credential;
    /// `Some(ids)`: only credentials matching one of `ids`, never falling back to discoverable).
    pub allow: Option<Vec<Vec<u8>>>,
    pub user_verification: Option<bool>,
}

fn decode_ctap_map(encoded: &[u8], command: u8, keep_keys: &[i128]) -> Result<Value> {
    let payload = encoded.strip_prefix(&[command]).unwrap_or(encoded);
    cbor::decode_filtered_map(payload, keep_keys)
}

fn credential_ids(list: Option<&Value>) -> Result<Option<Vec<Vec<u8>>>> {
    let Some(list) = list else {
        return Ok(None);
    };
    let items = list
        .as_array()
        .ok_or(Error::Malformed("credential list must be an array"))?;
    if items.is_empty() {
        return Ok(None);
    }
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        let kind = item
            .get_text("type")
            .and_then(Value::as_text)
            .ok_or(Error::Malformed("credential descriptor missing type"))?;
        if kind != "public-key" {
            continue;
        }
        let id = item
            .get_text("id")
            .and_then(Value::as_bytes)
            .ok_or(Error::Malformed("credential descriptor missing id"))?;
        if !id.is_empty() {
            ids.push(id.to_vec());
        }
    }
    Ok(Some(ids))
}

fn option_bool(options: Option<&Value>, key: &str) -> Result<Option<bool>> {
    let Some(options) = options else {
        return Ok(None);
    };
    if !matches!(options, Value::Map(_)) {
        return Err(Error::Malformed("options must be a map"));
    }
    let Some(value) = options.get_text(key) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or(Error::Malformed("option value must be a boolean"))
}

/// Decodes a CTAP2 `authenticatorMakeCredential` request (with or without the leading `0x01`
/// command byte).
pub fn decode_make_credential(encoded: &[u8]) -> Result<MakeCredentialRequest> {
    let map = decode_ctap_map(encoded, 0x01, &[1, 2, 3, 4, 5, 7])?;
    let client_data_hash = map
        .get_int(1)
        .and_then(Value::as_bytes)
        .ok_or(Error::Malformed("missing clientDataHash"))?
        .to_vec();
    let rp = map.get_int(2).ok_or(Error::Malformed("missing rp"))?;
    let rp_id = rp
        .get_text("id")
        .and_then(Value::as_text)
        .ok_or(Error::Malformed("missing rp.id"))?
        .to_owned();
    let rp_name = rp
        .get_text("name")
        .and_then(Value::as_text)
        .unwrap_or_default()
        .to_owned();
    let user = map.get_int(3).ok_or(Error::Malformed("missing user"))?;
    let user_id = user
        .get_text("id")
        .and_then(Value::as_bytes)
        .ok_or(Error::Malformed("missing user.id"))?
        .to_vec();
    let user_name = user
        .get_text("name")
        .and_then(Value::as_text)
        .unwrap_or_default()
        .to_owned();
    let user_display_name = user
        .get_text("displayName")
        .and_then(Value::as_text)
        .unwrap_or_default()
        .to_owned();
    let params = map
        .get_int(4)
        .and_then(Value::as_array)
        .ok_or(Error::Malformed("missing pubKeyCredParams"))?;
    let algorithms = if params.is_empty() {
        None
    } else {
        let mut algs = Vec::with_capacity(params.len());
        for p in params {
            if p.get_text("type").and_then(Value::as_text) != Some("public-key") {
                continue;
            }
            if let Some(alg) = p
                .get_text("alg")
                .and_then(Value::as_int)
                .and_then(|v| i32::try_from(v).ok())
            {
                algs.push(alg);
            }
        }
        Some(algs)
    };
    let exclude = credential_ids(map.get_int(5))?.unwrap_or_default();
    let options = map.get_int(7);
    let resident_key = option_bool(options, "rk")?;
    let user_verification = option_bool(options, "uv")?;
    Ok(MakeCredentialRequest {
        rp_id,
        rp_name,
        user_id,
        user_name,
        user_display_name,
        client_data_hash,
        algorithms,
        exclude,
        resident_key,
        user_verification,
    })
}

/// Decodes a CTAP2 `authenticatorGetAssertion` request (with or without the leading `0x02`
/// command byte).
pub fn decode_get_assertion(encoded: &[u8]) -> Result<GetAssertionRequest> {
    let map = decode_ctap_map(encoded, 0x02, &[1, 2, 3, 5])?;
    let rp_id = map
        .get_int(1)
        .and_then(Value::as_text)
        .ok_or(Error::Malformed("missing rpId"))?
        .to_owned();
    let client_data_hash = map
        .get_int(2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Malformed("missing clientDataHash"))?
        .to_vec();
    let allow = credential_ids(map.get_int(3))?;
    let user_verification = option_bool(map.get_int(5), "uv")?;
    Ok(GetAssertionRequest {
        rp_id,
        client_data_hash,
        allow,
        user_verification,
    })
}

/// The CTAP2 `authenticatorGetInfo` response (without the status byte) that Windows shows
/// relying parties: FIDO 2.0/2.1, Passw0rd's AAGUID, discoverable credentials, user presence and
/// verification, ES256, and "internal" + "hybrid" transports (synced passkeys).
#[must_use]
pub fn authenticator_info() -> Vec<u8> {
    let t = Value::text;
    cbor::encode(&Value::Map(vec![
        (
            Value::Int(1),
            Value::Array(vec![t("FIDO_2_0"), t("FIDO_2_1")]),
        ),
        (Value::Int(3), Value::Bytes(AAGUID.to_vec())),
        (
            Value::Int(4),
            Value::Map(vec![
                (t("rk"), Value::Bool(true)),
                (t("up"), Value::Bool(true)),
                (t("uv"), Value::Bool(true)),
            ]),
        ),
        (
            Value::Int(9),
            Value::Array(vec![t("internal"), t("hybrid")]),
        ),
        (
            Value::Int(10),
            Value::Array(vec![Value::Map(vec![
                (t("alg"), Value::Int(ES256.into())),
                (t("type"), t("public-key")),
            ])]),
        ),
    ]))
}

/// A WebAuthn attestation object with attestation "none" (what a browser hands the relying party
/// after registering; Windows builds it itself from the authenticator data).
#[must_use]
pub fn attestation_object(auth_data: &[u8]) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (Value::text("fmt"), Value::text("none")),
        (Value::text("attStmt"), Value::Map(Vec::new())),
        (Value::text("authData"), Value::Bytes(auth_data.to_vec())),
    ]))
}

/// The CTAP2 `authenticatorMakeCredential` response for a passkey provider: attestation "none"
/// around `auth_data`, as a bare CBOR map with no leading CTAP status byte (matching Windows'
/// `WebAuthNEncodeMakeCredentialResponse`).
#[must_use]
pub fn make_credential_response(auth_data: &[u8]) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (Value::Int(1), Value::text("none")),
        (Value::Int(2), Value::Bytes(auth_data.to_vec())),
        (Value::Int(3), Value::Map(Vec::new())),
    ]))
}

/// The CTAP2 `authenticatorGetAssertion` response for a passkey provider: the map of credential,
/// authenticator data, signature, user (by ID) and the number of credentials (one: the user
/// already chose). No CTAP status byte: Windows decodes a plugin's response as the bare map and
/// fails on a leading 0x00 ("mismatched string type", error 0x8007070C in the browser).
#[must_use]
pub fn get_assertion_response(signed: &passkey::Signed) -> Vec<u8> {
    let t = Value::text;
    let mut entries = vec![
        (
            Value::Int(1),
            Value::Map(vec![
                (t("id"), Value::Bytes(signed.credential_id.clone())),
                (t("type"), t("public-key")),
            ]),
        ),
        (Value::Int(2), Value::Bytes(signed.auth_data.clone())),
        (Value::Int(3), Value::Bytes(signed.signature.clone())),
    ];
    if !signed.user_handle.is_empty() {
        entries.push((
            Value::Int(4),
            Value::Map(vec![(t("id"), Value::Bytes(signed.user_handle.clone()))]),
        ));
    }
    entries.push((Value::Int(5), Value::Int(1)));
    cbor::encode(&Value::Map(entries))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn get_info_shape() {
        let info = cbor::decode(&authenticator_info()).unwrap();
        assert_eq!(info.get_int(3).unwrap().as_bytes().unwrap(), AAGUID);
        let versions = info.get_int(1).unwrap().as_array().unwrap();
        assert!(versions.contains(&Value::text("FIDO_2_1")));
        let options = info.get_int(4).unwrap();
        assert_eq!(options.get_text("rk"), Some(&Value::Bool(true)));
        let transports = info.get_int(9).unwrap().as_array().unwrap();
        assert!(transports.contains(&Value::text("internal")));
        assert!(transports.contains(&Value::text("hybrid")));
        let alg = &info.get_int(10).unwrap().as_array().unwrap()[0];
        assert_eq!(alg.get_text("alg"), Some(&Value::Int(-7)));
        // Canonical CTAP order: the integer keys ascend.
        let Value::Map(entries) = info else { panic!() };
        let keys: Vec<_> = entries.iter().map(|(k, _)| k.as_int().unwrap()).collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn make_credential_response_shape() {
        let auth_data = vec![0xaa; 37];
        let r = make_credential_response(&auth_data);
        assert_eq!(r[0], 0xa3, "the bare map, no status byte");
        let map = cbor::decode(&r).unwrap();
        assert_eq!(map.get_int(1), Some(&Value::text("none")));
        assert_eq!(map.get_int(2).unwrap().as_bytes().unwrap(), auth_data);
        assert_eq!(map.get_int(3), Some(&Value::Map(Vec::new())));
    }

    #[test]
    fn assertion_response_shape() {
        let signed = passkey::Signed {
            credential_id: vec![1; 16],
            auth_data: vec![2; 37],
            signature: vec![3; 70],
            user_handle: vec![4; 8],
            new_counter: None,
        };
        let r = get_assertion_response(&signed);
        assert_eq!(r[0], 0xa5, "the bare map, no status byte");
        let map = cbor::decode(&r).unwrap();
        let cred = map.get_int(1).unwrap();
        assert_eq!(cred.get_text("id").unwrap().as_bytes().unwrap(), [1; 16]);
        assert_eq!(cred.get_text("type"), Some(&Value::text("public-key")));
        assert_eq!(
            map.get_int(4)
                .unwrap()
                .get_text("id")
                .unwrap()
                .as_bytes()
                .unwrap(),
            [4; 8]
        );
        assert_eq!(map.get_int(5), Some(&Value::Int(1)));
        // No user handle: no user entry.
        let r = get_assertion_response(&passkey::Signed {
            user_handle: Vec::new(),
            ..signed
        });
        assert_eq!(r[0], 0xa4);
    }

    #[test]
    fn aaguid_is_a_v4_uuid() {
        assert_eq!(AAGUID[6] >> 4, 4);
        assert_eq!(AAGUID[8] >> 6, 0b10);
    }

    #[test]
    fn decodes_ctap2_requests_with_or_without_command_byte() {
        let t = Value::text;
        let make_raw = cbor::encode(&Value::Map(vec![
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
        ]));
        for input in [make_raw.clone(), [&[0x01][..], &make_raw].concat()] {
            let make = decode_make_credential(&input).unwrap();
            assert_eq!(make.rp_id, "example.com");
            assert_eq!(make.rp_name, "Example");
            assert_eq!(make.user_id, [1, 2, 3]);
            assert_eq!(make.user_name, "alice@example.com");
            assert_eq!(make.user_display_name, "Alice");
            assert_eq!(make.client_data_hash, [0x11; 32]);
            assert_eq!(make.algorithms, Some(vec![-7, -257]));
            assert_eq!(make.exclude, [vec![0xaa, 0xbb]]);
            assert_eq!(make.resident_key, Some(true));
            assert_eq!(make.user_verification, Some(false));
        }

        let get_raw = cbor::encode(&Value::Map(vec![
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
        ]));
        for input in [get_raw.clone(), [&[0x02][..], &get_raw].concat()] {
            let get = decode_get_assertion(&input).unwrap();
            assert_eq!(get.rp_id, "example.com");
            assert_eq!(get.client_data_hash, [0x22; 32]);
            assert_eq!(get.allow, Some(vec![vec![9, 8, 7]]));
            assert_eq!(get.user_verification, Some(true));
        }

        // Unknown/extension keys containing CBOR tags and floats are skipped cleanly.
        let mut with_ext = vec![0xa3]; // 3-entry map
        with_ext.extend_from_slice(&cbor::encode(&Value::Int(1)));
        with_ext.extend_from_slice(&cbor::encode(&t("example.com")));
        with_ext.extend_from_slice(&cbor::encode(&Value::Int(2)));
        with_ext.extend_from_slice(&cbor::encode(&Value::Bytes(vec![0x22; 32])));
        // key 4 (extensions): { "f": float16(0.0), "t": tag(0, "x") }
        with_ext.extend_from_slice(&[
            0x04, 0xa2, 0x61, b'f', 0xf9, 0x00, 0x00, 0x61, b't', 0xc0, 0x61, b'x',
        ]);
        let ext_req = decode_get_assertion(&with_ext).unwrap();
        assert_eq!(ext_req.rp_id, "example.com");
        assert_eq!(ext_req.allow, None);

        // Non-empty allowList with only non-public-key entries stays Some(vec![]) (never widens
        // to discoverable credentials).
        let filtered_allow = cbor::encode(&Value::Map(vec![
            (Value::Int(1), t("example.com")),
            (Value::Int(2), Value::Bytes(vec![0x22; 32])),
            (
                Value::Int(3),
                Value::Array(vec![Value::Map(vec![
                    (t("id"), Value::Bytes(vec![1])),
                    (t("type"), t("other-kind")),
                ])]),
            ),
        ]));
        assert_eq!(
            decode_get_assertion(&filtered_allow).unwrap().allow,
            Some(Vec::new())
        );

        // Non-empty pubKeyCredParams with only non-public-key entries stays Some(vec![]) (never
        // falls back to ES256); genuinely empty pubKeyCredParams becomes None.
        let make_with_params = |params: Vec<Value>| {
            cbor::encode(&Value::Map(vec![
                (Value::Int(1), Value::Bytes(vec![0x11; 32])),
                (Value::Int(2), Value::Map(vec![(t("id"), t("example.com"))])),
                (
                    Value::Int(3),
                    Value::Map(vec![(t("id"), Value::Bytes(vec![1]))]),
                ),
                (Value::Int(4), Value::Array(params)),
            ]))
        };
        assert_eq!(
            decode_make_credential(&make_with_params(Vec::new()))
                .unwrap()
                .algorithms,
            None
        );
        assert_eq!(
            decode_make_credential(&make_with_params(vec![Value::Map(vec![
                (t("alg"), Value::Int(-7)),
                (t("type"), t("other-kind")),
            ])]))
            .unwrap()
            .algorithms,
            Some(Vec::new())
        );

        // Non-bool options are rejected.
        let bad_opt = cbor::encode(&Value::Map(vec![
            (Value::Int(1), t("example.com")),
            (Value::Int(2), Value::Bytes(vec![0x22; 32])),
            (Value::Int(5), Value::Map(vec![(t("uv"), Value::Int(1))])),
        ]));
        assert!(decode_get_assertion(&bad_opt).is_err());

        assert!(decode_make_credential(b"\xff\x00garbage").is_err());
        assert!(decode_get_assertion(b"\xff\x00garbage").is_err());
        assert!(decode_make_credential(&[]).is_err());
        assert!(decode_get_assertion(&[0x02]).is_err());
    }
}
