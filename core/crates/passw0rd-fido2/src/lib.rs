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
//! Windows decodes the CTAP requests (see `passw0rd-win`); this crate encodes the CBOR responses
//! and the parts that are CBOR inside them (public keys, getInfo) via [`cbor`].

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

/// The CTAP2 `authenticatorGetInfo` response (without the status byte) that Windows shows
/// relying parties: FIDO 2.0/2.1, Passw0rd's AAGUID, discoverable credentials, user presence and
/// verification, ES256, and an "internal" transport.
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
        (Value::Int(9), Value::Array(vec![t("internal")])),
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
}
