//! Making and using passkeys in Bitwarden's format (a login item's `fido2Credentials`).
//!
//! Bitwarden's conventions, which Passw0rd follows so passkeys move between the apps:
//! - the credential ID is a UUID string whose 16 bytes are the raw ID (older passkeys: `b64.`
//!   and the raw ID in base64url);
//! - `keyValue` is the PKCS#8 private key in base64url; key type "public-key", algorithm "ECDSA",
//!   curve "P-256";
//! - `userHandle` is the relying party's user ID in base64url;
//! - the signature counter stays 0 (synced passkeys); a passkey that already counts goes up by
//!   one with every use;
//! - authenticator data flags: user present, user verified when it was, and backup eligible and
//!   backed up (vaults sync).

use passw0rd_crypto::{b64, ecdsa, sha256, uuid_v4};
use passw0rd_proto::v1::Fido2Credential;
use zeroize::Zeroizing;

use crate::cbor::{self, Value};
use crate::{AAGUID, ES256, Error, Result, flags};

/// What a relying party asks for when it registers a passkey.
#[derive(Debug, Clone, Default)]
pub struct NewPasskey<'a> {
    pub rp_id: &'a str,
    pub rp_name: &'a str,
    pub user_id: &'a [u8],
    pub user_name: &'a str,
    pub user_display_name: &'a str,
    /// A discoverable ("resident") credential, found without the relying party naming it.
    pub discoverable: bool,
}

/// A new passkey: what to store in the vault, and the authenticator data for the response.
#[derive(Debug)]
pub struct Registration {
    pub credential: Fido2Credential,
    pub credential_id: Vec<u8>,
    pub auth_data: Vec<u8>,
}

/// A sign-in answered with a passkey.
#[derive(Debug)]
pub struct Signed {
    pub credential_id: Vec<u8>,
    pub auth_data: Vec<u8>,
    /// Signature over `auth_data || client_data_hash` (ASN.1 DER for ECDSA, raw 64-byte for
    /// Ed25519, PKCS#1 v1.5 for RS256).
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
    /// The passkey's new counter, when it changed and must be saved (only for passkeys whose
    /// counter was already above 0).
    pub new_counter: Option<u32>,
}

/// The raw credential ID of a stored passkey (`None` if it is in neither of Bitwarden's forms).
#[must_use]
pub fn credential_id(c: &Fido2Credential) -> Option<Vec<u8>> {
    parse_credential_id(&c.credential_id)
}

fn parse_credential_id(id: &str) -> Option<Vec<u8>> {
    let id = id.trim();
    if let Some(b64) = id.strip_prefix("b64.") {
        return b64::decode_lenient(b64)
            .map(|v| v.to_vec())
            .filter(|v| !v.is_empty());
    }
    let bytes = id.as_bytes();
    let hex: Vec<u8> = if bytes.len() == 36 && [8, 13, 18, 23].iter().all(|&i| bytes[i] == b'-') {
        bytes
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| (![8, 13, 18, 23].contains(&i)).then_some(b))
            .collect()
    } else if bytes.len() == 32 {
        bytes.to_vec()
    } else {
        return None;
    };
    if hex.len() != 32 {
        return None;
    }
    let nibble = |c: u8| (c as char).to_digit(16);
    hex.as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| u8::try_from(nibble(hi)? * 16 + nibble(lo)?).ok())
        .collect()
}

/// Whether an incoming relying-party ID is syntactically valid (non-empty, DNS length bound,
/// no leading/trailing dot, no whitespace or control characters).
#[must_use]
pub fn is_valid_rp_id(rp_id: &str) -> bool {
    !rp_id.is_empty()
        && rp_id.len() <= 253
        && !rp_id.starts_with('.')
        && !rp_id.ends_with('.')
        && !rp_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

/// Normalizes a stored relying-party ID for comparison and Windows registration: trimmed,
/// without a trailing DNS root dot, lowercased. Returns empty if not a valid RP ID.
#[must_use]
pub fn normalize_rp_id(rp_id: &str) -> String {
    let trimmed = rp_id.trim();
    let norm = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if !is_valid_rp_id(norm) {
        return String::new();
    }
    norm.to_ascii_lowercase()
}

/// Compares a stored passkey's RP ID against a requested RP ID: tolerates a trailing dot or
/// surrounding whitespace on the stored (imported) entry, while requiring `requested` itself to
/// be a clean, valid RP ID so `rpIdHash = SHA-256(requested)` cannot be widened across origins.
#[must_use]
pub fn rp_id_matches(stored: &str, requested: &str) -> bool {
    if !is_valid_rp_id(requested) {
        return false;
    }
    let s = normalize_rp_id(stored);
    !s.is_empty() && s.eq_ignore_ascii_case(requested)
}

/// The relying party's user ID of a stored passkey.
#[must_use]
pub fn user_handle(c: &Fido2Credential) -> Vec<u8> {
    b64::decode_lenient(&c.user_handle)
        .map(|v| v.to_vec())
        .unwrap_or_default()
}

/// Whether `c` can answer a sign-in to `rp_id`: with `allow` (`Some(ids)` named by the relying
/// party) it must match one of them; with `None`, it must be discoverable and have a valid ID.
#[must_use]
pub fn usable_for(c: &Fido2Credential, rp_id: &str, allow: Option<&[Vec<u8>]>) -> bool {
    if !rp_id_matches(&c.rp_id, rp_id) {
        return false;
    }
    let Some(id) = credential_id(c) else {
        return false;
    };
    match allow {
        None => c.discoverable,
        Some(ids) => ids.contains(&id),
    }
}

/// Whether `c` is one of the credentials a registration excludes (the user already has a
/// passkey for this account on this relying party).
#[must_use]
pub fn excluded(c: &Fido2Credential, rp_id: &str, exclude: &[Vec<u8>]) -> bool {
    rp_id_matches(&c.rp_id, rp_id) && credential_id(c).is_some_and(|id| exclude.contains(&id))
}

fn cose_es256(point: &[u8]) -> Result<Vec<u8>> {
    if point.len() != 65 || point[0] != 0x04 {
        return Err(Error::Malformed(
            "public key is not an uncompressed P-256 point",
        ));
    }
    // COSE_Key in CTAP canonical order: kty: EC2, alg: ES256, crv: P-256, x, y.
    Ok(cbor::encode(&Value::Map(vec![
        (Value::Int(1), Value::Int(2)),
        (Value::Int(3), Value::Int(ES256.into())),
        (Value::Int(-1), Value::Int(1)),
        (Value::Int(-2), Value::Bytes(point[1..33].to_vec())),
        (Value::Int(-3), Value::Bytes(point[33..].to_vec())),
    ])))
}

fn auth_data(
    rp_id: &str,
    user_verified: bool,
    counter: u32,
    attested: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut f = flags::UP | flags::BE | flags::BS;
    if user_verified {
        f |= flags::UV;
    }
    if attested.is_some() {
        f |= flags::AT;
    }
    let mut out =
        Vec::with_capacity(37 + attested.map_or(0, |(id, key)| 18 + id.len() + key.len()));
    out.extend_from_slice(&sha256(rp_id.as_bytes()));
    out.push(f);
    out.extend_from_slice(&counter.to_be_bytes());
    if let Some((id, key)) = attested {
        out.extend_from_slice(&AAGUID);
        // Credential IDs here are 16 bytes (a UUID); the length is a big-endian u16.
        out.extend_from_slice(&u16::try_from(id.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(key);
    }
    out
}

/// Makes a passkey for `new`. `now_ms` becomes its creation date.
pub fn register(new: &NewPasskey<'_>, user_verified: bool, now_ms: i64) -> Result<Registration> {
    if !is_valid_rp_id(new.rp_id) {
        return Err(Error::Malformed("invalid relying party ID"));
    }
    if new.user_id.is_empty() || new.user_id.len() > 64 {
        return Err(Error::Malformed("the user ID must be 1 to 64 bytes"));
    }
    let id_text = uuid_v4()?;
    let credential_id = parse_credential_id(&id_text).ok_or(Error::Malformed("credential ID"))?;
    let (pkcs8, point) = ecdsa::generate_p256()?;
    let auth_data = auth_data(
        new.rp_id,
        user_verified,
        0,
        Some((&credential_id, &cose_es256(&point)?)),
    );
    let credential = Fido2Credential {
        credential_id: id_text,
        key_type: "public-key".into(),
        key_algorithm: "ECDSA".into(),
        key_curve: "P-256".into(),
        key_value: b64::encode_url_unpadded(&pkcs8),
        rp_id: new.rp_id.into(),
        user_handle: b64::encode_url_unpadded(new.user_id),
        user_name: new.user_name.into(),
        counter: 0,
        rp_name: new.rp_name.into(),
        user_display_name: new.user_display_name.into(),
        discoverable: new.discoverable,
        creation_date: now_ms,
    };
    Ok(Registration {
        credential,
        credential_id,
        auth_data,
    })
}

/// Signs a sign-in to `rp_id` with the stored passkey `c`.
pub fn sign(
    c: &Fido2Credential,
    rp_id: &str,
    client_data_hash: &[u8],
    user_verified: bool,
) -> Result<Signed> {
    if !rp_id_matches(&c.rp_id, rp_id) {
        return Err(Error::BadPasskey("it belongs to another site"));
    }
    let key_type = c.key_type.trim();
    if !key_type.is_empty() && !key_type.eq_ignore_ascii_case("public-key") {
        return Err(Error::Unsupported("unsupported passkey key type"));
    }
    let credential_id = credential_id(c).ok_or(Error::BadPasskey("invalid credential ID"))?;
    let pkcs8 =
        b64::decode_lenient(&c.key_value).ok_or(Error::BadPasskey("invalid private key"))?;
    let new_counter = (c.counter > 0).then(|| c.counter.saturating_add(1));
    let auth_data = auth_data(rp_id, user_verified, new_counter.unwrap_or(c.counter), None);
    let mut signed = Zeroizing::new(Vec::with_capacity(auth_data.len() + client_data_hash.len()));
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(client_data_hash);
    let alg = c.key_algorithm.trim().to_ascii_uppercase();
    let curve = c.key_curve.trim().to_ascii_uppercase();
    let signature = match (alg.as_str(), curve.as_str()) {
        ("ECDSA" | "", "P-256" | "SECP256R1" | "PRIME256V1") | ("ES256", _) => {
            ecdsa::sign_p256(&pkcs8, &signed)
        }
        ("ECDSA" | "", "P-384" | "SECP384R1") | ("ES384", _) => ecdsa::sign_p384(&pkcs8, &signed),
        ("ECDSA" | "", "P-521" | "SECP521R1") | ("ES512", _) => ecdsa::sign_p521(&pkcs8, &signed),
        ("EDDSA" | "", "ED25519") | ("EDDSA", "") | ("ED25519", _) => {
            ecdsa::sign_ed25519(&pkcs8, &signed)
        }
        ("RSA" | "RS256" | "RSASSA-PKCS1-V1_5", _) => ecdsa::sign_rs256(&pkcs8, &signed),
        _ => {
            return Err(Error::Unsupported("passkey key algorithm is not supported"));
        }
    }
    .map_err(|_| Error::BadPasskey("invalid private key"))?;
    Ok(Signed {
        credential_id,
        auth_data,
        signature,
        user_handle: user_handle(c),
        new_counter,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

    fn new_passkey() -> NewPasskey<'static> {
        NewPasskey {
            rp_id: "webauthn.io",
            rp_name: "WebAuthn.io",
            user_id: b"\x01\x02user-id",
            user_name: "alice",
            user_display_name: "Alice",
            discoverable: true,
        }
    }

    /// Reads the attested credential data back like a relying party would.
    fn parse_attested(auth_data: &[u8]) -> (u8, Vec<u8>, Vec<u8>) {
        let f = auth_data[32];
        assert_eq!(&auth_data[37..53], &AAGUID);
        let len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let id = auth_data[55..55 + len].to_vec();
        let key = cbor::decode(&auth_data[55 + len..]).unwrap();
        assert_eq!(key.get_int(1), Some(&Value::Int(2)));
        assert_eq!(key.get_int(3), Some(&Value::Int(-7)));
        assert_eq!(key.get_int(-1), Some(&Value::Int(1)));
        let point = [
            &[4u8][..],
            key.get_int(-2).unwrap().as_bytes().unwrap(),
            key.get_int(-3).unwrap().as_bytes().unwrap(),
        ]
        .concat();
        (f, id, point)
    }

    #[test]
    fn register_then_sign() {
        let r = register(&new_passkey(), true, 1_700_000_000_000).unwrap();
        let c = &r.credential;
        assert_eq!(c.key_algorithm, "ECDSA");
        assert_eq!(c.key_curve, "P-256");
        assert_eq!(c.user_handle, "AQJ1c2VyLWlk");
        assert!(c.discoverable);
        assert_eq!(c.credential_id.len(), 36);
        assert_eq!(credential_id(c).unwrap(), r.credential_id);
        assert_eq!(&r.auth_data[..32], &sha256(b"webauthn.io"));
        assert_eq!(&r.auth_data[33..37], &[0, 0, 0, 0]);
        let (f, id, point) = parse_attested(&r.auth_data);
        assert_eq!(f, flags::UP | flags::UV | flags::BE | flags::BS | flags::AT);
        assert_eq!(id, r.credential_id);

        let hash = sha256(b"client data");
        let s = sign(c, "webauthn.io", &hash, false).unwrap();
        assert_eq!(s.auth_data.len(), 37);
        assert_eq!(s.auth_data[32], flags::UP | flags::BE | flags::BS);
        assert_eq!(s.user_handle, b"\x01\x02user-id");
        assert_eq!(s.new_counter, None);
        let signed = [&s.auth_data[..], &hash].concat();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
            .verify(&signed, &s.signature)
            .unwrap();

        assert!(sign(c, "evil.example", &hash, true).is_err());
    }

    #[test]
    fn counting_passkeys_count_up() {
        let mut c = register(&new_passkey(), false, 0).unwrap().credential;
        c.counter = 41;
        let s = sign(&c, "WebAuthn.io", &[0; 32], true).unwrap();
        assert_eq!(s.new_counter, Some(42));
        assert_eq!(&s.auth_data[33..37], &42u32.to_be_bytes());
    }

    #[test]
    fn bitwarden_credential_ids() {
        let mut c = Fido2Credential {
            credential_id: "d548826e-79b4-db40-a3d8-11116f7e8349".into(),
            rp_id: "example.com".into(),
            ..Default::default()
        };
        let raw = credential_id(&c).unwrap();
        assert_eq!(raw[..4], [0xd5, 0x48, 0x82, 0x6e]);
        assert_eq!(raw.len(), 16);
        c.credential_id = "b64.AQIDBA".into();
        assert_eq!(credential_id(&c).unwrap(), [1, 2, 3, 4]);
        // Unpadded standard base64 (with + or /) and unhyphenated UUIDs also decode.
        c.credential_id = " b64.+/8 ".into();
        assert_eq!(credential_id(&c).unwrap(), [0xfb, 0xff]);
        c.credential_id = "D548826E79B4DB40A3D811116F7E8349".into();
        assert_eq!(credential_id(&c).unwrap()[..4], [0xd5, 0x48, 0x82, 0x6e]);
        assert!(rp_id_matches(" www.npmjs.com. ", "WWW.NPMJS.COM"));
        // Incoming requested RP ID must be strict: never match trailing dot or whitespace.
        assert!(!rp_id_matches("www.npmjs.com", "www.npmjs.com."));
        assert!(!rp_id_matches("www.npmjs.com", " www.npmjs.com "));
        assert!(!rp_id_matches("www.npmjs.com..", "www.npmjs.com"));
        assert!(!rp_id_matches("", "example.com"));
        assert!(!is_valid_rp_id("."));
        assert!(!is_valid_rp_id("example.com."));
        assert!(!is_valid_rp_id(" example.com"));
        assert!(is_valid_rp_id("www.npmjs.com"));
        for bad in [
            "",
            "b64.",
            "not-a-uuid",
            "d548826e-79b4-db40-a3d8-11116f7e834z",
            "1234567--9012-3456-7890-123456789012",
            "------------------------------------",
            "d548826e-79b4-db40--3d8-11116f7e8349",
        ] {
            c.credential_id = bad.into();
            assert_eq!(credential_id(&c), None, "{bad}");
        }
    }

    #[test]
    fn signs_imported_non_es256_passkeys() {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
        use aws_lc_rs::signature::{
            self, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair,
            Ed25519KeyPair, KeyPair, RsaKeyPair,
        };

        let rng = SystemRandom::new();
        let hash = sha256(b"imported");

        // Ed25519 (e.g. KeePassXC)
        let ed_doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_doc.as_ref()).unwrap();
        let ed_cred = Fido2Credential {
            credential_id: "0f7dc5d9-69ce-4652-8572-6877fd695062".into(),
            key_type: "public-key".into(),
            key_algorithm: "EdDSA".into(),
            key_curve: "Ed25519".into(),
            key_value: b64::encode_url_unpadded(ed_doc.as_ref()),
            rp_id: "example.com".into(),
            ..Default::default()
        };
        let s = sign(&ed_cred, "example.com", &hash, true).unwrap();
        let signed = [&s.auth_data[..], &hash].concat();
        UnparsedPublicKey::new(&signature::ED25519, ed_kp.public_key().as_ref())
            .verify(&signed, &s.signature)
            .unwrap();

        // ES384 (P-384)
        let p384_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let p384_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, p384_doc.as_ref()).unwrap();
        let p384_cred = Fido2Credential {
            credential_id: "0f7dc5d9-69ce-4652-8572-6877fd695062".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-384".into(),
            key_value: b64::encode(p384_doc.as_ref()),
            rp_id: "example.com".into(),
            ..Default::default()
        };
        let s = sign(&p384_cred, "example.com", &hash, true).unwrap();
        let signed = [&s.auth_data[..], &hash].concat();
        UnparsedPublicKey::new(
            &signature::ECDSA_P384_SHA384_ASN1,
            p384_kp.public_key().as_ref(),
        )
        .verify(&signed, &s.signature)
        .unwrap();

        // ES512 (P-521)
        let p521_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &rng).unwrap();
        let p521_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, p521_doc.as_ref()).unwrap();
        let p521_cred = Fido2Credential {
            credential_id: "0f7dc5d9-69ce-4652-8572-6877fd695062".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-521".into(),
            key_value: b64::encode_url_unpadded(p521_doc.as_ref()),
            rp_id: "example.com".into(),
            ..Default::default()
        };
        let s = sign(&p521_cred, "example.com", &hash, true).unwrap();
        let signed = [&s.auth_data[..], &hash].concat();
        UnparsedPublicKey::new(
            &signature::ECDSA_P521_SHA512_ASN1,
            p521_kp.public_key().as_ref(),
        )
        .verify(&signed, &s.signature)
        .unwrap();

        // RS256 (RSA)
        let rsa_key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
        let rsa_doc = rsa_key.as_der().unwrap();
        let rsa_kp = RsaKeyPair::from_pkcs8(rsa_doc.as_ref()).unwrap();
        let rsa_cred = Fido2Credential {
            credential_id: "0f7dc5d9-69ce-4652-8572-6877fd695062".into(),
            key_algorithm: "RSA".into(),
            key_value: b64::encode_url_unpadded(rsa_doc.as_ref()),
            rp_id: "example.com".into(),
            ..Default::default()
        };
        let s = sign(&rsa_cred, "example.com", &hash, true).unwrap();
        let signed = [&s.auth_data[..], &hash].concat();
        UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            rsa_kp.public_key().as_ref(),
        )
        .verify(&signed, &s.signature)
        .unwrap();
    }

    #[test]
    fn choosing_passkeys() {
        let mut c = register(&new_passkey(), false, 0).unwrap();
        let id = c.credential_id.clone();
        assert!(usable_for(&c.credential, "webauthn.io", None));
        assert!(usable_for(
            &c.credential,
            "webauthn.io",
            Some(&[vec![9], id.clone()])
        ));
        assert!(!usable_for(&c.credential, "webauthn.io", Some(&[])));
        assert!(!usable_for(&c.credential, "webauthn.io", Some(&[vec![9]])));
        assert!(!usable_for(&c.credential, "other.io", None));
        c.credential.discoverable = false;
        assert!(!usable_for(&c.credential, "webauthn.io", None));
        assert!(usable_for(
            &c.credential,
            "webauthn.io",
            Some(std::slice::from_ref(&id))
        ));
        assert!(excluded(
            &c.credential,
            "webauthn.io",
            std::slice::from_ref(&id)
        ));
        assert!(!excluded(&c.credential, "other.io", &[id]));
    }

    #[test]
    fn signs_with_a_bitwarden_made_key() {
        // keyValue as Bitwarden's clients store it: WebCrypto's PKCS#8, base64url.
        let (pkcs8, point) = ecdsa::generate_p256().unwrap();
        let c = Fido2Credential {
            credential_id: "0f7dc5d9-69ce-4652-8572-6877fd695062".into(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: b64::encode_url_unpadded(&pkcs8),
            rp_id: "github.com".into(),
            user_handle: "dXNlcg".into(),
            counter: 0,
            discoverable: true,
            ..Default::default()
        };
        let s = sign(&c, "github.com", &[7; 32], true).unwrap();
        let signed = [&s.auth_data[..], &[7; 32]].concat();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
            .verify(&signed, &s.signature)
            .unwrap();
        assert_eq!(s.user_handle, b"user");
    }

    #[test]
    fn refuses_bad_registrations() {
        let mut n = new_passkey();
        n.user_id = b"";
        assert!(register(&n, false, 0).is_err());
        let long = [0u8; 65];
        n.user_id = &long;
        assert!(register(&n, false, 0).is_err());
        n.user_id = b"x";
        n.rp_id = "";
        assert!(register(&n, false, 0).is_err());
    }
}
