//! Live webauthn.dll round trip, with no server involved: create a throwaway credential, sign in
//! with it, verify the signature against the public key from the attestation, then delete it.
//!
//! Windows shows two prompts (create, then sign in), so the test runs only when asked:
//!
//! ```text
//! PASSW0RD_WEBAUTHN_LIVE=1 cargo test -p passw0rd-win --test webauthn_live -- --ignored --nocapture
//! ```
//!
//! `PASSW0RD_WEBAUTHN_ATTACHMENT` picks the authenticator: `platform` (Windows Hello; the
//! default when available), `cross-platform` (a security key or a phone) or `any`.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use passw0rd_win::webauthn::{
    Attachment, COSE_ES256, COSE_RS256, Credential, GetAssertion, MakeCredential, TRANSPORT_HYBRID,
    UserVerification, api_version, delete_platform_credential, get_assertion,
    is_platform_authenticator_available, make_credential, platform_credentials,
};

/// Under the reserved `.invalid` TLD, so it can never collide with a real site's passkeys.
const RP_ID: &str = "webauthn-test.passw0rd.invalid";
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

#[test]
#[ignore = "shows Windows security prompts; run with PASSW0RD_WEBAUTHN_LIVE=1"]
fn create_sign_in_verify_delete() {
    if std::env::var_os("PASSW0RD_WEBAUTHN_LIVE").is_none() {
        eprintln!("skipped: set PASSW0RD_WEBAUTHN_LIVE=1");
        return;
    }
    let version = api_version().expect("webauthn.dll is missing");
    let hello = is_platform_authenticator_available();
    let attachment = match std::env::var("PASSW0RD_WEBAUTHN_ATTACHMENT").as_deref() {
        Ok("platform") => Attachment::Platform,
        Ok("cross-platform") => Attachment::CrossPlatform,
        Ok("any") => Attachment::Any,
        Ok(other) => panic!("unknown PASSW0RD_WEBAUTHN_ATTACHMENT {other:?}"),
        Err(_) if hello => Attachment::Platform,
        Err(_) => Attachment::Any,
    };
    eprintln!(
        "webauthn.dll API version {version}; Windows Hello available: {hello}; using {attachment:?}"
    );
    let _cleanup = Cleanup { version };
    Cleanup::remove_test_passkeys(version);

    let rng = SystemRandom::new();
    let user_id = random(&rng);
    let create_data = client_data("webauthn.create", &random(&rng));
    eprintln!(">>> Windows prompt 1 of 2: create a passkey for {RP_ID}");
    let attestation = make_credential(
        hwnd(),
        &MakeCredential {
            rp_id: RP_ID,
            rp_name: "Passw0rd webauthn test",
            user_id: &user_id,
            user_name: "passw0rd-test",
            user_display_name: "Passw0rd test",
            client_data_json: &create_data,
            algorithms: &[COSE_ES256, COSE_RS256],
            exclude_credentials: &[],
            attachment,
            // Windows Hello always stores the credential; don't fill a security key's storage.
            resident_key: attachment == Attachment::Platform,
            user_verification: UserVerification::Preferred,
            timeout_ms: 120_000,
            prf: false,
        },
    )
    .expect("creating the credential");
    eprintln!(
        "created: format {:?}, transport {:#x}, discoverable {:?}, {}-byte id",
        attestation.format,
        attestation.transport,
        attestation.resident_key,
        attestation.credential_id.len()
    );
    if attestation.transport == TRANSPORT_HYBRID {
        eprintln!("note: the phone keeps a passkey for {RP_ID}; delete it there");
    }

    // The authenticator data from Windows, and the copy inside the attestation object.
    let created = AuthData::parse(&attestation.authenticator_data);
    assert_eq!(created.rp_id_hash, sha256(RP_ID.as_bytes()));
    assert_ne!(created.flags & FLAG_UP, 0, "user presence flag");
    assert_ne!(created.flags & FLAG_AT, 0, "attested credential data flag");
    let (credential_id, key) = created.attested.expect("attested credential data");
    assert_eq!(credential_id, attestation.credential_id);
    let key = PublicKey::from_cose(&decode(&mut &key[..]));
    eprintln!("public key: {}", key.name());
    let object = decode(&mut &attestation.attestation_object[..]);
    assert_eq!(object.get_text("fmt").text(), attestation.format);
    assert_eq!(
        object.get_text("authData").bytes(),
        attestation.authenticator_data
    );
    if version >= 4 {
        let held = platform_credentials(Some(RP_ID)).unwrap();
        eprintln!("Windows lists {} passkey(s) for {RP_ID}", held.len());
        if let Some(c) = held.iter().find(|c| c.id == attestation.credential_id) {
            assert_eq!(c.user_id, user_id);
            assert_eq!(c.rp_id, RP_ID);
        }
    }

    let get_data = client_data("webauthn.get", &random(&rng));
    eprintln!(">>> Windows prompt 2 of 2: sign in with that passkey");
    let assertion = get_assertion(
        hwnd(),
        &GetAssertion {
            rp_id: RP_ID,
            client_data_json: &get_data,
            allow_credentials: &[Credential {
                id: &attestation.credential_id,
                transports: attestation.transport,
            }],
            app_id: None,
            user_verification: UserVerification::Preferred,
            timeout_ms: 120_000,
            prf: None,
        },
    )
    .expect("signing in");
    assert_eq!(assertion.credential_id, attestation.credential_id);
    assert!(!assertion.used_app_id);
    if !assertion.user_id.is_empty() {
        assert_eq!(assertion.user_id, user_id);
    }
    let signed_in = AuthData::parse(&assertion.authenticator_data);
    assert_eq!(signed_in.rp_id_hash, sha256(RP_ID.as_bytes()));
    assert_ne!(signed_in.flags & FLAG_UP, 0, "user presence flag");
    assert!(signed_in.attested.is_none());
    if created.counter != 0 || signed_in.counter != 0 {
        assert!(signed_in.counter > created.counter, "signature counter");
    }

    let message = [&assertion.authenticator_data[..], &sha256(&get_data)].concat();
    assert!(key.verify(&message, &assertion.signature), "signature");
    // The check is not vacuous: the same signature over other client data fails.
    let other = [&assertion.authenticator_data[..], &sha256(&create_data)].concat();
    assert!(!key.verify(&other, &assertion.signature));
    eprintln!(
        "signature verified; user verified: {}; counter {} -> {}",
        signed_in.flags & FLAG_UV != 0,
        created.counter,
        signed_in.counter
    );

    Cleanup::remove_test_passkeys(version);
    if version >= 4 {
        let left = platform_credentials(Some(RP_ID)).unwrap();
        assert!(
            left.iter().all(|c| c.id != attestation.credential_id),
            "passkey still listed"
        );
    }
}

/// Deletes the test RP's passkeys from Windows Hello, also when an assertion fails.
struct Cleanup {
    version: u32,
}

impl Cleanup {
    fn remove_test_passkeys(version: u32) {
        if version < 4 {
            return;
        }
        for c in platform_credentials(Some(RP_ID)).unwrap_or_default() {
            match delete_platform_credential(&c.id) {
                Ok(()) => eprintln!("deleted a test passkey for {RP_ID}"),
                Err(e) => eprintln!(
                    "could not delete the test passkey ({e}); remove {RP_ID} in Settings > Accounts > Passkeys"
                ),
            }
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if std::thread::panicking() {
            Self::remove_test_passkeys(self.version);
        }
    }
}

/// The dialog's owner: python-fido2 and others use the foreground window too.
fn hwnd() -> isize {
    // SAFETY: GetForegroundWindow has no preconditions.
    let h = unsafe { windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow() };
    h.0 as isize
}

fn random(rng: &SystemRandom) -> Vec<u8> {
    let mut b = vec![0; 32];
    rng.fill(&mut b).unwrap();
    b
}

fn sha256(data: &[u8]) -> Vec<u8> {
    digest(&SHA256, data).as_ref().to_vec()
}

fn client_data(kind: &str, challenge: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"https://{RP_ID}","crossOrigin":false}}"#,
        base64url(challenge)
    )
    .into_bytes()
}

fn base64url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

struct AuthData {
    rp_id_hash: Vec<u8>,
    flags: u8,
    counter: u32,
    /// Credential id and COSE public key.
    attested: Option<(Vec<u8>, Vec<u8>)>,
}

impl AuthData {
    fn parse(data: &[u8]) -> Self {
        assert!(data.len() >= 37, "authenticator data too short");
        let flags = data[32];
        let attested = (flags & FLAG_AT != 0).then(|| {
            // AAGUID (16 bytes), id length (2), id, then the CBOR key (extensions may follow).
            let len = usize::from(u16::from_be_bytes([data[53], data[54]]));
            let id = data[55..55 + len].to_vec();
            let mut rest = &data[55 + len..];
            let before = rest.len();
            decode(&mut rest);
            let key = data[55 + len..55 + len + before - rest.len()].to_vec();
            (id, key)
        });
        Self {
            rp_id_hash: data[..32].to_vec(),
            flags,
            counter: u32::from_be_bytes([data[33], data[34], data[35], data[36]]),
            attested,
        }
    }
}

enum PublicKey {
    Es256(Vec<u8>),
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

impl PublicKey {
    fn from_cose(key: &Cbor) -> Self {
        let kty = key.get_int(1).int();
        let alg = key.get_int(3).int();
        match (kty, alg) {
            (2, -7) => {
                assert_eq!(key.get_int(-1).int(), 1, "P-256 curve");
                let mut point = vec![4];
                point.extend_from_slice(key.get_int(-2).bytes());
                point.extend_from_slice(key.get_int(-3).bytes());
                assert_eq!(point.len(), 65);
                Self::Es256(point)
            }
            (3, -257) => Self::Rs256 {
                n: key.get_int(-1).bytes().to_vec(),
                e: key.get_int(-2).bytes().to_vec(),
            },
            _ => panic!("unexpected key type {kty} / algorithm {alg}"),
        }
    }

    fn name(&self) -> String {
        match self {
            Self::Es256(_) => "ES256 (P-256)".into(),
            Self::Rs256 { n, .. } => format!("RS256 ({}-bit)", n.len() * 8),
        }
    }

    fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
        match self {
            Self::Es256(point) => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, point)
                .verify(message, sig)
                .is_ok(),
            Self::Rs256 { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig)
                .is_ok(),
        }
    }
}

/// Just enough CBOR for attestation objects and COSE keys (definite lengths only).
#[derive(Debug, PartialEq)]
enum Cbor {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Simple(u64),
}

impl Cbor {
    fn get(&self, key: &Cbor) -> &Cbor {
        let Cbor::Map(entries) = self else {
            panic!("not a map")
        };
        entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .expect("missing key")
    }
    fn get_int(&self, key: i128) -> &Cbor {
        self.get(&Cbor::Int(key))
    }
    fn get_text(&self, key: &str) -> &Cbor {
        self.get(&Cbor::Text(key.into()))
    }
    fn int(&self) -> i128 {
        let Cbor::Int(n) = self else {
            panic!("not an integer")
        };
        *n
    }
    fn bytes(&self) -> &[u8] {
        let Cbor::Bytes(b) = self else {
            panic!("not a byte string")
        };
        b
    }
    fn text(&self) -> &str {
        let Cbor::Text(t) = self else {
            panic!("not a text string")
        };
        t
    }
}

fn decode(input: &mut &[u8]) -> Cbor {
    fn take<'a>(input: &mut &'a [u8], n: usize) -> &'a [u8] {
        assert!(input.len() >= n, "CBOR truncated");
        let (head, rest) = input.split_at(n);
        *input = rest;
        head
    }
    let initial = take(input, 1)[0];
    let (major, info) = (initial >> 5, initial & 31);
    let arg = match info {
        0..=23 => u64::from(info),
        24..=27 => take(input, 1 << (info - 24))
            .iter()
            .fold(0, |n, &b| n << 8 | u64::from(b)),
        _ => panic!("unsupported CBOR length {info}"),
    };
    let len = || usize::try_from(arg).unwrap();
    match major {
        0 => Cbor::Int(i128::from(arg)),
        1 => Cbor::Int(-1 - i128::from(arg)),
        2 => Cbor::Bytes(take(input, len()).to_vec()),
        3 => Cbor::Text(String::from_utf8(take(input, len()).to_vec()).unwrap()),
        4 => Cbor::Array((0..len()).map(|_| decode(input)).collect()),
        5 => Cbor::Map((0..len()).map(|_| (decode(input), decode(input))).collect()),
        6 => decode(input), // a tag: keep the tagged value
        _ => Cbor::Simple(arg),
    }
}

#[test]
fn helpers() {
    assert_eq!(base64url(b""), "");
    assert_eq!(base64url(b"f"), "Zg");
    assert_eq!(base64url(b"fo"), "Zm8");
    assert_eq!(base64url(b"foo"), "Zm9v");
    assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    // {1: 2, -1: h'0102', "a": [true]}
    let mut cbor: &[u8] = &[
        0xa3, 0x01, 0x02, 0x20, 0x42, 0x01, 0x02, 0x61, 0x61, 0x81, 0xf5,
    ];
    let v = decode(&mut cbor);
    assert!(cbor.is_empty());
    assert_eq!(v.get_int(1).int(), 2);
    assert_eq!(v.get_int(-1).bytes(), [1, 2]);
    assert_eq!(v.get_text("a"), &Cbor::Array(vec![Cbor::Simple(21)]));
}
