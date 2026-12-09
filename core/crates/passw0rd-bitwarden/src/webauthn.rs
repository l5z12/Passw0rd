//! WebAuthn (FIDO2 security key or passkey) as a two-step login method, and the assertion types
//! that logging in with a passkey ([`crate::passkey_login`]) shares.
//!
//! The identity server sends assertion options with the two-step challenge. Bitwarden's own
//! clients answer them from the web vault's connector page, so the server checks the signed
//! client data against the web vault origin. Passw0rd builds that same client data natively and
//! hands it to an authenticator (webauthn.dll on Windows, see `passw0rd_win::webauthn`). The
//! answer goes back as the two-step token, in the JSON shape the connector produces.

use passw0rd_crypto::{Zeroizing, b64};
use serde_json::{Map, Value, json};
use url::Url;

use crate::{BwError, Result};

/// Prompts shorter than this are raised to it; longer ones are capped at [`MAX_TIMEOUT_MS`].
const MIN_TIMEOUT_MS: u64 = 30_000;
const MAX_TIMEOUT_MS: u64 = 600_000;
const DEFAULT_TIMEOUT_MS: u64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerification {
    Required,
    Preferred,
    Discouraged,
}

/// A credential the server will accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedCredential {
    pub id: Vec<u8>,
    /// WebAuthn transport names ("usb", "nfc", "ble", "internal", "hybrid"), if the server knows.
    pub transports: Vec<String>,
}

/// What an authenticator is asked to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionRequest {
    pub rp_id: String,
    /// The exact client data; the authenticator signs its SHA-256 and the server parses it.
    pub client_data_json: Vec<u8>,
    pub allow_credentials: Vec<AllowedCredential>,
    /// The legacy U2F app id, for keys registered before Bitwarden moved to WebAuthn.
    pub app_id: Option<String>,
    pub user_verification: UserVerification,
    pub timeout_ms: u32,
    /// The PRF extension's input (`prf.eval.first`), when the caller wants a secret derived from
    /// the credential. Authenticators turn it into an hmac-secret salt themselves.
    pub prf: Option<[u8; 32]>,
}

/// An authenticator's answer to an [`AssertionRequest`].
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// The user handle of a discoverable credential (empty if the authenticator gave none).
    pub user_handle: Vec<u8>,
    /// The authenticator signed for the legacy app id instead of the RP id.
    pub used_app_id: bool,
    /// The PRF output for [`AssertionRequest::prf`], if the authenticator supports PRF.
    pub prf: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertion")
            .field("credential_id", &self.credential_id)
            .field("used_app_id", &self.used_app_id)
            .field("prf", &self.prf.as_ref().map(|_| "<secret>"))
            .finish_non_exhaustive()
    }
}

/// The origin Bitwarden's connector page runs on: the web vault's scheme, host and port.
pub fn origin(web_vault: &Url) -> Result<String> {
    let origin = web_vault.origin();
    if !origin.is_tuple() {
        return Err(BwError::Invalid("the web vault URL has no origin".into()));
    }
    Ok(origin.ascii_serialization())
}

fn base64url_field(v: &Value, key: &str) -> Result<Vec<u8>> {
    let s = v
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| BwError::Protocol(format!("security key challenge without {key}")))?;
    b64::decode_url(s)
        .map(|z| z.to_vec())
        .ok_or_else(|| BwError::Protocol(format!("security key challenge has a malformed {key}")))
}

/// Builds the authenticator request from the server's assertion options (the value of
/// `TwoFactorProviders2["7"]`), for a client running on `origin`.
pub fn request(options: &Value, origin: &str) -> Result<AssertionRequest> {
    // Some servers wrap the options, in `publicKey` (as `navigator.credentials.get` takes them)
    // or in `options` (as current servers send creation options).
    let options = ["publicKey", "options"]
        .iter()
        .find_map(|k| options.get(*k).filter(|o| o.get("challenge").is_some()))
        .unwrap_or(options);
    let challenge = base64url_field(options, "challenge")?;
    if challenge.len() < 16 {
        return Err(BwError::Protocol(
            "security key challenge is too short".into(),
        ));
    }
    let rp_id = match options.get("rpId").and_then(Value::as_str) {
        Some(id) if !id.is_empty() => id.to_owned(),
        _ => Url::parse(origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .ok_or_else(|| BwError::Protocol("security key challenge without rpId".into()))?,
    };
    if rp_id.contains('\0') {
        return Err(BwError::Protocol("malformed rpId".into()));
    }
    let mut allow_credentials = Vec::new();
    for c in options
        .get("allowCredentials")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if c.get("type")
            .and_then(Value::as_str)
            .unwrap_or("public-key")
            != "public-key"
        {
            continue;
        }
        let transports = c
            .get("transports")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        allow_credentials.push(AllowedCredential {
            id: base64url_field(c, "id")?,
            transports,
        });
    }
    let app_id = options
        .get("extensions")
        .and_then(|e| e.get("appid"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(str::to_owned);
    let user_verification = match options.get("userVerification").and_then(Value::as_str) {
        Some("required") => UserVerification::Required,
        Some("discouraged") => UserVerification::Discouraged,
        _ => UserVerification::Preferred,
    };
    let timeout = options
        .get("timeout")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
    Ok(AssertionRequest {
        rp_id,
        client_data_json: client_data(&challenge, origin),
        allow_credentials,
        app_id,
        user_verification,
        timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
        prf: None,
    })
}

/// `CollectedClientData` for `navigator.credentials.get`, serialized in the member order browsers
/// use.
fn client_data(challenge: &[u8], origin: &str) -> Vec<u8> {
    let challenge = Value::String(b64::encode_url_unpadded(challenge));
    let origin = Value::String(origin.to_owned());
    format!(
        r#"{{"type":"webauthn.get","challenge":{challenge},"origin":{origin},"crossOrigin":false}}"#
    )
    .into_bytes()
}

/// The two-step token for an assertion: the JSON Bitwarden's WebAuthn connector sends.
#[must_use]
pub fn token(request: &AssertionRequest, assertion: &Assertion) -> String {
    let mut extensions = Map::new();
    if request.app_id.is_some() {
        extensions.insert("appid".into(), Value::Bool(assertion.used_app_id));
    }
    let id = b64::encode_url_unpadded(&assertion.credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "extensions": extensions,
        "response": {
            "authenticatorData": b64::encode_url_unpadded(&assertion.authenticator_data),
            "clientDataJson": b64::encode_url_unpadded(&request.client_data_json),
            "signature": b64::encode_url_unpadded(&assertion.signature),
        },
    })
    .to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // Shape of the Bitwarden server's options (Fido2NetLib `AssertionOptions`), after key
    // normalization.
    fn bitwarden_options() -> Value {
        json!({
            "challenge": "AAECAwQFBgcICQoLDA0ODxAREhM",
            "timeout": 60000,
            "rpId": "vault.example.com",
            "allowCredentials": [
                { "type": "public-key", "id": "q83vEjRWeJA", "transports": ["usb", "nfc"] },
                { "type": "other", "id": "AAAA" }
            ],
            "userVerification": "discouraged",
            "extensions": { "appid": "https://vault.example.com/app-id.json" },
            "status": "ok",
            "errorMessage": ""
        })
    }

    #[test]
    fn origin_drops_path_and_default_port() {
        let o = |s: &str| origin(&Url::parse(s).unwrap()).unwrap();
        assert_eq!(
            o("https://vault.bitwarden.com"),
            "https://vault.bitwarden.com"
        );
        assert_eq!(
            o("https://example.com:443/bitwarden/"),
            "https://example.com"
        );
        assert_eq!(o("http://localhost:18080"), "http://localhost:18080");
    }

    #[test]
    fn parses_bitwarden_options() {
        let r = request(&bitwarden_options(), "https://vault.example.com").unwrap();
        assert_eq!(r.rp_id, "vault.example.com");
        assert_eq!(r.user_verification, UserVerification::Discouraged);
        assert_eq!(r.timeout_ms, 60_000);
        assert_eq!(
            r.app_id.as_deref(),
            Some("https://vault.example.com/app-id.json")
        );
        assert_eq!(
            r.allow_credentials,
            vec![AllowedCredential {
                id: vec![0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90],
                transports: vec!["usb".into(), "nfc".into()],
            }]
        );
        assert_eq!(
            String::from_utf8(r.client_data_json).unwrap(),
            r#"{"type":"webauthn.get","challenge":"AAECAwQFBgcICQoLDA0ODxAREhM","origin":"https://vault.example.com","crossOrigin":false}"#
        );
    }

    #[test]
    fn wrapped_options_and_defaults() {
        let o = json!({ "publicKey": { "challenge": "AAECAwQFBgcICQoLDA0ODxAREhM" } });
        let r = request(&o, "http://localhost:18080").unwrap();
        assert_eq!(r.rp_id, "localhost");
        assert_eq!(r.user_verification, UserVerification::Preferred);
        assert_eq!(r.timeout_ms, 120_000);
        assert!(r.allow_credentials.is_empty());
        assert_eq!(r.app_id, None);
    }

    #[test]
    fn rejects_bad_challenges() {
        for o in [
            json!({}),
            json!({ "challenge": "short" }),
            json!({ "challenge": "not base64url!" }),
        ] {
            assert!(request(&o, "https://vault.example.com").is_err(), "{o}");
        }
    }

    #[test]
    fn origin_is_json_escaped() {
        let o = json!({ "challenge": "AAECAwQFBgcICQoLDA0ODxAREhM" });
        let r = request(&o, "https://a\"b").unwrap();
        let parsed: Value = serde_json::from_slice(&r.client_data_json).unwrap();
        assert_eq!(parsed["origin"], "https://a\"b");
    }

    #[test]
    fn token_matches_the_connector() {
        let r = request(&bitwarden_options(), "https://vault.example.com").unwrap();
        let a = Assertion {
            credential_id: vec![1, 2, 3],
            authenticator_data: vec![4, 5],
            signature: vec![6],
            user_handle: Vec::new(),
            used_app_id: false,
            prf: None,
        };
        let t: Value = serde_json::from_str(&token(&r, &a)).unwrap();
        assert_eq!(t["id"], "AQID");
        assert_eq!(t["rawId"], "AQID");
        assert_eq!(t["type"], "public-key");
        assert_eq!(t["extensions"], json!({ "appid": false }));
        assert_eq!(t["response"]["authenticatorData"], "BAU");
        assert_eq!(t["response"]["signature"], "Bg");
        let client_data =
            b64::decode_url(t["response"]["clientDataJson"].as_str().unwrap()).unwrap();
        assert_eq!(client_data.as_slice(), r.client_data_json.as_slice());

        let mut r = r;
        r.app_id = None;
        let t: Value = serde_json::from_str(&token(&r, &a)).unwrap();
        assert_eq!(t["extensions"], json!({}));
    }
}
