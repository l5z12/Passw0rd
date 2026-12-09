//! Log in with a passkey (Bitwarden's "log in with passkey").
//!
//! The identity server hands out assertion options for any discoverable credential of its RP
//! (no e-mail first) with a signed token. The assertion goes back in a `webauthn` token grant,
//! which needs no two-step login: the authenticator's user verification is the second factor.
//!
//! Passkeys registered "for vault encryption" also unlock the vault. The PRF extension, evaluated
//! with SHA-256("passwordless-login"), yields 32 bytes per credential; stretched like a master key
//! (HKDF-SHA256 expand, "enc" / "mac") they decrypt an RSA private key, which decrypts the user
//! key (RSA-OAEP). The token response carries both (`userDecryptionOptions.webAuthnPrfOption`).
//! Without PRF the login still succeeds, and the account stays locked until its master password
//! is entered.

use passw0rd_crypto::bitwarden::stretch_master_key;
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{ProtectedKey, Zeroizing, b64};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::api::{
    Api, CLIENT_ID, DEVICE_TYPE_WINDOWS_DESKTOP, TokenGrant, parse_grant, status_error,
};
use crate::env::endpoint;
use crate::json::{error_message, str_field};
use crate::keys::{decrypt_private_key, enc, symmetric_from};
use crate::webauthn::{self, Assertion, AssertionRequest};
use crate::{BwError, Result};

/// The PRF input Bitwarden's clients use for passkey login, before hashing.
pub const PRF_LABEL: &str = "passwordless-login";

/// The PRF input (`prf.eval.first`) for passkey login.
#[must_use]
pub fn prf_input() -> [u8; 32] {
    passw0rd_crypto::sha256(PRF_LABEL.as_bytes())
}

/// The server's challenge: what the authenticator signs, and the token that goes back with it.
pub struct Challenge {
    pub request: AssertionRequest,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Challenge")
            .field("rp_id", &self.request.rp_id)
            .finish_non_exhaustive()
    }
}

/// Asks the server for a passkey login challenge.
pub async fn challenge(api: &Api) -> Result<Challenge> {
    let url = endpoint(&api.env.identity, "/accounts/webauthn/assertion-options");
    let (status, body) = api.anonymous(|c| c.get(&url)).await?;
    if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
        return Err(BwError::Unsupported(
            "this server does not support logging in with a passkey".into(),
        ));
    }
    if !status.is_success() {
        return Err(status_error(status, &body));
    }
    let token = str_field(&body, "token")
        .filter(|t| !t.is_empty())
        .ok_or_else(|| BwError::Protocol("passkey login options without a token".into()))?;
    let mut request = webauthn::request(&body, &webauthn::origin(&api.env.web_vault)?)?;
    // Discoverable credentials only: the server does not know the user yet.
    request.allow_credentials.clear();
    request.prf = Some(prf_input());
    Ok(Challenge {
        request,
        token: Zeroizing::new(token.to_owned()),
    })
}

/// The assertion as Bitwarden's clients send it (`deviceResponse`). PRF results never leave the
/// device, so `extensions` stays empty.
#[must_use]
pub fn device_response(request: &AssertionRequest, assertion: &Assertion) -> String {
    let id = b64::encode_url_unpadded(&assertion.credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "extensions": {},
        "response": {
            "authenticatorData": b64::encode_url_unpadded(&assertion.authenticator_data),
            "signature": b64::encode_url_unpadded(&assertion.signature),
            "clientDataJSON": b64::encode_url_unpadded(&request.client_data_json),
            "userHandle": b64::encode_url_unpadded(&assertion.user_handle),
        },
    })
    .to_string()
}

/// Sends the `webauthn` token grant.
pub async fn grant(api: &Api, challenge: &Challenge, assertion: &Assertion) -> Result<TokenGrant> {
    if assertion.user_handle.is_empty() {
        return Err(BwError::Invalid(
            "this passkey does not identify a Bitwarden account; choose a passkey saved for \
             logging in to this server"
                .into(),
        ));
    }
    let device_type = DEVICE_TYPE_WINDOWS_DESKTOP.to_string();
    let response = device_response(&challenge.request, assertion);
    let form: Vec<(&str, &str)> = vec![
        ("grant_type", "webauthn"),
        ("token", challenge.token.as_str()),
        ("deviceResponse", &response),
        ("scope", "api offline_access"),
        ("client_id", CLIENT_ID),
        ("deviceType", &device_type),
        ("deviceIdentifier", &api.device.identifier),
        ("deviceName", &api.device.name),
    ];
    let url = endpoint(&api.env.identity, "/connect/token");
    let (status, body) = api.anonymous(|c| c.post(&url).form(&form)).await?;
    if status.is_success() {
        return parse_grant(body);
    }
    if body.get("twoFactorProviders2").is_some() {
        return Err(BwError::Unsupported(
            "the server asked for two-step login after the passkey; log in with your master \
             password instead"
                .into(),
        ));
    }
    match error_message(&body).filter(|m| !m.is_empty()) {
        Some(m) => Err(BwError::Server(m)),
        None => Err(status_error(status, &body)),
    }
}

/// The user key the passkey's PRF output unlocks, if the passkey is set up for vault encryption
/// and the authenticator returned a PRF output. `Ok(None)`: log in without unlocking.
pub fn user_key(grant_body: &Value, prf: Option<&[u8]>) -> Result<Option<SymmetricKey>> {
    let Some(option) = grant_body
        .get("userDecryptionOptions")
        .and_then(|o| o.get("webAuthnPrfOption"))
        .filter(|o| o.is_object())
    else {
        return Ok(None);
    };
    let Some(prf) = prf else {
        return Ok(None);
    };
    let prf: &[u8; 32] = prf
        .try_into()
        .map_err(|_| BwError::Protocol("unexpected PRF output length".into()))?;
    let (Some(private_key), Some(user_key)) = (
        str_field(option, "encryptedPrivateKey"),
        str_field(option, "encryptedUserKey"),
    ) else {
        return Err(BwError::Protocol(
            "the passkey's decryption keys are incomplete".into(),
        ));
    };
    let prf_key = stretch_master_key(&ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(prf)))?;
    let private_key = decrypt_private_key(&prf_key, private_key).map_err(|_| {
        BwError::Protocol("the passkey's key could not be decrypted (wrong PRF output)".into())
    })?;
    let raw = private_key
        .decrypt(&enc(user_key)?)
        .map_err(|_| BwError::Protocol("the passkey's user key could not be decrypted".into()))?;
    symmetric_from(&raw).map(Some)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};

    #[test]
    fn prf_input_is_the_hashed_label() {
        assert_eq!(prf_input(), passw0rd_crypto::sha256(b"passwordless-login"));
    }

    #[test]
    fn device_response_shape() {
        let request = webauthn::request(
            &json!({ "challenge": "AAECAwQFBgcICQoLDA0ODxAREhM", "rpId": "example.com" }),
            "https://vault.example.com",
        )
        .unwrap();
        let assertion = Assertion {
            credential_id: vec![1, 2, 3],
            authenticator_data: vec![4],
            signature: vec![5],
            user_handle: vec![6, 7],
            used_app_id: false,
            prf: Some(Zeroizing::new(vec![9; 32])),
        };
        let v: Value = serde_json::from_str(&device_response(&request, &assertion)).unwrap();
        assert_eq!(v["id"], "AQID");
        assert_eq!(v["type"], "public-key");
        assert_eq!(v["extensions"], json!({}));
        assert_eq!(v["response"]["userHandle"], "Bgc");
        assert!(v["response"]["clientDataJSON"].is_string());
        // The PRF output is never sent.
        assert!(!v.to_string().contains("CQkJ"));
    }

    /// The key set the web vault stores when a passkey is set up for vault encryption.
    fn key_set(user_key: &SymmetricKey, prf: &[u8; 32]) -> Value {
        let prf_key =
            stretch_master_key(&ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(prf))).unwrap();
        let (private_key, pkcs8) = RsaPrivateKey::generate().unwrap();
        let public = RsaPublicKey::from_spki(private_key.public_key_spki()).unwrap();
        json!({ "userDecryptionOptions": { "webAuthnPrfOption": {
            "encryptedPrivateKey": prf_key.encrypt(&pkcs8).unwrap().to_string(),
            "encryptedUserKey": public.encrypt_sha1(&user_key.to_bytes()).unwrap().to_string(),
        }}})
    }

    #[test]
    fn prf_unlocks_the_user_key() {
        let user = SymmetricKey::generate().unwrap();
        let prf = [7u8; 32];
        let body = key_set(&user, &prf);
        let got = user_key(&body, Some(&prf)).unwrap().unwrap();
        assert_eq!(*got.to_bytes(), *user.to_bytes());

        // No PRF output, or no key set: logged in but locked.
        assert!(user_key(&body, None).unwrap().is_none());
        assert!(user_key(&json!({}), Some(&prf)).unwrap().is_none());
        assert!(
            user_key(
                &json!({ "userDecryptionOptions": { "webAuthnPrfOption": null } }),
                Some(&prf)
            )
            .unwrap()
            .is_none()
        );
        // A different credential's PRF output fails.
        assert!(user_key(&body, Some(&[8u8; 32])).is_err());
        assert!(user_key(&body, Some(&[7u8; 16])).is_err());
    }
}
