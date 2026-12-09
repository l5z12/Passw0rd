//! Login with device (Bitwarden "auth requests").
//!
//! * **Requesting** (a device that wants to log in): an ephemeral RSA-2048 key pair and a
//!   25-character access code. The server holds the request until a device where the account is
//!   unlocked approves it by encrypting the user key with the request's public key. The access
//!   code then stands in for the master password hash in the token request.
//! * **Approving** (a device that is logged in): list the account's pending requests, show the
//!   fingerprint phrase, and encrypt the user key to the request's public key. A denial sends no
//!   key at all (Bitwarden's clients encrypt the key even when denying).
//!
//! Both devices show the fingerprint phrase of (lower-cased e-mail, request public key) so the
//! user can tell that the request they approve is the one they made.

use std::time::Duration;

use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{ProtectedKey, Zeroizing, b64, random_below};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::api::{Api, status_error};
use crate::env::endpoint;
use crate::json::{error_message, str_field};
use crate::keys::{enc, symmetric_from};
use crate::{BwError, Result, fingerprint, time};

/// Requests older than this are no longer answered (Bitwarden's default; Vaultwarden is
/// stricter).
pub const REQUEST_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// How often a waiting device asks whether its request was answered.
pub const POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Server limit for the access code.
const ACCESS_CODE_LEN: usize = 25;
const ACCESS_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
/// `AuthRequestType.AuthenticateAndUnlock`.
const TYPE_AUTHENTICATE_AND_UNLOCK: u8 = 0;
/// `AuthRequestType.AdminApproval`.
const TYPE_ADMIN_APPROVAL: u8 = 2;

/// The fingerprint phrase both devices show for a request.
pub fn phrase(email: &str, public_key_der: &[u8]) -> Result<Vec<String>> {
    fingerprint::phrase(&email.trim().to_lowercase(), public_key_der)
}

/// Request ids go into URL paths.
fn is_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn access_code() -> Result<Zeroizing<String>> {
    let len = u32::try_from(ACCESS_CODE_ALPHABET.len()).unwrap_or(u32::MAX);
    let mut code = Zeroizing::new(String::with_capacity(ACCESS_CODE_LEN));
    for _ in 0..ACCESS_CODE_LEN {
        code.push(char::from(
            ACCESS_CODE_ALPHABET[random_below(len)? as usize],
        ));
    }
    Ok(code)
}

// ---- requesting -----------------------------------------------------------------------------

/// What the approving device sent.
pub enum ApprovedKey {
    /// Current clients send the user key.
    User(SymmetricKey),
    /// Older clients sent the master key (with the master password hash).
    Master(ProtectedKey<32>),
}

impl std::fmt::Debug for ApprovedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::User(_) => "ApprovedKey::User(<redacted>)",
            Self::Master(_) => "ApprovedKey::Master(<redacted>)",
        })
    }
}

/// A request this device made.
pub struct Outgoing {
    pub id: String,
    pub access_code: Zeroizing<String>,
    private_key: RsaPrivateKey,
    /// The private key, to save a request that is answered later (admin approval).
    pkcs8: Zeroizing<Vec<u8>>,
    pub fingerprint: Vec<String>,
    /// Set once another device approved the request.
    pub key: Option<ApprovedKey>,
}

impl std::fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outgoing")
            .field("id", &self.id)
            .field("approved", &self.key.is_some())
            .finish_non_exhaustive()
    }
}

/// The state of a request this device made.
#[derive(Debug)]
pub enum Answer {
    Pending,
    Approved(ApprovedKey),
    /// Denied, expired or withdrawn (Vaultwarden deletes denied requests).
    Denied,
}

/// A new request's keys and body.
struct Draft {
    email: String,
    private_key: RsaPrivateKey,
    pkcs8: Zeroizing<Vec<u8>>,
    code: Zeroizing<String>,
    body: Value,
}

fn draft(api: &Api, email: &str, kind: u8) -> Result<Draft> {
    let email = passw0rd_crypto::bitwarden::normalize_email(email);
    let (private_key, pkcs8) = RsaPrivateKey::generate()?;
    let code = access_code()?;
    let body = json!({
        "email": email,
        "publicKey": b64::encode(private_key.public_key_spki()),
        "deviceIdentifier": api.device.identifier,
        "accessCode": code.as_str(),
        "type": kind,
    });
    Ok(Draft {
        email,
        private_key,
        pkcs8,
        code,
        body,
    })
}

impl Draft {
    fn sent(self, response: &Value) -> Result<Outgoing> {
        let id = str_field(response, "id")
            .filter(|id| is_id(id))
            .ok_or_else(|| BwError::Protocol("the login request has no id".into()))?
            .to_owned();
        let fingerprint = phrase(&self.email, self.private_key.public_key_spki())?;
        Ok(Outgoing {
            id,
            access_code: self.code,
            private_key: self.private_key,
            pkcs8: self.pkcs8,
            fingerprint,
            key: None,
        })
    }
}

/// Asks an organization admin to approve this device (trusted devices). Needs the session of an
/// SSO login. The admin may answer days later, so the caller saves the request
/// ([`Outgoing::save`]) and checks it with [`poll_admin`].
pub async fn create_admin(api: &Api, email: &str) -> Result<Outgoing> {
    let draft = draft(api, email, TYPE_ADMIN_APPROVAL)?;
    let response = api
        .api(
            Method::POST,
            "/auth-requests/admin-request",
            Some(&draft.body),
        )
        .await?;
    draft.sent(&response)
}

/// Asks the server whether an admin answered the request (needs the session).
pub async fn poll_admin(api: &Api, request: &Outgoing) -> Result<Answer> {
    match api.get(&format!("/auth-requests/{}", request.id)).await {
        Ok(response) => answer(&request.private_key, &response),
        // Withdrawn or expired.
        Err(BwError::NotFound) => Ok(Answer::Denied),
        Err(e) => Err(e),
    }
}

impl Outgoing {
    /// The request for saving (secret: holds the request's private key).
    pub fn save(&self) -> Zeroizing<String> {
        Zeroizing::new(
            json!({
                "id": self.id,
                "accessCode": self.access_code.as_str(),
                "privateKey": b64::encode(&self.pkcs8),
            })
            .to_string(),
        )
    }

    /// A saved request.
    pub fn restore(email: &str, saved: &str) -> Result<Self> {
        let damaged = || BwError::Protocol("damaged saved login request".into());
        let v: Value = serde_json::from_str(saved).map_err(|_| damaged())?;
        let id = str_field(&v, "id")
            .filter(|id| is_id(id))
            .ok_or_else(damaged)?;
        let pkcs8 = str_field(&v, "privateKey")
            .and_then(b64::decode)
            .ok_or_else(damaged)?;
        let private_key = RsaPrivateKey::from_pkcs8(&pkcs8)?;
        let fingerprint = phrase(email, private_key.public_key_spki())?;
        Ok(Self {
            id: id.to_owned(),
            access_code: Zeroizing::new(str_field(&v, "accessCode").unwrap_or_default().to_owned()),
            private_key,
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
            fingerprint,
            key: None,
        })
    }
}

/// Asks the account's other devices to approve a login from this one.
pub async fn create(api: &Api, email: &str) -> Result<Outgoing> {
    let draft = draft(api, email, TYPE_AUTHENTICATE_AND_UNLOCK)?;
    let body = draft.body.clone();
    let url = endpoint(&api.env.api, "/auth-requests");
    let (status, response) = api.anonymous(|c| c.post(&url).json(&body)).await?;
    if !status.is_success() {
        // Both servers answer "not found" for unknown accounts and for devices the account has
        // never logged in from, so as not to reveal which accounts exist.
        let message = error_message(&response).unwrap_or_default().to_lowercase();
        if status == StatusCode::NOT_FOUND
            || message.contains("not found")
            || message.contains("doesn't exist")
        {
            return Err(BwError::Invalid(
                "logging in with a device works only on a device that has logged in to this \
                 account before; log in with the master password once"
                    .into(),
            ));
        }
        return Err(status_error(status, &response));
    }
    draft.sent(&response)
}

/// Asks the server whether the request was answered.
pub async fn poll(api: &Api, request: &Outgoing) -> Result<Answer> {
    let mut url = reqwest::Url::parse(&endpoint(
        &api.env.api,
        &format!("/auth-requests/{}/response", request.id),
    ))
    .map_err(|_| BwError::Protocol("login request URL".into()))?;
    url.query_pairs_mut()
        .append_pair("code", request.access_code.as_str());
    let (status, response) = api.anonymous(|c| c.get(url)).await?;
    if status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST {
        return Ok(Answer::Denied);
    }
    if !status.is_success() {
        return Err(status_error(status, &response));
    }
    answer(&request.private_key, &response)
}

/// Bitwarden reports pending requests as `requestApproved: false` without a response date;
/// Vaultwarden as `null`.
fn answered(v: &Value) -> Option<bool> {
    let approved = v.get("requestApproved").and_then(Value::as_bool)?;
    let responded = v.get("responseDate").is_some_and(|d| !d.is_null());
    (approved || responded).then_some(approved)
}

fn answer(private_key: &RsaPrivateKey, response: &Value) -> Result<Answer> {
    match answered(response) {
        None => Ok(Answer::Pending),
        Some(false) => Ok(Answer::Denied),
        Some(true) => {
            let key = str_field(response, "key")
                .filter(|k| !k.is_empty())
                .ok_or_else(|| BwError::Protocol("the approval carries no key".into()))?;
            let plain = private_key
                .decrypt(&enc(key)?)
                .map_err(|_| BwError::Protocol("the approval could not be decrypted".into()))?;
            let legacy = str_field(response, "masterPasswordHash").is_some_and(|h| !h.is_empty());
            if legacy {
                if plain.len() != 32 {
                    return Err(BwError::Protocol("unexpected key length".into()));
                }
                Ok(Answer::Approved(ApprovedKey::Master(
                    ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&plain)),
                )))
            } else {
                Ok(Answer::Approved(ApprovedKey::User(symmetric_from(&plain)?)))
            }
        }
    }
}

// ---- approving ------------------------------------------------------------------------------

/// A pending request from another device, as shown to the user.
#[derive(Debug, Clone)]
pub struct Incoming {
    pub id: String,
    pub public_key: Vec<u8>,
    /// The kind of device ("Chrome", "Android", ...), as the server describes it.
    pub device: String,
    pub ip_address: String,
    /// Unix milliseconds.
    pub created: i64,
    pub fingerprint: Vec<String>,
}

fn incoming(email: &str, v: &Value, now_ms: i64) -> Option<Incoming> {
    if answered(v).is_some() {
        return None;
    }
    let created = time::parse(str_field(v, "creationDate")?)?;
    let lifetime = i64::try_from(REQUEST_LIFETIME.as_millis()).unwrap_or(i64::MAX);
    if now_ms.saturating_sub(created) > lifetime {
        return None;
    }
    let public_key = b64::decode(str_field(v, "publicKey")?)?.to_vec();
    // Rejects keys that are not RSA public keys before anything is shown.
    RsaPublicKey::from_spki(&public_key).ok()?;
    let fingerprint = phrase(email, &public_key).ok()?;
    Some(Incoming {
        id: str_field(v, "id").filter(|id| is_id(id))?.to_owned(),
        public_key,
        device: str_field(v, "requestDeviceType")
            .unwrap_or_default()
            .to_owned(),
        ip_address: str_field(v, "requestIpAddress")
            .unwrap_or_default()
            .to_owned(),
        created,
        fingerprint,
    })
}

/// Pending requests, newest first; one per requesting device (servers accept only the newest).
pub fn parse_pending(email: &str, list: &Value, now_ms: i64) -> Vec<Incoming> {
    let items = list
        .get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut seen_devices = std::collections::HashSet::new();
    let mut sorted: Vec<&Value> = items.iter().collect();
    sorted.sort_by_key(|v| std::cmp::Reverse(time::parse_or_zero(str_field(v, "creationDate"))));
    sorted
        .into_iter()
        .filter(|v| {
            // Older servers do not name the device; keep those requests.
            str_field(v, "requestDeviceIdentifier")
                .is_none_or(|d| seen_devices.insert(d.to_owned()))
        })
        .filter_map(|v| incoming(email, v, now_ms))
        .collect()
}

/// The account's pending requests.
pub async fn pending(api: &Api, email: &str) -> Result<Vec<Incoming>> {
    let list = match api.get("/auth-requests/pending").await {
        Ok(list) => list,
        // Older servers only list all requests.
        Err(BwError::NotFound) => api.get("/auth-requests").await?,
        Err(e) => return Err(e),
    };
    Ok(parse_pending(email, &list, passw0rd_vault::now_ms()))
}

/// The answer to a request: the user key encrypted to the request's public key, or (denial)
/// nothing.
pub fn answer_body(
    user_key: &SymmetricKey,
    public_key_der: &[u8],
    device_identifier: &str,
    approve: bool,
) -> Result<Value> {
    let key = if approve {
        RsaPublicKey::from_spki(public_key_der)?
            .encrypt_sha1(&user_key.to_bytes())?
            .to_string()
    } else {
        String::new()
    };
    Ok(json!({
        "key": key,
        "masterPasswordHash": null,
        "deviceIdentifier": device_identifier,
        "requestApproved": approve,
    }))
}

/// Sends the answer.
pub async fn respond(api: &Api, id: &str, body: &Value) -> Result<()> {
    if !is_id(id) {
        return Err(BwError::Invalid("unexpected request id".into()));
    }
    api.api(Method::PUT, &format!("/auth-requests/{id}"), Some(body))
        .await
        .map(|_| ())
        .map_err(|e| match e {
            BwError::NotFound => BwError::Invalid("the login request has expired".into()),
            e => e,
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn access_codes_fit_the_server_limit() {
        let a = access_code().unwrap();
        assert_eq!(a.len(), ACCESS_CODE_LEN);
        assert!(a.bytes().all(|b| ACCESS_CODE_ALPHABET.contains(&b)));
        assert_ne!(*a, *access_code().unwrap());
    }

    #[test]
    fn approval_round_trip() {
        let (private_key, _) = RsaPrivateKey::generate().unwrap();
        let user_key = SymmetricKey::generate().unwrap();
        let body = answer_body(&user_key, private_key.public_key_spki(), "dev", true).unwrap();
        assert_eq!(body["requestApproved"], json!(true));
        let response =
            json!({ "requestApproved": true, "key": body["key"], "masterPasswordHash": null });
        let Answer::Approved(ApprovedKey::User(k)) = answer(&private_key, &response).unwrap()
        else {
            panic!("expected the user key")
        };
        assert_eq!(&k.to_bytes()[..], &user_key.to_bytes()[..]);

        // A denial carries no key.
        let deny = answer_body(&user_key, private_key.public_key_spki(), "dev", false).unwrap();
        assert_eq!(deny["key"], json!(""));
        assert!(matches!(
            answer(
                &private_key,
                &json!({ "requestApproved": false, "responseDate": "2026-11-09T12:00:00Z" })
            )
            .unwrap(),
            Answer::Denied
        ));
        assert!(matches!(
            answer(&private_key, &json!({ "requestApproved": null })).unwrap(),
            Answer::Pending
        ));
        // Bitwarden: pending requests read "not approved" with no response date.
        assert!(matches!(
            answer(
                &private_key,
                &json!({ "requestApproved": false, "responseDate": null })
            )
            .unwrap(),
            Answer::Pending
        ));
    }

    #[test]
    fn legacy_approval_carries_the_master_key() {
        let (private_key, _) = RsaPrivateKey::generate().unwrap();
        let master = [7u8; 32];
        let key = RsaPublicKey::from_spki(private_key.public_key_spki())
            .unwrap()
            .encrypt_sha1(&master)
            .unwrap()
            .to_string();
        let response =
            json!({ "requestApproved": true, "key": key, "masterPasswordHash": "2.x|y|z" });
        let Answer::Approved(ApprovedKey::Master(k)) = answer(&private_key, &response).unwrap()
        else {
            panic!("expected the master key")
        };
        k.expose(|k| assert_eq!(k, &master));
    }

    #[test]
    fn pending_requests_are_filtered() {
        let (a, _) = RsaPrivateKey::generate().unwrap();
        let (b, _) = RsaPrivateKey::generate().unwrap();
        let now = time::parse("2026-11-09T12:00:00Z").unwrap();
        let req = |id: &str, key: &RsaPrivateKey, created: &str, device: &str, approved: Value| {
            json!({
                "id": id,
                "publicKey": b64::encode(key.public_key_spki()),
                "requestDeviceType": "Chrome",
                "requestDeviceIdentifier": device,
                "requestIpAddress": "192.0.2.1",
                "creationDate": created,
                "requestApproved": approved,
            })
        };
        let list = json!({ "data": [
            req("old", &a, "2026-11-09T11:50:00Z", "d1", Value::Null),
            req("new", &b, "2026-11-09T11:58:00Z", "d1", Value::Null),
            req("expired", &a, "2026-11-09T11:00:00Z", "d2", Value::Null),
            req("answered", &a, "2026-11-09T11:59:00Z", "d3", json!(true)),
            req("other", &a, "2026-11-09T11:59:30Z", "d4", json!(false)),
        ]});
        let got = parse_pending("User@Example.com", &list, now);
        let ids: Vec<&str> = got.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["other", "new"]);
        assert_eq!(
            got[1].fingerprint,
            phrase("user@example.com", b.public_key_spki()).unwrap()
        );
    }
}
