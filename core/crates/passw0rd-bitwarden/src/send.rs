//! Bitwarden Send: text or a file shared through an end-to-end encrypted link.
//!
//! Every Send has 16 bytes of random key material. HKDF-SHA256 (salt `bitwarden-send`, info
//! `send`) stretches it into the AES-256-CBC-HMAC key that encrypts the name, notes, text, file
//! name and file. The material travels in the link's fragment, which browsers never send to the
//! server, and is stored with the Send wrapped by the user key. A Send password is hashed with
//! PBKDF2-SHA256 (100,000 iterations, the key material as salt) before it leaves the device.
//!
//! This module holds the format (keys, links, JSON) and opening links shared by others; the
//! account's own Sends are managed in [`crate::account`].

use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{ProtectedKey, Zeroizing, b64, kdf, random_array};
use passw0rd_proto::v1::{BitwardenRegion, SendDetail, SendDraft, SendSummary, SendType};
use reqwest::StatusCode;
use serde_json::{Value, json};
use url::Url;

use crate::api::{Api, DeviceInfo, status_error};
use crate::env::{Environment, endpoint, parse_url};
use crate::json::{error_message, str_field};
use crate::keys::enc;
use crate::{BwError, Result, time};

pub const KEY_MATERIAL_LEN: usize = 16;
const PASSWORD_ITERATIONS: u32 = 100_000;
/// Bitwarden's limit for a file Send.
pub const MAX_FILE_SIZE: u64 = 500 * 1024 * 1024;
/// The server deletes a Send at most this long after it is saved.
pub const MAX_DELETION_DAYS: i64 = 31;
const DAY_MS: i64 = 86_400_000;
/// The server limits each encrypted value to 1,000 characters, which holds 687 bytes of text.
const MAX_TEXT_BYTES: usize = 687;

/// `authType` values (Bitwarden 2025.9+; older servers infer it from the password).
const AUTH_PASSWORD: i64 = 1;
const AUTH_NONE: i64 = 2;

pub type KeyMaterial = ProtectedKey<KEY_MATERIAL_LEN>;

pub fn new_material() -> Result<KeyMaterial> {
    let raw = Zeroizing::new(random_array::<KEY_MATERIAL_LEN>()?);
    Ok(KeyMaterial::from_fn(|k| k.copy_from_slice(&*raw)))
}

fn material_from(bytes: &[u8]) -> Result<KeyMaterial> {
    if bytes.len() != KEY_MATERIAL_LEN {
        return Err(BwError::Protocol("unexpected Send key length".into()));
    }
    Ok(KeyMaterial::from_fn(|k| k.copy_from_slice(bytes)))
}

/// The key that encrypts the Send's content.
pub fn derive_key(material: &KeyMaterial) -> Result<SymmetricKey> {
    let mut out = Zeroizing::new([0u8; 64]);
    material.expose(|m| kdf::hkdf_sha256(m, b"bitwarden-send", b"send", &mut *out))?;
    Ok(SymmetricKey::from_bytes(&*out)?)
}

/// What the server stores (and checks) for a Send password.
pub fn hash_password(password: &[u8], material: &KeyMaterial) -> Result<String> {
    if password.is_empty() {
        return Err(BwError::Invalid("enter the password".into()));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    material.expose(|m| kdf::pbkdf2_sha256(password, m, PASSWORD_ITERATIONS, &mut *out))?;
    Ok(b64::encode(&*out))
}

/// The link recipients open: the access id and the key material, both in the fragment.
#[must_use]
pub fn link(env: &Environment, access_id: &str, material: &KeyMaterial) -> Zeroizing<String> {
    let base = match env.region {
        BitwardenRegion::Us => "https://send.bitwarden.com/#".to_owned(),
        BitwardenRegion::Eu => "https://vault.bitwarden.eu/#/send/".to_owned(),
        BitwardenRegion::SelfHosted => endpoint(&env.web_vault, "/#/send/"),
    };
    let key = Zeroizing::new(material.expose(|m| b64::encode_url_unpadded(m)));
    Zeroizing::new(format!("{base}{access_id}/{}", key.as_str()))
}

/// A parsed Send link.
pub struct Link {
    pub env: Environment,
    pub access_id: String,
    pub material: KeyMaterial,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("server", &self.env.display_host())
            .field("access_id", &self.access_id)
            .finish_non_exhaustive()
    }
}

fn bad_link() -> BwError {
    BwError::Invalid(
        "that is not a Send link (it looks like https://send.bitwarden.com/#…/… or \
         https://your.server/#/send/…/…)"
            .into(),
    )
}

/// Reads a link made by any Bitwarden client: `https://send.bitwarden.com/#<id>/<key>`, or a web
/// vault's `https://<server>/#/send/<id>/<key>` (cloud or self-hosted; the API is the server's).
pub fn parse_link(input: &str) -> Result<Link> {
    let text = input.trim();
    let (location, fragment) = text.split_once('#').ok_or_else(bad_link)?;
    let base = parse_url(location).map_err(|_| bad_link())?;
    let rest = fragment.trim_start_matches('/');
    let rest = rest.strip_prefix("send/").unwrap_or(rest);
    let mut parts = rest.trim_end_matches('/').split('/');
    let (Some(access_id), Some(key), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad_link());
    };
    let id_ok = (1..=64).contains(&access_id.len())
        && access_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !id_ok {
        return Err(bad_link());
    }
    let material = b64::decode_url(key)
        .ok_or_else(bad_link)
        .and_then(|k| material_from(&k).map_err(|_| bad_link()))?;
    let host = base.host_str().unwrap_or_default().to_ascii_lowercase();
    let env = match host.as_str() {
        "send.bitwarden.com" | "vault.bitwarden.com" | "bitwarden.com" => Environment::us(),
        "send.bitwarden.eu" | "vault.bitwarden.eu" | "bitwarden.eu" => Environment::eu(),
        _ => Environment::self_hosted(base.as_str())?,
    };
    Ok(Link {
        env,
        access_id: access_id.to_owned(),
        material,
    })
}

// ---- the account's Sends --------------------------------------------------------------------

fn decrypt_text(key: &SymmetricKey, v: Option<&str>) -> Result<String> {
    match v.filter(|s| !s.is_empty()) {
        None => Ok(String::new()),
        Some(s) => {
            let plain = key
                .decrypt(&enc(s)?)
                .map_err(|_| BwError::Protocol("a Send could not be decrypted".into()))?;
            String::from_utf8(plain.to_vec())
                .map_err(|_| BwError::Protocol("a Send's text is not UTF-8".into()))
        }
    }
}

fn number(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn kind(raw: &Value) -> Result<SendType> {
    match raw.get("type").and_then(Value::as_i64) {
        Some(0) => Ok(SendType::Text),
        Some(1) => Ok(SendType::File),
        _ => Err(BwError::Unsupported(
            "a kind of Send Passw0rd does not support".into(),
        )),
    }
}

/// Decrypts one of the account's Sends (a `/sync` or `/sends` entry). Returns its content and
/// key material.
pub fn decrypt(raw: &Value, user_key: &SymmetricKey) -> Result<(SendDetail, KeyMaterial)> {
    let id = str_field(raw, "id")
        .ok_or_else(|| BwError::Protocol("a Send without an id".into()))?
        .to_owned();
    let send_type = kind(raw)?;
    let wrapped =
        str_field(raw, "key").ok_or_else(|| BwError::Protocol("a Send without a key".into()))?;
    let material = user_key
        .decrypt(&enc(wrapped)?)
        .map_err(|_| BwError::Protocol("a Send's key could not be decrypted".into()))
        .and_then(|m| material_from(&m))?;
    let key = derive_key(&material)?;
    let text = raw.get("text").filter(|t| t.is_object());
    let file = raw.get("file").filter(|f| f.is_object());
    let flag = |k: &str| raw.get(k).and_then(Value::as_bool).unwrap_or(false);
    let has_password = match raw.get("authType").and_then(Value::as_i64) {
        Some(t) => t == AUTH_PASSWORD,
        None => str_field(raw, "password").is_some_and(|p| !p.is_empty()),
    };
    let summary = SendSummary {
        id,
        r#type: send_type as i32,
        name: decrypt_text(&key, str_field(raw, "name"))?,
        file_name: decrypt_text(&key, file.and_then(|f| str_field(f, "fileName")))?,
        file_size: number(file.and_then(|f| f.get("size"))).unwrap_or(0),
        deletion_date: time::parse_or_zero(str_field(raw, "deletionDate")),
        expiration_date: time::parse_or_zero(str_field(raw, "expirationDate")),
        revision_date: time::parse_or_zero(str_field(raw, "revisionDate")),
        max_access_count: number(raw.get("maxAccessCount"))
            .and_then(|n| i32::try_from(n).ok())
            .unwrap_or(0),
        access_count: number(raw.get("accessCount"))
            .and_then(|n| i32::try_from(n).ok())
            .unwrap_or(0),
        disabled: flag("disabled"),
        has_password,
        hide_email: flag("hideEmail"),
    };
    let detail = SendDetail {
        summary: Some(summary),
        notes: decrypt_text(&key, str_field(raw, "notes"))?,
        text: decrypt_text(&key, text.and_then(|t| str_field(t, "text")))?,
        hide_text: text
            .and_then(|t| t.get("hidden"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    Ok((detail, material))
}

/// Checks a draft before anything is encrypted or sent.
pub fn validate(draft: &SendDraft, now_ms: i64) -> Result<()> {
    if draft.name.trim().is_empty() {
        return Err(BwError::Invalid("enter a name for the Send".into()));
    }
    for (value, what) in [
        (&draft.name, "name"),
        (&draft.notes, "notes"),
        (&draft.text, "text"),
    ] {
        if value.len() > MAX_TEXT_BYTES {
            return Err(BwError::Invalid(format!(
                "the {what} is too long: a Send holds at most about 680 characters"
            )));
        }
    }
    if SendType::try_from(draft.r#type) == Ok(SendType::Text) && draft.text.is_empty() {
        return Err(BwError::Invalid("enter the text to send".into()));
    }
    if draft.deletion_date <= now_ms {
        return Err(BwError::Invalid(
            "the deletion date must be in the future".into(),
        ));
    }
    if draft.deletion_date > now_ms + MAX_DELETION_DAYS * DAY_MS {
        return Err(BwError::Invalid(format!(
            "the deletion date can be at most {MAX_DELETION_DAYS} days away"
        )));
    }
    if draft.expiration_date != 0 {
        if draft.expiration_date <= now_ms {
            return Err(BwError::Invalid(
                "the expiration date must be in the future".into(),
            ));
        }
        if draft.expiration_date > draft.deletion_date {
            return Err(BwError::Invalid(
                "the Send cannot expire after it is deleted".into(),
            ));
        }
    }
    if draft.max_access_count < 0 {
        return Err(BwError::Invalid(
            "the maximum access count cannot be negative".into(),
        ));
    }
    Ok(())
}

/// What a request body needs besides the draft.
pub struct Sealing<'a> {
    pub user_key: &'a SymmetricKey,
    pub material: &'a KeyMaterial,
    /// A new password's hash.
    pub password_hash: Option<String>,
    /// The Send already has a password that stays.
    pub keeps_password: bool,
    /// File Sends: the encrypted file name (kept on edit) and the encrypted file's length.
    pub file_name: Option<String>,
    pub file_length: Option<u64>,
}

/// The create / update body for `/sends`.
pub fn request_body(draft: &SendDraft, s: &Sealing<'_>) -> Result<Value> {
    let key = derive_key(s.material)?;
    let seal = |text: &str| -> Result<Value> {
        if text.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(json!(key.encrypt(text.as_bytes())?.to_string()))
        }
    };
    let material = Zeroizing::new(s.material.expose(|m| m.to_vec()));
    let send_type = SendType::try_from(draft.r#type).unwrap_or(SendType::Text);
    let date = |ms: i64| {
        if ms == 0 {
            Value::Null
        } else {
            json!(time::format(ms))
        }
    };
    let mut body = json!({
        "type": send_type as i32,
        "name": seal(draft.name.trim())?,
        "notes": seal(&draft.notes)?,
        "key": s.user_key.encrypt(&material)?.to_string(),
        "maxAccessCount": if draft.max_access_count > 0 { json!(draft.max_access_count) } else { Value::Null },
        "expirationDate": date(draft.expiration_date),
        "deletionDate": date(draft.deletion_date),
        "password": s.password_hash,
        "authType": if s.password_hash.is_some() || s.keeps_password { AUTH_PASSWORD } else { AUTH_NONE },
        "disabled": draft.disabled,
        "hideEmail": draft.hide_email,
        "text": Value::Null,
        "file": Value::Null,
    });
    match send_type {
        SendType::Text => {
            body["text"] = json!({ "text": seal(&draft.text)?, "hidden": draft.hide_text });
        }
        SendType::File => {
            body["file"] = json!({ "fileName": s.file_name });
            if let Some(n) = s.file_length {
                body["fileLength"] = json!(n);
            }
        }
    }
    Ok(body)
}

// ---- opening a link -------------------------------------------------------------------------

/// An opened Send, kept so that its file can be downloaded.
pub struct Receipt {
    api: Api,
    access_id: String,
    material: KeyMaterial,
    password_hash: Option<Zeroizing<String>>,
    /// The token of the `send_access` grant (current servers).
    token: Option<Zeroizing<String>>,
    pub file_id: Option<String>,
}

impl std::fmt::Debug for Receipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Receipt")
            .field("access_id", &self.access_id)
            .finish_non_exhaustive()
    }
}

/// The result of opening a link.
#[derive(Debug)]
pub enum Opened {
    /// The Send has a password; none or a wrong one was given.
    PasswordRequired { wrong: bool },
    Send {
        content: Box<passw0rd_proto::v1::ReceivedSend>,
        receipt: Box<Receipt>,
    },
}

fn unavailable() -> BwError {
    BwError::Server("this Send does not exist or is no longer available".into())
}

enum Grant {
    Token(Zeroizing<String>),
    PasswordRequired {
        wrong: bool,
    },
    /// The server predates the `send_access` grant.
    Unsupported,
}

/// The `send_access` token grant (Bitwarden 2025.10+).
async fn send_access_grant(api: &Api, access_id: &str, hash: Option<&str>) -> Result<Grant> {
    let device_type = crate::api::DEVICE_TYPE_WINDOWS_DESKTOP.to_string();
    let mut form = vec![
        ("grant_type", "send_access"),
        ("client_id", "send"),
        ("scope", "api.send.access"),
        ("send_id", access_id),
        ("device_type", device_type.as_str()),
    ];
    if let Some(h) = hash {
        form.push(("password_hash_b64", h));
    }
    let url = endpoint(&api.env.identity, "/connect/token");
    let (status, body) = api.anonymous(|c| c.post(&url).form(&form)).await?;
    if status.is_success() {
        let token = str_field(&body, "access_token")
            .ok_or_else(|| BwError::Protocol("token response without access_token".into()))?;
        return Ok(Grant::Token(Zeroizing::new(token.to_owned())));
    }
    let error = str_field(&body, "error").unwrap_or_default();
    match str_field(&body, "send_access_error_type").unwrap_or_default() {
        "password_hash_b64_required" => return Ok(Grant::PasswordRequired { wrong: false }),
        "password_hash_b64_invalid" => return Ok(Grant::PasswordRequired { wrong: true }),
        "send_id_invalid" => return Err(unavailable()),
        "email_required" | "email_and_otp_required" => {
            return Err(BwError::Unsupported(
                "this Send is only for specific e-mail addresses; open it in a browser".into(),
            ));
        }
        _ => {}
    }
    if status == StatusCode::NOT_FOUND
        || matches!(
            error,
            "unsupported_grant_type" | "invalid_client" | "invalid_scope"
        )
    {
        return Ok(Grant::Unsupported);
    }
    Err(status_error(status, &body))
}

/// Opens a Send link. `password` is the recipient's input once the Send asked for one.
pub async fn open(link: Link, password: Option<&[u8]>) -> Result<Opened> {
    let device = DeviceInfo::new(passw0rd_crypto::uuid_v4()?);
    let api = Api::new(link.env.clone(), device)?;
    let hash = match password.filter(|p| !p.is_empty()) {
        Some(p) => Some(Zeroizing::new(hash_password(p, &link.material)?)),
        None => None,
    };
    let given = hash.is_some();
    let mut token = None;
    let (status, body) = match send_access_grant(
        &api,
        &link.access_id,
        hash.as_deref().map(String::as_str),
    )
    .await?
    {
        Grant::PasswordRequired { wrong } => return Ok(Opened::PasswordRequired { wrong }),
        Grant::Token(t) => {
            let url = endpoint(&api.env.api, "/sends/access/");
            let result = api
                .anonymous(|c| c.post(&url).bearer_auth(t.as_str()).json(&json!({})))
                .await?;
            token = Some(t);
            result
        }
        Grant::Unsupported => {
            let url = endpoint(&api.env.api, &format!("/sends/access/{}", link.access_id));
            let request = json!({ "password": hash.as_deref().map(String::as_str) });
            api.anonymous(|c| c.post(&url).json(&request)).await?
        }
    };
    if !status.is_success() {
        let message = error_message(&body).unwrap_or_default().to_lowercase();
        if status == StatusCode::UNAUTHORIZED
            || (status == StatusCode::BAD_REQUEST && message.contains("password"))
        {
            return Ok(Opened::PasswordRequired { wrong: given });
        }
        if status == StatusCode::NOT_FOUND {
            return Err(unavailable());
        }
        return Err(status_error(status, &body));
    }
    let key = derive_key(&link.material)?;
    let send_type = kind(&body)?;
    let text = body.get("text").filter(|t| t.is_object());
    let file = body.get("file").filter(|f| f.is_object());
    let content = passw0rd_proto::v1::ReceivedSend {
        password_required: false,
        wrong_password: false,
        receipt_id: String::new(),
        r#type: send_type as i32,
        name: decrypt_text(&key, str_field(&body, "name"))?,
        text: decrypt_text(&key, text.and_then(|t| str_field(t, "text")))?,
        hide_text: text
            .and_then(|t| t.get("hidden"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        file_name: decrypt_text(&key, file.and_then(|f| str_field(f, "fileName")))?,
        file_size: number(file.and_then(|f| f.get("size"))).unwrap_or(0),
        expiration_date: time::parse_or_zero(str_field(&body, "expirationDate")),
        creator: str_field(&body, "creatorIdentifier")
            .unwrap_or_default()
            .to_owned(),
    };
    let receipt = Receipt {
        file_id: file.and_then(|f| str_field(f, "id")).map(str::to_owned),
        access_id: str_field(&body, "id").unwrap_or(&link.access_id).to_owned(),
        api,
        material: link.material,
        password_hash: hash,
        token,
    };
    Ok(Opened::Send {
        content: Box::new(content),
        receipt: Box::new(receipt),
    })
}

/// Downloads and decrypts the file of an opened file Send.
pub async fn download(receipt: &Receipt) -> Result<Zeroizing<Vec<u8>>> {
    let file_id = receipt
        .file_id
        .as_deref()
        .ok_or_else(|| BwError::Invalid("this Send has no file".into()))?;
    let api = &receipt.api;
    let (status, body) = match &receipt.token {
        Some(t) => {
            let url = endpoint(&api.env.api, &format!("/sends/access/file/{file_id}"));
            api.anonymous(|c| c.post(&url).bearer_auth(t.as_str()).json(&json!({})))
                .await?
        }
        None => {
            let url = endpoint(
                &api.env.api,
                &format!("/sends/{}/access/file/{file_id}", receipt.access_id),
            );
            let request =
                json!({ "password": receipt.password_hash.as_deref().map(String::as_str) });
            api.anonymous(|c| c.post(&url).json(&request)).await?
        }
    };
    if !status.is_success() {
        if status == StatusCode::NOT_FOUND {
            return Err(unavailable());
        }
        return Err(status_error(status, &body));
    }
    let url = str_field(&body, "url").ok_or_else(|| BwError::Protocol("no download URL".into()))?;
    let blob = api.download_public(url).await?;
    derive_key(&receipt.material)?
        .decrypt_buffer(&blob)
        .map_err(|_| BwError::Protocol("the file could not be decrypted".into()))
}

/// The server's Send file URL (relative paths are on the API service).
#[must_use]
pub fn absolute(api: &Url, url: &str) -> String {
    if url.starts_with("http://") || url.starts_with("https://") {
        url.to_owned()
    } else {
        endpoint(api, &format!("/{}", url.trim_start_matches('/')))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn material(bytes: [u8; 16]) -> KeyMaterial {
        KeyMaterial::from_fn(|k| k.copy_from_slice(&bytes))
    }

    #[test]
    fn links_round_trip() {
        let m = material(*b"0123456789abcdef");
        let env = Environment::self_hosted("http://localhost:18080").unwrap();
        let l = link(&env, "AbC-_9", &m);
        assert_eq!(
            l.as_str(),
            "http://localhost:18080/#/send/AbC-_9/MDEyMzQ1Njc4OWFiY2RlZg"
        );
        let parsed = parse_link(&l).unwrap();
        assert_eq!(parsed.access_id, "AbC-_9");
        assert_eq!(parsed.env, env);
        parsed
            .material
            .expose(|k| assert_eq!(k, b"0123456789abcdef"));

        let us = link(&Environment::us(), "x", &m);
        assert!(us.starts_with("https://send.bitwarden.com/#x/"));
        assert_eq!(parse_link(&us).unwrap().env, Environment::us());
        let eu = link(&Environment::eu(), "x", &m);
        assert!(eu.starts_with("https://vault.bitwarden.eu/#/send/x/"));
        assert_eq!(parse_link(&eu).unwrap().env, Environment::eu());

        let sub = Environment::self_hosted("https://bw.example.org/vault").unwrap();
        let parsed = parse_link(&link(&sub, "id", &m)).unwrap();
        assert_eq!(
            endpoint(&parsed.env.api, "/sends"),
            "https://bw.example.org/vault/api/sends"
        );
        // A trailing slash is fine.
        assert!(parse_link(&format!("{}/", l.as_str())).is_ok());
    }

    #[test]
    fn bad_links_are_refused() {
        for bad in [
            "",
            "https://send.bitwarden.com/",
            "https://send.bitwarden.com/#onlyid",
            "https://send.bitwarden.com/#id/short",
            "https://send.bitwarden.com/#id/MDEyMzQ1Njc4OWFiY2RlZg/extra",
            "https://send.bitwarden.com/#i%20d/MDEyMzQ1Njc4OWFiY2RlZg",
            "http://example.org/#/send/id/MDEyMzQ1Njc4OWFiY2RlZg",
            "ftp://example.org/#/send/id/MDEyMzQ1Njc4OWFiY2RlZg",
        ] {
            assert!(parse_link(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sealed_send_round_trips() {
        let user_key = SymmetricKey::generate().unwrap();
        let m = new_material().unwrap();
        let now = 1_800_000_000_000;
        let draft = SendDraft {
            r#type: SendType::Text as i32,
            name: " Wi-Fi ".into(),
            notes: "for the guests".into(),
            text: "hunter2".into(),
            hide_text: true,
            deletion_date: now + 7 * DAY_MS,
            expiration_date: now + DAY_MS,
            max_access_count: 3,
            hide_email: true,
            ..SendDraft::default()
        };
        validate(&draft, now).unwrap();
        let hash = hash_password(b"pw", &m).unwrap();
        let mut body = request_body(
            &draft,
            &Sealing {
                user_key: &user_key,
                material: &m,
                password_hash: Some(hash.clone()),
                keeps_password: false,
                file_name: None,
                file_length: None,
            },
        )
        .unwrap();
        assert_eq!(body["authType"], AUTH_PASSWORD);
        assert_eq!(body["password"], hash.as_str());
        assert_eq!(body["maxAccessCount"], 3);
        assert!(body["file"].is_null());
        // What the server answers.
        body["id"] = json!("send-1");
        body["accessCount"] = json!(1);
        body["file"] = Value::Null;
        let (detail, material) = decrypt(&body, &user_key).unwrap();
        let s = detail.summary.unwrap();
        assert_eq!(s.name, "Wi-Fi");
        assert_eq!(s.max_access_count, 3);
        assert_eq!(s.access_count, 1);
        assert_eq!(s.deletion_date, now + 7 * DAY_MS);
        assert!(s.has_password && s.hide_email && !s.disabled);
        assert_eq!(detail.text, "hunter2");
        assert!(detail.hide_text);
        assert_eq!(detail.notes, "for the guests");
        material.expose(|a| m.expose(|b| assert_eq!(a, b)));
    }

    #[test]
    fn password_hash_and_key_derivation_are_stable() {
        let m = material([7; 16]);
        // Deterministic: the server compares hashes from every client.
        assert_eq!(
            hash_password(b"pw", &m).unwrap(),
            hash_password(b"pw", &m).unwrap()
        );
        assert_ne!(
            hash_password(b"pw", &m).unwrap(),
            hash_password(b"pw2", &m).unwrap()
        );
        let a = derive_key(&m).unwrap().to_bytes();
        let b = derive_key(&m).unwrap().to_bytes();
        assert_eq!(&a[..], &b[..]);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn drafts_are_checked() {
        let now = 1_800_000_000_000;
        let ok = SendDraft {
            name: "n".into(),
            text: "t".into(),
            deletion_date: now + DAY_MS,
            ..SendDraft::default()
        };
        validate(&ok, now).unwrap();
        let cases = [
            SendDraft {
                name: " ".into(),
                ..ok.clone()
            },
            SendDraft {
                text: String::new(),
                ..ok.clone()
            },
            SendDraft {
                deletion_date: now,
                ..ok.clone()
            },
            SendDraft {
                deletion_date: now + 32 * DAY_MS,
                ..ok.clone()
            },
            SendDraft {
                expiration_date: now - 1,
                ..ok.clone()
            },
            SendDraft {
                expiration_date: now + 2 * DAY_MS,
                ..ok.clone()
            },
            SendDraft {
                max_access_count: -1,
                ..ok.clone()
            },
        ];
        for c in cases {
            assert!(validate(&c, now).is_err(), "{c:?}");
        }
        // A file Send needs no text.
        let file = SendDraft {
            r#type: SendType::File as i32,
            text: String::new(),
            ..ok
        };
        validate(&file, now).unwrap();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod limits {
    use super::*;

    /// The longest accepted text still fits the server's 1,000-character encrypted value.
    #[test]
    fn longest_text_fits_the_server_limit() {
        let key = derive_key(&new_material().unwrap()).unwrap();
        let longest = "a".repeat(MAX_TEXT_BYTES);
        assert!(key.encrypt(longest.as_bytes()).unwrap().to_string().len() <= 1000);
        let over = "a".repeat(MAX_TEXT_BYTES + 1 + 16);
        assert!(key.encrypt(over.as_bytes()).unwrap().to_string().len() > 1000);
        let now = 1_800_000_000_000;
        let draft = |text: String| SendDraft {
            name: "n".into(),
            text,
            deletion_date: now + DAY_MS,
            ..SendDraft::default()
        };
        validate(&draft(longest), now).unwrap();
        assert!(validate(&draft("a".repeat(MAX_TEXT_BYTES + 1)), now).is_err());
    }
}
