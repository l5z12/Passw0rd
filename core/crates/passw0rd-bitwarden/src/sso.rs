//! Single sign-on (SSO) with an organization's identity provider, and the ways an SSO login
//! unlocks the vault.
//!
//! **Logging in.** The identity server's `/connect/authorize` (OAuth 2.0 authorization code with
//! PKCE) sends the browser to the identity provider and then back to `http://localhost:{port}`,
//! ports 8065–8070: the redirect URIs servers accept for the desktop client. This module listens
//! there on the loopback interface only, checks the state, and answers the browser with a short
//! page. The code goes into an `authorization_code` token grant, which may still ask for
//! two-step login.
//!
//! **Unlocking** (the token response's `userDecryptionOptions`), in Bitwarden's order:
//! * Key Connector: the organization's server keeps the master key (`GET {url}/user-keys`). A
//!   new member enrolls: a random master key goes to Key Connector, the account keys to the
//!   server (`/accounts/set-key-connector-key`).
//! * trusted devices: a device key kept on this device decrypts the device's private key, which
//!   decrypts the user key. An untrusted device gets the user key from another device or an admin
//!   (login requests) or uses the master password, and can then be trusted
//!   (`PUT /devices/{identifier}/keys`).
//! * the master password: the account logs in locked, and the master password unlocks it.
//! * none of these (a member SSO just created): the user sets a master password
//!   (`/accounts/set-password`).

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use passw0rd_crypto::bitwarden::{
    HashPurpose, Kdf, derive_master_key, master_password_hash, normalize_email,
};
use passw0rd_crypto::rsa::{RsaPrivateKey, RsaPublicKey};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{ProtectedKey, Zeroizing, b64, random_array, random_below};
use passw0rd_proto::v1::MasterPasswordPolicy;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use crate::api::{Api, CLIENT_ID, status_error};
use crate::auth::{NewKeys, add_kdf_fields};
use crate::env::{endpoint, parse_url};
use crate::json::{error_message, str_field};
use crate::keys::{decrypt_private_key, enc, symmetric_from};
use crate::{BwError, Result};

/// The loopback redirect URIs servers accept for the desktop client.
pub const CALLBACK_PORTS: RangeInclusive<u16> = 8065..=8070;
/// Bitwarden's minimum master password length.
pub const MIN_PASSWORD_LENGTH: usize = 12;
const STATE_LEN: usize = 64;
const VERIFIER_LEN: usize = 64;
const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// The part of the state the web vault may append (`{state}_identifier={identifier}`).
const IDENTIFIER_MARK: &str = "_identifier=";

fn random_text(len: usize) -> Result<Zeroizing<String>> {
    let n = u32::try_from(ALPHANUMERIC.len()).unwrap_or(u32::MAX);
    let mut s = Zeroizing::new(String::with_capacity(len));
    for _ in 0..len {
        s.push(char::from(ALPHANUMERIC[random_below(n)? as usize]));
    }
    Ok(s)
}

/// Asks the server whether the organization uses SSO; returns the token the authorize request
/// carries.
pub async fn prevalidate(api: &Api, identifier: &str) -> Result<Zeroizing<String>> {
    let mut url = Url::parse(&endpoint(&api.env.identity, "/sso/prevalidate"))
        .map_err(|_| BwError::Protocol("SSO URL".into()))?;
    url.query_pairs_mut().append_pair("domainHint", identifier);
    let (status, body) = api.anonymous(|c| c.get(url)).await?;
    if status.is_success() {
        return str_field(&body, "token")
            .filter(|t| !t.is_empty())
            .map(|t| Zeroizing::new(t.to_owned()))
            .ok_or_else(|| BwError::Protocol("the SSO check returned no token".into()));
    }
    if status == StatusCode::NOT_FOUND {
        return Err(BwError::Unsupported(
            "this server does not support single sign-on".into(),
        ));
    }
    Err(match error_message(&body).filter(|m| !m.is_empty()) {
        Some(m) => BwError::Invalid(format!(
            "single sign-on is not available for \"{identifier}\": {m}"
        )),
        None => status_error(status, &body),
    })
}

/// The SSO identifier of the organization that claimed the e-mail address's domain, if one did
/// (Vaultwarden, with its single SSO setup, always answers with a placeholder identifier).
pub async fn identifier_for(api: &Api, email: &str) -> Result<Option<String>> {
    let email = normalize_email(email);
    if !email.contains('@') {
        return Ok(None);
    }
    let url = endpoint(&api.env.api, "/organizations/domain/sso/verified");
    let (status, body) = api
        .anonymous(|c| c.post(&url).json(&json!({ "email": email })))
        .await?;
    if !status.is_success() {
        // Older servers do not know claimed domains.
        return Ok(None);
    }
    Ok(body
        .get("data")
        .and_then(Value::as_array)
        .and_then(|d| d.first())
        .and_then(|o| non_empty(o, "organizationIdentifier"))
        .map(str::to_owned))
}

// ---- the browser's way back -----------------------------------------------------------------

/// The loopback listener the identity server redirects the browser to.
pub struct Callback {
    v4: TcpListener,
    v6: Option<TcpListener>,
    port: u16,
}

/// What a request to the callback says.
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    /// Not the answer to this login (favicon, a stale tab, a forged state).
    Ignore,
    Code(Zeroizing<String>),
    Error(String),
}

fn state_prefix(state: &str) -> &str {
    state.split(IDENTIFIER_MARK).next().unwrap_or(state)
}

/// Reads the answer in a request target (`/?code=...&state=...`).
fn reply(target: &str, expected_state: &str) -> Reply {
    let Ok(url) = Url::parse(&format!("http://localhost{target}")) else {
        return Reply::Ignore;
    };
    if url.path() != "/" {
        return Reply::Ignore;
    }
    let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let state_ok = params
        .get("state")
        .is_some_and(|s| state_prefix(s) == state_prefix(expected_state));
    if !state_ok {
        return Reply::Ignore;
    }
    if let Some(error) = params.get("error") {
        let detail = params
            .get("error_description")
            .filter(|d| !d.is_empty())
            .unwrap_or(error);
        return Reply::Error(format!("single sign-on failed: {detail}"));
    }
    match params.get("code") {
        Some(code) if !code.is_empty() => Reply::Code(Zeroizing::new(code.clone())),
        _ => Reply::Ignore,
    }
}

/// Reads an HTTP request head and returns the target of a GET.
async fn read_target(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > 16 * 1024 {
            return None;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = std::str::from_utf8(&buf).ok()?;
    let mut parts = head.lines().next()?.split(' ');
    (parts.next()? == "GET").then_some(())?;
    Some(parts.next()?.to_owned())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn page(title: &str, text: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Passw0rd</title>\
         <style>body{{font-family:'Segoe UI',system-ui,sans-serif;margin:15vh auto;max-width:32rem;\
         padding:0 1rem;color:#1b1b1b}}@media(prefers-color-scheme:dark){{body{{background:#202020;\
         color:#f3f3f3}}}}</style></head><body><h1>{}</h1><p>{}</p></body></html>",
        html_escape(title),
        html_escape(text)
    )
}

async fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

impl Callback {
    /// Listens on the first free port of [`CALLBACK_PORTS`] (loopback only, so no firewall
    /// prompt).
    pub async fn bind() -> Result<Self> {
        for port in CALLBACK_PORTS {
            let Ok(v4) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await else {
                continue;
            };
            // Browsers may resolve "localhost" to ::1 first.
            let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await.ok();
            return Ok(Self { v4, v6, port });
        }
        Err(BwError::Invalid(
            "single sign-on needs one of the local ports 8065 to 8070, and all of them are in \
             use"
            .into(),
        ))
    }

    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    async fn accept(&self) -> std::io::Result<TcpStream> {
        match &self.v6 {
            Some(v6) => tokio::select! {
                r = self.v4.accept() => r.map(|(s, _)| s),
                r = v6.accept() => r.map(|(s, _)| s),
            },
            None => self.v4.accept().await.map(|(s, _)| s),
        }
    }

    /// Waits for the browser to bring back the answer for `state`. `cancelled` is checked twice a
    /// second.
    async fn wait(
        &self,
        state: &str,
        cancelled: &impl Fn() -> bool,
        deadline: Instant,
    ) -> Result<Zeroizing<String>> {
        loop {
            if cancelled() {
                return Err(BwError::Cancelled("the login was cancelled".into()));
            }
            if Instant::now() >= deadline {
                return Err(BwError::Invalid(
                    "single sign-on took too long; start again".into(),
                ));
            }
            let accepted = tokio::select! {
                r = self.accept() => r,
                () = tokio::time::sleep(Duration::from_millis(500)) => continue,
            };
            let Ok(mut stream) = accepted else {
                continue;
            };
            let Ok(Some(target)) =
                tokio::time::timeout(Duration::from_secs(5), read_target(&mut stream)).await
            else {
                continue;
            };
            match reply(&target, state) {
                Reply::Ignore => respond(&mut stream, "404 Not Found", "").await,
                Reply::Code(code) => {
                    let body = page(
                        "You're logged in",
                        "You can close this tab and go back to Passw0rd.",
                    );
                    respond(&mut stream, "200 OK", &body).await;
                    return Ok(code);
                }
                Reply::Error(message) => {
                    let body = page("Login failed", &message);
                    respond(&mut stream, "200 OK", &body).await;
                    return Err(BwError::Server(message));
                }
            }
        }
    }
}

// ---- starting -------------------------------------------------------------------------------

/// An SSO login waiting for the browser.
pub struct Start {
    /// Open this in the browser.
    pub url: String,
    pub identifier: String,
    callback: Callback,
    state: Zeroizing<String>,
    verifier: Zeroizing<String>,
}

impl std::fmt::Debug for Start {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Start")
            .field("identifier", &self.identifier)
            .finish_non_exhaustive()
    }
}

/// What the browser brought back: the code for the token grant.
pub struct Code {
    pub code: Zeroizing<String>,
    pub verifier: Zeroizing<String>,
    pub redirect_uri: String,
    /// The organization's SSO identifier (new members need it to finish setting up).
    pub identifier: String,
}

/// Starts an SSO login for an organization: its SSO identifier, or else the organization that
/// claimed the domain of `email`.
pub async fn start(api: &Api, identifier: &str, email: &str) -> Result<Start> {
    let mut identifier = identifier.trim().to_owned();
    if identifier.is_empty() {
        identifier = identifier_for(api, email)
            .await?
            .ok_or_else(|| BwError::Invalid("enter your organization's SSO identifier".into()))?;
    }
    let identifier = identifier.as_str();
    let token = prevalidate(api, identifier).await?;
    let callback = Callback::bind().await?;
    let verifier = random_text(VERIFIER_LEN)?;
    let state = Zeroizing::new(format!(
        "{}{IDENTIFIER_MARK}{identifier}",
        random_text(STATE_LEN)?.as_str()
    ));
    let challenge = b64::encode_url_unpadded(&passw0rd_crypto::sha256(verifier.as_bytes()));
    let mut url = Url::parse(&endpoint(&api.env.identity, "/connect/authorize"))
        .map_err(|_| BwError::Protocol("SSO URL".into()))?;
    url.query_pairs_mut()
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", &callback.redirect_uri())
        .append_pair("response_type", "code")
        .append_pair("scope", "api offline_access")
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("response_mode", "query")
        .append_pair("domain_hint", identifier)
        .append_pair("ssoToken", &token);
    Ok(Start {
        url: url.into(),
        identifier: identifier.to_owned(),
        callback,
        state,
        verifier,
    })
}

impl Start {
    /// Waits for the identity provider's answer (until `deadline`, or until `cancelled`).
    pub async fn wait(&self, cancelled: impl Fn() -> bool, deadline: Instant) -> Result<Code> {
        let code = self
            .callback
            .wait(&self.state, &cancelled, deadline)
            .await?;
        Ok(Code {
            code,
            verifier: self.verifier.clone(),
            redirect_uri: self.callback.redirect_uri(),
            identifier: self.identifier.clone(),
        })
    }

    #[must_use]
    pub fn redirect_uri(&self) -> String {
        self.callback.redirect_uri()
    }

    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }
}

// ---- unlocking ------------------------------------------------------------------------------

/// The trusted-devices option of a token response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedDeviceOption {
    /// The user can ask an admin to approve this device.
    pub has_admin_approval: bool,
    /// The user has another device that can approve this one.
    pub has_login_approving_device: bool,
    pub has_manage_reset_password_permission: bool,
    pub is_tde_offboarding: bool,
    /// Present when this device is trusted: the device's private key (device key) and the user
    /// key (device public key).
    pub encrypted_private_key: Option<String>,
    pub encrypted_user_key: Option<String>,
}

/// How an SSO login unlocks the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unlock {
    /// Log in locked; the master password unlocks.
    MasterPassword,
    /// The organization's Key Connector holds the master key; `enroll`: the member is new.
    KeyConnector { url: String, enroll: bool },
    TrustedDevice {
        option: TrustedDeviceOption,
        has_master_password: bool,
    },
    /// A member SSO just created: choose a master password.
    SetPassword,
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn non_empty<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    str_field(v, key).filter(|s| !s.is_empty())
}

/// Reads how the account unlocks from an SSO token response.
pub fn unlock_method(body: &Value) -> Result<Unlock> {
    let options = body.get("userDecryptionOptions").unwrap_or(&Value::Null);
    let has_key = options
        .get("masterPasswordUnlock")
        .and_then(|u| non_empty(u, "masterKeyEncryptedUserKey"))
        .or_else(|| non_empty(body, "key"))
        .is_some();
    let has_account_keys = non_empty(body, "privateKey").is_some()
        || body
            .get("accountKeys")
            .and_then(|k| k.get("publicKeyEncryptionKeyPair"))
            .and_then(|p| non_empty(p, "wrappedPrivateKey"))
            .is_some();
    let has_master_password = options
        .get("hasMasterPassword")
        .and_then(Value::as_bool)
        .unwrap_or(has_key);

    if let Some(url) = options
        .get("keyConnectorOption")
        .and_then(|k| non_empty(k, "keyConnectorUrl"))
    {
        return Ok(Unlock::KeyConnector {
            url: url.to_owned(),
            enroll: !has_key,
        });
    }
    if let Some(t) = options.get("trustedDeviceOption").filter(|t| t.is_object()) {
        let option = TrustedDeviceOption {
            has_admin_approval: flag(t, "hasAdminApproval"),
            has_login_approving_device: flag(t, "hasLoginApprovingDevice"),
            has_manage_reset_password_permission: flag(t, "hasManageResetPasswordPermission"),
            is_tde_offboarding: flag(t, "isTdeOffboarding"),
            encrypted_private_key: non_empty(t, "encryptedPrivateKey").map(str::to_owned),
            encrypted_user_key: non_empty(t, "encryptedUserKey").map(str::to_owned),
        };
        if !has_account_keys {
            return Err(BwError::Unsupported(
                "your organization uses trusted devices, and your account is new: finish \
                 setting it up in a Bitwarden app first, then log in here"
                    .into(),
            ));
        }
        if option.is_tde_offboarding {
            return Err(BwError::Unsupported(
                "your organization no longer uses trusted devices: set a master password in a \
                 Bitwarden app first, then log in here"
                    .into(),
            ));
        }
        return Ok(Unlock::TrustedDevice {
            option,
            has_master_password,
        });
    }
    if has_master_password && has_key {
        return Ok(Unlock::MasterPassword);
    }
    if !has_key && !has_account_keys {
        return Ok(Unlock::SetPassword);
    }
    Err(BwError::Unsupported(
        "this account has no way to unlock that Passw0rd supports (no master password, trusted \
         device or Key Connector)"
            .into(),
    ))
}

/// The organization's master password policy in a token response.
#[must_use]
pub fn password_policy(body: &Value) -> MasterPasswordPolicy {
    let p = body.get("masterPasswordPolicy").unwrap_or(&Value::Null);
    let n = |k: &str| {
        p.get(k)
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0)
    };
    MasterPasswordPolicy {
        min_length: n("minLength"),
        min_complexity: n("minComplexity"),
        require_upper: flag(p, "requireUpper"),
        require_lower: flag(p, "requireLower"),
        require_numbers: flag(p, "requireNumbers"),
        require_special: flag(p, "requireSpecial"),
    }
}

/// Checks a new master password against the policy (and Bitwarden's 12-character minimum).
pub fn check_password(password: &[u8], policy: &MasterPasswordPolicy) -> Result<()> {
    let text = std::str::from_utf8(password)
        .map_err(|_| BwError::Invalid("the master password is not valid text".into()))?;
    let min = MIN_PASSWORD_LENGTH.max(policy.min_length as usize);
    if text.chars().count() < min {
        return Err(BwError::Invalid(format!(
            "the master password must have at least {min} characters"
        )));
    }
    let missing = [
        (
            policy.require_upper,
            text.chars().any(char::is_uppercase),
            "an upper-case letter",
        ),
        (
            policy.require_lower,
            text.chars().any(char::is_lowercase),
            "a lower-case letter",
        ),
        (
            policy.require_numbers,
            text.chars().any(|c| c.is_ascii_digit()),
            "a number",
        ),
        (
            policy.require_special,
            text.chars().any(|c| c.is_ascii_punctuation()),
            "a special character (!@#$%^&*)",
        ),
    ]
    .into_iter()
    .filter(|(required, present, _)| *required && !present)
    .map(|(_, _, what)| what)
    .collect::<Vec<_>>();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(BwError::Invalid(format!(
            "your organization requires the master password to contain {}",
            missing.join(", ")
        )))
    }
}

/// Sets the master password of a member SSO just created, with new account keys.
pub async fn set_password(
    api: &Api,
    email: &str,
    password: &[u8],
    hint: &str,
    kdf: Kdf,
    identifier: &str,
) -> Result<NewKeys> {
    let master_key = derive_master_key(password, &normalize_email(email), &kdf)?;
    let hash = Zeroizing::new(master_password_hash(
        &master_key,
        password,
        HashPurpose::ServerAuthorization,
    )?);
    let keys = NewKeys::generate(&master_key)?;
    let hint = hint.trim();
    let mut body = json!({
        "masterPasswordHash": hash.as_str(),
        "key": keys.protected_user_key,
        "masterPasswordHint": if hint.is_empty() { Value::Null } else { json!(hint) },
        "keys": {
            "publicKey": keys.public_key,
            "encryptedPrivateKey": keys.protected_private_key,
        },
        "orgIdentifier": identifier,
    });
    add_kdf_fields(&mut body, kdf);
    api.api(Method::POST, "/accounts/set-password", Some(&body))
        .await?;
    Ok(keys)
}

// ---- Key Connector --------------------------------------------------------------------------

/// The Key Connector's address: https only (http for loopback test servers).
pub fn key_connector_url(url: &str) -> Result<Url> {
    parse_url(url).map_err(|_| {
        BwError::Protocol("the organization's Key Connector address is invalid".into())
    })
}

/// Fetches the master key from the organization's Key Connector.
pub async fn key_connector_master_key(api: &Api, url: &str) -> Result<ProtectedKey<32>> {
    let base = key_connector_url(url)?;
    let response = api
        .request_url(Method::GET, &endpoint(&base, "/user-keys"), None)
        .await
        .map_err(|e| match e {
            BwError::Network(m) => BwError::Network(format!("Key Connector: {m}")),
            other => other,
        })?;
    let key = str_field(&response, "key")
        .and_then(b64::decode)
        .filter(|k| k.len() == 32)
        .ok_or_else(|| BwError::Protocol("Key Connector returned no usable key".into()))?;
    Ok(ProtectedKey::<32>::from_fn(|k| k.copy_from_slice(&key)))
}

/// Enrolls a new member with the organization's Key Connector: a random master key goes there,
/// the account keys it protects to the server.
pub async fn enroll_key_connector(
    api: &Api,
    url: &str,
    email: &str,
    kdf: Kdf,
    identifier: &str,
) -> Result<NewKeys> {
    let base = key_connector_url(url)?;
    // The master key comes from a random secret nobody types; Key Connector keeps the result.
    let secret = Zeroizing::new(b64::encode(&*Zeroizing::new(random_array::<64>()?)));
    let master_key = derive_master_key(secret.as_bytes(), &normalize_email(email), &kdf)?;
    let keys = NewKeys::generate(&master_key)?;
    let master_b64 = Zeroizing::new(master_key.expose(|k| b64::encode(k)));
    api.request_url(
        Method::POST,
        &endpoint(&base, "/user-keys"),
        Some(&json!({ "key": master_b64.as_str() })),
    )
    .await?;
    let mut body = json!({
        "key": keys.protected_user_key,
        "keys": {
            "publicKey": keys.public_key,
            "encryptedPrivateKey": keys.protected_private_key,
        },
        "orgIdentifier": identifier,
    });
    add_kdf_fields(&mut body, kdf);
    api.api(Method::POST, "/accounts/set-key-connector-key", Some(&body))
        .await?;
    Ok(keys)
}

// ---- trusted devices ------------------------------------------------------------------------

/// Decrypts the user key with this device's key. `Ok(None)`: the server sent no keys for this
/// device (it is not trusted, or no longer).
pub fn unlock_with_device_key(
    device_key: &SymmetricKey,
    option: &TrustedDeviceOption,
) -> Result<Option<SymmetricKey>> {
    let (Some(private_key), Some(user_key)) =
        (&option.encrypted_private_key, &option.encrypted_user_key)
    else {
        return Ok(None);
    };
    let private_key = decrypt_private_key(device_key, private_key)
        .map_err(|_| BwError::Protocol("this device's key no longer fits".into()))?;
    let raw = private_key
        .decrypt(&enc(user_key)?)
        .map_err(|_| BwError::Protocol("the user key could not be decrypted".into()))?;
    symmetric_from(&raw).map(Some)
}

/// New device keys for trusting this device: the device key (kept here), and what the server
/// keeps (`PUT /devices/{identifier}/keys`).
pub fn device_trust_keys(user_key: &SymmetricKey) -> Result<(SymmetricKey, Value)> {
    let device_key = SymmetricKey::generate()?;
    let (private_key, pkcs8) = RsaPrivateKey::generate()?;
    let public_key = RsaPublicKey::from_spki(private_key.public_key_spki())?;
    let body = json!({
        "encryptedUserKey": public_key.encrypt_sha1(&user_key.to_bytes())?.to_string(),
        "encryptedPublicKey": user_key.encrypt(private_key.public_key_spki())?.to_string(),
        "encryptedPrivateKey": device_key.encrypt(&pkcs8)?.to_string(),
    });
    Ok((device_key, body))
}

/// Trusts this device: later SSO logins here unlock without asking. Returns the device key to
/// keep.
pub async fn trust_device(api: &Api, user_key: &SymmetricKey) -> Result<SymmetricKey> {
    let (device_key, body) = device_trust_keys(user_key)?;
    api.api(
        Method::PUT,
        &format!("/devices/{}/keys", api.device.identifier),
        Some(&body),
    )
    .await?;
    Ok(device_key)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::json::normalize;

    #[test]
    fn callback_replies() {
        let state = "abc_identifier=org";
        assert!(matches!(
            reply("/?code=xyz&state=abc_identifier%3Dorg", state),
            Reply::Code(c) if c.as_str() == "xyz"
        ));
        // The web vault may append its own identifier; only the random part must match.
        assert!(matches!(
            reply("/?code=xyz&state=abc_identifier%3Dother", state),
            Reply::Code(_)
        ));
        assert_eq!(reply("/?code=xyz&state=abd", state), Reply::Ignore);
        assert_eq!(reply("/?code=xyz", state), Reply::Ignore);
        assert_eq!(reply("/favicon.ico", state), Reply::Ignore);
        assert_eq!(reply("/?state=abc", state), Reply::Ignore);
        assert_eq!(
            reply(
                "/?error=access_denied&error_description=Nope&state=abc",
                state
            ),
            Reply::Error("single sign-on failed: Nope".into())
        );
    }

    #[test]
    fn pages_escape_messages() {
        assert!(page("t", "<script>").contains("&lt;script&gt;"));
    }

    fn token(options: Value) -> Value {
        normalize(json!({ "Key": "2.k", "PrivateKey": "2.p", "UserDecryptionOptions": options }))
    }

    #[test]
    fn unlock_methods() {
        assert_eq!(
            unlock_method(&token(json!({ "HasMasterPassword": true }))).unwrap(),
            Unlock::MasterPassword
        );
        assert_eq!(
            unlock_method(&token(json!({
                "HasMasterPassword": false,
                "KeyConnectorOption": { "KeyConnectorUrl": "https://kc.example.com" }
            })))
            .unwrap(),
            Unlock::KeyConnector {
                url: "https://kc.example.com".into(),
                enroll: false
            }
        );
        let new_member = normalize(json!({
            "Key": null, "PrivateKey": null,
            "UserDecryptionOptions": {
                "HasMasterPassword": false,
                "KeyConnectorOption": { "KeyConnectorUrl": "https://kc.example.com" }
            }
        }));
        assert!(matches!(
            unlock_method(&new_member).unwrap(),
            Unlock::KeyConnector { enroll: true, .. }
        ));
        let tde = unlock_method(&token(json!({
            "HasMasterPassword": false,
            "TrustedDeviceOption": {
                "HasAdminApproval": true, "HasLoginApprovingDevice": false,
                "HasManageResetPasswordPermission": false, "IsTdeOffboarding": false,
                "EncryptedPrivateKey": "2.a", "EncryptedUserKey": "4.b"
            }
        })))
        .unwrap();
        let Unlock::TrustedDevice {
            option,
            has_master_password,
        } = tde
        else {
            panic!("{tde:?}")
        };
        assert!(!has_master_password);
        assert!(option.has_admin_approval && !option.has_login_approving_device);
        assert_eq!(option.encrypted_user_key.as_deref(), Some("4.b"));

        // Vaultwarden, a member SSO just created.
        let jit = normalize(json!({
            "Kdf": 0, "KdfIterations": 600000, "PrivateKey": null,
            "UserDecryptionOptions": { "HasMasterPassword": false, "MasterPasswordUnlock": null }
        }));
        assert_eq!(unlock_method(&jit).unwrap(), Unlock::SetPassword);
        // Keys but nothing that unlocks them.
        let stuck = normalize(json!({
            "PrivateKey": "2.p", "UserDecryptionOptions": { "HasMasterPassword": false }
        }));
        assert!(unlock_method(&stuck).is_err());
    }

    #[test]
    fn password_rules() {
        let none = MasterPasswordPolicy::default();
        assert!(check_password(b"short", &none).is_err());
        assert!(check_password(b"twelve chars", &none).is_ok());
        let strict = password_policy(&normalize(json!({ "MasterPasswordPolicy": {
            "MinLength": 14, "RequireUpper": true, "RequireNumbers": true, "MinComplexity": 3
        }})));
        assert_eq!(strict.min_length, 14);
        assert_eq!(strict.min_complexity, 3);
        assert!(check_password(b"fourteen chars", &strict).is_err());
        let err = check_password(b"fourteen chars!", &strict).unwrap_err();
        assert!(err.to_string().contains("upper-case"), "{err}");
        assert!(check_password(b"Fourteen chars 1", &strict).is_ok());
    }

    #[test]
    fn device_trust_round_trip() {
        let user_key = SymmetricKey::generate().unwrap();
        let (device_key, body) = device_trust_keys(&user_key).unwrap();
        // What the server hands back on the next SSO login from this device.
        let option = TrustedDeviceOption {
            encrypted_private_key: str_field(&body, "encryptedPrivateKey").map(str::to_owned),
            encrypted_user_key: str_field(&body, "encryptedUserKey").map(str::to_owned),
            ..TrustedDeviceOption::default()
        };
        assert!(
            option
                .encrypted_user_key
                .as_deref()
                .unwrap()
                .starts_with("4.")
        );
        let got = unlock_with_device_key(&device_key, &option)
            .unwrap()
            .unwrap();
        assert_eq!(*got.to_bytes(), *user_key.to_bytes());
        // The device's public key, encrypted with the user key, is readable with it.
        let spki = user_key
            .decrypt(&enc(str_field(&body, "encryptedPublicKey").unwrap()).unwrap())
            .unwrap();
        assert!(RsaPublicKey::from_spki(&spki).is_ok());
        // Another device key does not fit; no keys means not trusted.
        let other = SymmetricKey::generate().unwrap();
        assert!(unlock_with_device_key(&other, &option).is_err());
        assert!(
            unlock_with_device_key(&device_key, &TrustedDeviceOption::default())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn key_connector_urls() {
        assert!(key_connector_url("https://kc.example.com").is_ok());
        assert!(key_connector_url("http://localhost:5000").is_ok());
        assert!(key_connector_url("http://kc.example.com").is_err());
    }
}
