//! Login: prelogin (KDF settings), the OAuth password grant with two-step login and new-device
//! verification, and the e-mail code requests that go with them.

use passw0rd_crypto::bitwarden::{
    HashPurpose, Kdf, derive_master_key, master_password_hash, normalize_email, stretch_master_key,
};
use passw0rd_crypto::rsa::RsaPrivateKey;
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{ProtectedKey, Zeroizing, b64};
use passw0rd_proto::v1::{TwoFactorOption, TwoFactorProvider};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::api::{
    Api, CLIENT_ID, DEVICE_TYPE_WINDOWS_DESKTOP, TokenGrant, parse_grant, status_error,
};
use crate::env::endpoint;
use crate::json::{error_message, str_field};
use crate::{BwError, Result};

/// The account's KDF settings and master-password salt.
#[derive(Debug, Clone)]
pub struct Prelogin {
    pub kdf: Kdf,
    pub salt: String,
}

fn int(v: &Value, key: &str) -> Option<u32> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

/// Reads KDF settings from either shape: `{kdfType, iterations, memory, parallelism}` (new) or
/// `{kdf, kdfIterations, kdfMemory, kdfParallelism}` (legacy, also token responses).
pub fn parse_kdf(v: &Value) -> Result<Kdf> {
    let (kind, iterations, memory, parallelism) = if let Some(s) = v.get("kdfSettings") {
        (
            int(s, "kdfType"),
            int(s, "iterations"),
            int(s, "memory"),
            int(s, "parallelism"),
        )
    } else if v.get("kdfType").is_some() {
        (
            int(v, "kdfType"),
            int(v, "iterations"),
            int(v, "memory"),
            int(v, "parallelism"),
        )
    } else {
        (
            int(v, "kdf"),
            int(v, "kdfIterations"),
            int(v, "kdfMemory"),
            int(v, "kdfParallelism"),
        )
    };
    let iterations = iterations.ok_or_else(|| BwError::Protocol("no KDF iterations".into()))?;
    let kdf = match kind.unwrap_or(0) {
        0 => Kdf::Pbkdf2 { iterations },
        1 => Kdf::Argon2id {
            memory_mib: memory.unwrap_or(64),
            iterations,
            parallelism: parallelism.unwrap_or(4),
        },
        other => return Err(BwError::Unsupported(format!("unknown KDF type {other}"))),
    };
    kdf.validate()
        .map_err(|_| BwError::Unsupported("the account's KDF settings are out of range".into()))?;
    Ok(kdf)
}

/// Asks the server for the account's KDF settings. Unknown accounts get plausible defaults (the
/// server does not reveal whether an account exists).
pub async fn prelogin(api: &Api, email: &str) -> Result<Prelogin> {
    let email = normalize_email(email);
    if !email.contains('@') {
        return Err(BwError::Invalid("enter a valid e-mail address".into()));
    }
    let body = json!({ "email": email });
    // Current servers: identity /accounts/prelogin/password; older ones: identity or api
    // /accounts/prelogin.
    let candidates = [
        endpoint(&api.env.identity, "/accounts/prelogin/password"),
        endpoint(&api.env.identity, "/accounts/prelogin"),
        endpoint(&api.env.api, "/accounts/prelogin"),
    ];
    let mut last = None;
    for url in candidates {
        let (status, response) = api.anonymous(|c| c.post(&url).json(&body)).await?;
        if status.is_success() {
            let kdf = parse_kdf(&response)?;
            let salt = str_field(&response, "salt").map_or_else(|| email.clone(), str::to_owned);
            return Ok(Prelogin { kdf, salt });
        }
        if status != StatusCode::NOT_FOUND && status != StatusCode::METHOD_NOT_ALLOWED {
            return Err(status_error(status, &response));
        }
        last = Some((status, response));
    }
    let (status, response) = last.unwrap_or((StatusCode::NOT_FOUND, Value::Null));
    Err(match status_error(status, &response) {
        BwError::NotFound => BwError::Server(
            "this does not look like a Bitwarden server (check the server URL)".into(),
        ),
        e => e,
    })
}

/// What proves the user's identity to the server.
pub enum Proof {
    /// The master password: its server hash goes in the token request, its master key decrypts
    /// the user key.
    Password {
        master_key: ProtectedKey<32>,
        server_hash: Zeroizing<String>,
    },
    /// Login with device: the request this device made (its access code goes in the token
    /// request; the approving device sent the key).
    Device(crate::auth_request::Outgoing),
    /// Single sign-on: the authorization code the identity provider sent back.
    Sso(crate::sso::Code),
    /// A login whose token grant is done (passkey, SSO), with the user key it unlocked; `None`
    /// leaves the account locked.
    Unlocked(Option<SymmetricKey>),
}

/// What a login attempt presents. Held for the duration of a multi-step login.
pub struct Credentials {
    pub email: String,
    pub kdf: Kdf,
    pub salt: String,
    pub proof: Proof,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// Runs the KDF (slow by design; call off the UI thread).
    pub fn derive(email: &str, password: &[u8], pre: &Prelogin) -> Result<Self> {
        if password.is_empty() {
            return Err(BwError::Invalid("enter your master password".into()));
        }
        let master_key = derive_master_key(password, &pre.salt, &pre.kdf)?;
        let server_hash = Zeroizing::new(master_password_hash(
            &master_key,
            password,
            HashPurpose::ServerAuthorization,
        )?);
        Ok(Self {
            email: normalize_email(email),
            kdf: pre.kdf,
            salt: pre.salt.clone(),
            proof: Proof::Password {
                master_key,
                server_hash,
            },
        })
    }

    /// Login with device: the request this device made.
    #[must_use]
    pub fn device(email: &str, pre: &Prelogin, request: crate::auth_request::Outgoing) -> Self {
        Self {
            email: normalize_email(email),
            kdf: pre.kdf,
            salt: pre.salt.clone(),
            proof: Proof::Device(request),
        }
    }

    /// The master password hash, when the login uses the master password.
    #[must_use]
    pub fn server_hash(&self) -> Option<&str> {
        match &self.proof {
            Proof::Password { server_hash, .. } => Some(server_hash.as_str()),
            Proof::Device(_) | Proof::Sso(_) | Proof::Unlocked(_) => None,
        }
    }

    /// Single sign-on: the account is not known until the token grant.
    #[must_use]
    pub fn sso(code: crate::sso::Code) -> Self {
        Self {
            email: String::new(),
            // Replaced by the account's settings after the token grant.
            kdf: Kdf::Pbkdf2 {
                iterations: Kdf::PBKDF2_RECOMMENDED,
            },
            salt: String::new(),
            proof: Proof::Sso(code),
        }
    }
}

/// A second factor supplied with the password grant.
#[derive(Debug, Clone)]
pub struct SecondFactor {
    pub provider: TwoFactorProvider,
    pub token: Zeroizing<String>,
    pub remember: bool,
}

/// Outcome of one password-grant attempt.
#[derive(Debug)]
pub enum GrantOutcome {
    Success(Box<TokenGrant>),
    /// Two-step login required: the enabled providers, plus the raw provider data (WebAuthn
    /// challenge, Duo URL).
    TwoFactor {
        options: Vec<TwoFactorOption>,
        raw: Value,
    },
    /// The server e-mailed a new-device verification code.
    NewDevice,
}

fn provider_from(n: u8) -> Option<TwoFactorProvider> {
    TwoFactorProvider::try_from(i32::from(n)).ok()
}

/// Parses `TwoFactorProviders2` into options, most convenient first.
#[must_use]
pub fn two_factor_options(body: &Value) -> Vec<TwoFactorOption> {
    let Some(map) = body.get("twoFactorProviders2").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out: Vec<TwoFactorOption> = map
        .iter()
        .filter_map(|(k, v)| {
            let provider = provider_from(k.parse().ok()?)?;
            let detail = match provider {
                TwoFactorProvider::Email => str_field(v, "email").unwrap_or_default().to_owned(),
                TwoFactorProvider::Duo | TwoFactorProvider::OrganizationDuo => {
                    str_field(v, "host").unwrap_or_default().to_owned()
                }
                TwoFactorProvider::Yubikey => {
                    if v.get("nfc").and_then(Value::as_bool).unwrap_or(false) {
                        "NFC".into()
                    } else {
                        String::new()
                    }
                }
                _ => String::new(),
            };
            let auth_url = match provider {
                TwoFactorProvider::Duo | TwoFactorProvider::OrganizationDuo => {
                    str_field(v, "authUrl").unwrap_or_default().to_owned()
                }
                _ => String::new(),
            };
            Some(TwoFactorOption {
                provider: provider as i32,
                detail,
                auth_url,
            })
        })
        .filter(|o| o.provider != TwoFactorProvider::U2f as i32)
        .collect();
    // Order like Bitwarden: WebAuthn, authenticator app, YubiKey, Duo, e-mail.
    let rank = |p: i32| match TwoFactorProvider::try_from(p) {
        Ok(TwoFactorProvider::Webauthn) => 0,
        Ok(TwoFactorProvider::Authenticator) => 1,
        Ok(TwoFactorProvider::Yubikey) => 2,
        Ok(TwoFactorProvider::OrganizationDuo) => 3,
        Ok(TwoFactorProvider::Duo) => 4,
        Ok(TwoFactorProvider::Email) => 5,
        _ => 9,
    };
    out.sort_by_key(|o| rank(o.provider));
    out
}

/// Sends the password grant.
pub async fn password_grant(
    api: &Api,
    creds: &Credentials,
    second: Option<&SecondFactor>,
    new_device_otp: Option<&str>,
) -> Result<GrantOutcome> {
    let device_type = DEVICE_TYPE_WINDOWS_DESKTOP.to_string();
    let provider;
    let mut form: Vec<(&str, &str)> = match &creds.proof {
        Proof::Password { server_hash, .. } => vec![
            ("grant_type", "password"),
            ("username", &creds.email),
            ("password", server_hash.as_str()),
        ],
        Proof::Device(request) => vec![
            ("grant_type", "password"),
            ("username", &creds.email),
            ("password", request.access_code.as_str()),
            ("authRequest", &request.id),
        ],
        Proof::Sso(code) => vec![
            ("grant_type", "authorization_code"),
            ("code", code.code.as_str()),
            ("code_verifier", code.verifier.as_str()),
            ("redirect_uri", &code.redirect_uri),
        ],
        Proof::Unlocked(_) => {
            return Err(BwError::Invalid(
                "this login has no token grant left to send".into(),
            ));
        }
    };
    form.extend([
        ("scope", "api offline_access"),
        ("client_id", CLIENT_ID),
        ("deviceType", &device_type),
        ("deviceIdentifier", &api.device.identifier),
        ("deviceName", &api.device.name),
    ]);
    if let Some(s) = second {
        provider = (s.provider as i32).to_string();
        form.push(("twoFactorToken", s.token.as_str()));
        form.push(("twoFactorProvider", &provider));
        form.push(("twoFactorRemember", if s.remember { "1" } else { "0" }));
    }
    if let Some(otp) = new_device_otp {
        form.push(("newDeviceOtp", otp));
    }
    let url = endpoint(&api.env.identity, "/connect/token");
    let auth_email = b64::encode_url_unpadded(creds.email.as_bytes());
    let (status, body) = api
        .anonymous(|c| {
            let request = c.post(&url);
            // The password grant names the account; SSO does not know it yet.
            if creds.email.is_empty() {
                request.form(&form)
            } else {
                request.header("Auth-Email", auth_email).form(&form)
            }
        })
        .await?;
    if status.is_success() {
        return Ok(GrantOutcome::Success(Box::new(parse_grant(body)?)));
    }
    if body.get("twoFactorProviders2").is_some() {
        return Ok(GrantOutcome::TwoFactor {
            options: two_factor_options(&body),
            raw: body,
        });
    }
    let message = error_message(&body).unwrap_or_default();
    if message
        .to_lowercase()
        .contains("new device verification required")
    {
        return Ok(GrantOutcome::NewDevice);
    }
    if message.is_empty() {
        return Err(status_error(status, &body));
    }
    Err(BwError::Server(message))
}

/// Asks the server to e-mail the two-step login code.
pub async fn send_two_factor_email(api: &Api, creds: &Credentials, raw: &Value) -> Result<()> {
    // SSO logins learn the address from the two-step challenge.
    let email = if creds.email.is_empty() {
        str_field(raw, "email").unwrap_or_default()
    } else {
        &creds.email
    };
    let mut body = json!({
        "email": email,
        "deviceIdentifier": api.device.identifier,
    });
    match &creds.proof {
        Proof::Password { server_hash, .. } => {
            body["masterPasswordHash"] = json!(server_hash.as_str());
        }
        Proof::Device(request) => {
            body["authRequestId"] = json!(request.id);
            body["authRequestAccessCode"] = json!(request.access_code.as_str());
        }
        // Proven by the session token below.
        Proof::Sso(_) => {}
        Proof::Unlocked(_) => {
            return Err(BwError::Invalid("this login has no two-step login".into()));
        }
    }
    if let Some(token) = str_field(raw, "ssoEmail2faSessionToken") {
        body["ssoEmail2FaSessionToken"] = json!(token);
    }
    let url = endpoint(&api.env.api, "/two-factor/send-email-login");
    let (status, response) = api.anonymous(|c| c.post(&url).json(&body)).await?;
    if status.is_success() {
        Ok(())
    } else {
        Err(status_error(status, &response))
    }
}

/// Asks the server to e-mail a new new-device verification code.
pub async fn resend_new_device_otp(api: &Api, creds: &Credentials) -> Result<()> {
    let hash = creds.server_hash().ok_or_else(|| {
        BwError::Unsupported("a new code can be sent only for a master password login".into())
    })?;
    let body = json!({
        "email": creds.email,
        "masterPasswordHash": hash,
    });
    let url = endpoint(&api.env.api, "/accounts/resend-new-device-otp");
    let (status, response) = api.anonymous(|c| c.post(&url).json(&body)).await?;
    if status.is_success() {
        Ok(())
    } else {
        Err(status_error(status, &response))
    }
}

/// The protected keys a login response carries.
#[derive(Debug, Clone)]
pub struct LoginKeys {
    pub protected_user_key: String,
    pub protected_private_key: Option<String>,
    pub kdf: Kdf,
    pub salt: Option<String>,
    /// Remember-this-device token for two-step login.
    pub two_factor_token: Option<Zeroizing<String>>,
}

/// Extracts the protected user key (and friends) from a token response.
pub fn login_keys(body: &Value, creds: &Credentials) -> Result<LoginKeys> {
    let unlock = body
        .get("userDecryptionOptions")
        .and_then(|o| o.get("masterPasswordUnlock"));
    let protected_user_key = unlock
        .and_then(|u| str_field(u, "masterKeyEncryptedUserKey"))
        .or_else(|| str_field(body, "key"))
        // An account without a master password, unlocked by its passkey.
        .or(matches!(creds.proof, Proof::Unlocked(Some(_))).then_some(""))
        .ok_or_else(|| {
            let sso_only = body
                .get("userDecryptionOptions")
                .and_then(|o| o.get("hasMasterPassword"))
                .and_then(Value::as_bool)
                == Some(false);
            if sso_only {
                BwError::Unsupported(
                    "this account has no master password (SSO / trusted devices); that login \
                     method is not supported yet"
                        .into(),
                )
            } else {
                BwError::Protocol("the login response has no user key".into())
            }
        })?
        .to_owned();
    let protected_private_key = body
        .get("accountKeys")
        .and_then(|k| k.get("publicKeyEncryptionKeyPair"))
        .and_then(|p| str_field(p, "wrappedPrivateKey"))
        .or_else(|| str_field(body, "privateKey"))
        .map(str::to_owned);
    let kdf = unlock
        .and_then(|u| u.get("kdf"))
        .and_then(|k| parse_kdf(k).ok())
        .or_else(|| parse_kdf(body).ok())
        .unwrap_or(creds.kdf);
    Ok(LoginKeys {
        protected_user_key,
        protected_private_key,
        kdf,
        salt: unlock.and_then(|u| str_field(u, "salt")).map(str::to_owned),
        two_factor_token: str_field(body, "twoFactorToken").map(|s| Zeroizing::new(s.to_owned())),
    })
}

/// New account keys: a user key protected by the master key, and an RSA key pair whose private
/// key the user key protects.
pub struct NewKeys {
    pub user_key: SymmetricKey,
    pub protected_user_key: String,
    pub protected_private_key: String,
    /// SPKI, base64.
    pub public_key: String,
}

impl std::fmt::Debug for NewKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKeys").finish_non_exhaustive()
    }
}

impl NewKeys {
    pub fn generate(master_key: &ProtectedKey<32>) -> Result<Self> {
        let user_key = SymmetricKey::generate()?;
        let protected_user_key = stretch_master_key(master_key)?
            .encrypt(&user_key.to_bytes())?
            .to_string();
        let (private_key, pkcs8) = RsaPrivateKey::generate()?;
        let protected_private_key = user_key.encrypt(&pkcs8)?.to_string();
        Ok(Self {
            user_key,
            protected_user_key,
            protected_private_key,
            public_key: b64::encode(private_key.public_key_spki()),
        })
    }

    /// The login keys of an account that has these keys.
    #[must_use]
    pub fn login_keys(&self, kdf: Kdf) -> LoginKeys {
        LoginKeys {
            protected_user_key: self.protected_user_key.clone(),
            protected_private_key: Some(self.protected_private_key.clone()),
            kdf,
            salt: None,
            two_factor_token: None,
        }
    }
}

/// KDF settings as account requests carry them: `kdf`, `kdfIterations`, `kdfMemory`,
/// `kdfParallelism`.
pub(crate) fn add_kdf_fields(body: &mut Value, kdf: Kdf) {
    let (kind, iterations, memory, parallelism) = match kdf {
        Kdf::Pbkdf2 { iterations } => (0, iterations, None, None),
        Kdf::Argon2id {
            memory_mib,
            iterations,
            parallelism,
        } => (1, iterations, Some(memory_mib), Some(parallelism)),
    };
    body["kdf"] = json!(kind);
    body["kdfIterations"] = json!(iterations);
    body["kdfMemory"] = json!(memory);
    body["kdfParallelism"] = json!(parallelism);
}

/// Creates an account (used by tests against local servers, and later by account creation).
/// Returns nothing; log in afterwards.
pub async fn register(api: &Api, email: &str, password: &[u8], kdf: Kdf) -> Result<()> {
    let email = normalize_email(email);
    let master_key = derive_master_key(password, &email, &kdf)?;
    let hash = master_password_hash(&master_key, password, HashPurpose::ServerAuthorization)?;
    let keys = NewKeys::generate(&master_key)?;

    // Step 1: verification token (returned directly when the server does not e-mail it).
    let url = endpoint(
        &api.env.identity,
        "/accounts/register/send-verification-email",
    );
    let (status, token) = api
        .anonymous(|c| {
            c.post(&url)
                .header("Accept", "application/json")
                .json(&json!({ "email": email, "name": email, "receiveMarketingEmails": false }))
        })
        .await?;
    if !status.is_success() {
        return Err(status_error(status, &token));
    }
    let token = token
        .as_str()
        .ok_or_else(|| {
            BwError::Unsupported("the server requires e-mail verification for sign-up".into())
        })?
        .to_owned();

    let mut body = json!({
        "email": email,
        "emailVerificationToken": token,
        "masterPasswordHash": hash,
        "masterPasswordHint": null,
        "userSymmetricKey": keys.protected_user_key,
        "userAsymmetricKeys": {
            "publicKey": keys.public_key,
            "encryptedPrivateKey": keys.protected_private_key,
        },
    });
    add_kdf_fields(&mut body, kdf);
    let url = endpoint(&api.env.identity, "/accounts/register/finish");
    let (status, response) = api.anonymous(|c| c.post(&url).json(&body)).await?;
    if !status.is_success() {
        return Err(status_error(status, &response));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn kdf_shapes() {
        let new = crate::json::normalize(json!({
            "KdfSettings": {"KdfType": 1, "Iterations": 3, "Memory": 64, "Parallelism": 4},
            "Salt": "user@example.com"
        }));
        assert_eq!(
            parse_kdf(&new).unwrap(),
            Kdf::Argon2id {
                memory_mib: 64,
                iterations: 3,
                parallelism: 4
            }
        );
        let old = json!({"kdf": 0, "kdfIterations": 600000});
        assert_eq!(
            parse_kdf(&old).unwrap(),
            Kdf::Pbkdf2 {
                iterations: 600_000
            }
        );
        assert!(parse_kdf(&json!({"kdf": 0, "kdfIterations": 1})).is_err());
    }

    #[test]
    fn two_factor_parsing() {
        let body = crate::json::normalize(json!({
            "TwoFactorProviders2": {
                "1": {"Email": "u***@example.com"},
                "0": null,
                "2": {"Host": "api-1.duosecurity.com", "AuthUrl": "https://duo/x"},
                "4": null
            }
        }));
        let o = two_factor_options(&body);
        let providers: Vec<i32> = o.iter().map(|x| x.provider).collect();
        assert_eq!(
            providers,
            vec![
                TwoFactorProvider::Authenticator as i32,
                TwoFactorProvider::Duo as i32,
                TwoFactorProvider::Email as i32
            ]
        );
        assert_eq!(o[2].detail, "u***@example.com");
        assert_eq!(o[1].auth_url, "https://duo/x");
    }
}
