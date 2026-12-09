//! A login in progress: password, another device's approval or single sign-on → (two-step
//! login | new-device code) → (for SSO: how the vault unlocks) → account.
//!
//! The master key and server hash stay in this object for the few minutes the login may take
//! (two-step codes, e-mailed verification codes); the password itself is dropped after the KDF.

mod sso_flow;

use std::sync::Arc;
use std::time::{Duration, Instant};

use passw0rd_crypto::Zeroizing;
use passw0rd_crypto::bitwarden::normalize_email;
use passw0rd_proto::v1::{MasterPasswordPolicy, TwoFactorOption, TwoFactorProvider};
use serde_json::Value;

pub use sso_flow::{DeviceTrustChoices, TrustChoice};

use crate::account::Account;
use crate::api::{Api, DeviceInfo, TokenGrant};
use crate::auth::{self, Credentials, GrantOutcome, Prelogin, Proof, SecondFactor};
use crate::auth_request::{self, Answer};
use crate::env::Environment;
use crate::passkey_login;
use crate::store::Store;
use crate::webauthn::{self, Assertion, AssertionRequest};
use crate::{BwError, Result};

/// Logins not finished in this time are discarded.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// What the login needs next.
#[derive(Debug)]
pub enum Step {
    /// Logged in; unlocked unless the vault needs the master password (`Account::is_unlocked`).
    Done(Box<Account>),
    TwoFactor(Vec<TwoFactorOption>),
    /// A verification code was e-mailed to this address.
    NewDevice(String),
    /// Waiting for another device to approve; both show this fingerprint phrase.
    Approval(Vec<String>),
    /// Trusted devices: waiting for an organization admin to approve this device (shows this
    /// fingerprint phrase). The request is kept, so a later login picks up the answer.
    AdminApproval(Vec<String>),
    /// Single sign-on: open this address in the browser, then [`PendingLogin::wait_for_sso`].
    Sso(String),
    /// A member single sign-on just created chooses a master password
    /// ([`PendingLogin::set_password`]).
    SetPassword(MasterPasswordPolicy),
    /// Trusted devices: this device is not trusted yet; the user chooses how it gets the key
    /// ([`PendingLogin::answer_device_trust`]).
    DeviceTrust(DeviceTrustChoices),
    /// Key Connector: a new member confirms the organization's Key Connector (this host) before
    /// its key goes there ([`PendingLogin::confirm_key_connector`]).
    KeyConnector(String),
}

pub struct PendingLogin {
    api: Arc<Api>,
    store: Arc<Store>,
    creds: Credentials,
    /// The last two-step challenge (WebAuthn options, e-mail session token).
    challenge: Value,
    started: Instant,
    /// Single sign-on: waiting for the browser.
    sso: Option<crate::sso::Start>,
    /// Single sign-on: logged in; what the vault still needs to unlock.
    after: Option<sso_flow::AfterGrant>,
}

/// KDF settings and salt for unlocking with the master password later: from a token response,
/// or else from prelogin.
async fn account_kdf(api: &Api, body: &Value, email: &str) -> Result<Prelogin> {
    let unlock = body
        .get("userDecryptionOptions")
        .and_then(|o| o.get("masterPasswordUnlock"));
    let kdf = unlock
        .and_then(|u| u.get("kdf"))
        .and_then(|k| auth::parse_kdf(k).ok())
        .or_else(|| auth::parse_kdf(body).ok());
    match kdf {
        Some(kdf) => Ok(Prelogin {
            kdf,
            salt: unlock
                .and_then(|u| crate::json::str_field(u, "salt"))
                .map_or_else(|| normalize_email(email), str::to_owned),
        }),
        None => auth::prelogin(api, email).await,
    }
}

impl std::fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogin")
            .field("email", &self.creds.email)
            .finish_non_exhaustive()
    }
}

impl PendingLogin {
    /// Prelogin, KDF and the first password grant. Uses a saved "remember me" token if this
    /// device has one for the account.
    pub async fn begin(
        env: Environment,
        device: DeviceInfo,
        store: Arc<Store>,
        email: &str,
        password: &[u8],
    ) -> Result<(Self, Step)> {
        let api = Arc::new(Api::new(env, device)?);
        let pre = auth::prelogin(&api, email).await?;
        let creds = Credentials::derive(email, password, &pre)?;
        let mut login = Self::new(api, store, creds);
        let step = login.first_attempt().await?;
        Ok((login, step))
    }

    /// Login with device: asks the account's other devices to approve a login from this one.
    /// Continue with [`Self::wait_for_approval`].
    pub async fn begin_with_device(
        env: Environment,
        device: DeviceInfo,
        store: Arc<Store>,
        email: &str,
    ) -> Result<(Self, Step)> {
        let api = Arc::new(Api::new(env, device)?);
        // For the account record: the KDF settings unlock the account with the master password
        // later.
        let pre = auth::prelogin(&api, email).await?;
        let request = auth_request::create(&api, email).await?;
        let fingerprint = request.fingerprint.clone();
        let creds = Credentials::device(email, &pre, request);
        Ok((Self::new(api, store, creds), Step::Approval(fingerprint)))
    }

    /// Logs in with a passkey: no e-mail, password or two-step login. `authenticate` shows the
    /// system prompt for the request (blocking until the user finishes) and returns its answer.
    /// The account comes back unlocked if the passkey is set up for vault encryption and the
    /// authenticator supports PRF, locked otherwise (the master password unlocks it).
    pub async fn with_passkey(
        env: Environment,
        device: DeviceInfo,
        store: Arc<Store>,
        authenticate: impl FnOnce(&AssertionRequest) -> Result<Assertion>,
    ) -> Result<Account> {
        let api = Arc::new(Api::new(env, device)?);
        let challenge = passkey_login::challenge(&api).await?;
        let assertion = authenticate(&challenge.request)?;
        let grant = passkey_login::grant(&api, &challenge, &assertion).await?;
        let user_key =
            passkey_login::user_key(&grant.body, assertion.prf.as_deref().map(|p| &p[..]))?;
        let email = grant.email().ok_or_else(|| {
            BwError::Protocol("the server did not say which account the passkey belongs to".into())
        })?;
        let pre = account_kdf(&api, &grant.body, &email).await?;
        let creds = Credentials {
            email: normalize_email(&email),
            kdf: pre.kdf,
            salt: pre.salt,
            proof: Proof::Unlocked(user_key),
        };
        let keys = auth::login_keys(&grant.body, &creds)?;
        Account::from_login(api, store, &creds, &grant, &keys)
    }

    fn new(api: Arc<Api>, store: Arc<Store>, creds: Credentials) -> Self {
        Self {
            api,
            store,
            creds,
            challenge: Value::Null,
            started: Instant::now(),
            sso: None,
            after: None,
        }
    }

    /// The first token request; uses a saved "remember me" token if this device has one for
    /// the account.
    async fn first_attempt(&mut self) -> Result<Step> {
        let host = self.api.env.display_host();
        let Some(token) = self.store.remember_token(&host, &self.creds.email) else {
            return self.attempt(None, None).await;
        };
        let second = SecondFactor {
            provider: TwoFactorProvider::Remember,
            token,
            remember: false,
        };
        match self.attempt(Some(&second), None).await? {
            // Expired or revoked: forget it and ask for a code.
            Step::TwoFactor(options) => {
                self.store
                    .set_remember_token(&host, &self.creds.email, None)?;
                Ok(Step::TwoFactor(options))
            }
            other => Ok(other),
        }
    }

    /// Login with device: waits until another device answers the request, then logs in (which
    /// may still ask for two-step login). `cancelled` is checked between checks with the server.
    pub async fn wait_for_approval(&mut self, cancelled: impl Fn() -> bool) -> Result<Step> {
        if self.after.is_some() {
            // Trusted devices: the login is done; the approval brings the key.
            return self.wait_for_trust_approval(cancelled).await;
        }
        let Proof::Device(request) = &mut self.creds.proof else {
            return Err(BwError::Invalid(
                "this login is not waiting for another device".into(),
            ));
        };
        while request.key.is_none() {
            if cancelled() {
                return Err(BwError::Cancelled("the login was cancelled".into()));
            }
            if self.started.elapsed() > auth_request::REQUEST_LIFETIME {
                return Err(BwError::Invalid(
                    "the login request has expired; start again".into(),
                ));
            }
            match auth_request::poll(&self.api, request).await? {
                Answer::Pending => tokio::time::sleep(auth_request::POLL_INTERVAL).await,
                Answer::Approved(key) => request.key = Some(key),
                Answer::Denied => {
                    return Err(BwError::Invalid(
                        "the login request was denied or has expired".into(),
                    ));
                }
            }
        }
        if cancelled() {
            return Err(BwError::Cancelled("the login was cancelled".into()));
        }
        self.first_attempt().await
    }

    #[must_use]
    pub fn expired(&self) -> bool {
        self.started.elapsed() > LOGIN_TIMEOUT
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.creds.email
    }

    /// The raw WebAuthn assertion options of the current two-step challenge, if offered.
    #[must_use]
    pub fn webauthn_challenge(&self) -> Option<&Value> {
        self.challenge
            .get("twoFactorProviders2")
            .and_then(|p| p.get((TwoFactorProvider::Webauthn as i32).to_string()))
            .filter(|v| !v.is_null())
    }

    #[must_use]
    pub fn api(&self) -> &Api {
        &self.api
    }

    async fn attempt(
        &mut self,
        second: Option<&SecondFactor>,
        new_device_otp: Option<&str>,
    ) -> Result<Step> {
        match auth::password_grant(&self.api, &self.creds, second, new_device_otp).await? {
            GrantOutcome::Success(grant) if matches!(self.creds.proof, Proof::Sso(_)) => {
                self.sso_granted(*grant, second).await
            }
            GrantOutcome::Success(grant) => {
                self.finish(&grant, second).map(|a| Step::Done(Box::new(a)))
            }
            GrantOutcome::TwoFactor { options, raw } => {
                self.challenge = raw;
                if options.is_empty() {
                    return Err(BwError::Unsupported(
                        "the account's two-step login methods are not supported".into(),
                    ));
                }
                Ok(Step::TwoFactor(options))
            }
            GrantOutcome::NewDevice => Ok(Step::NewDevice(self.creds.email.clone())),
        }
    }

    fn finish(&self, grant: &TokenGrant, second: Option<&SecondFactor>) -> Result<Account> {
        let keys = auth::login_keys(&grant.body, &self.creds)?;
        if let (Some(token), Some(s)) = (&keys.two_factor_token, second)
            && s.remember
        {
            self.store.set_remember_token(
                &self.api.env.display_host(),
                &self.creds.email,
                Some(token.as_str()),
            )?;
        }
        Account::from_login(
            Arc::clone(&self.api),
            Arc::clone(&self.store),
            &self.creds,
            grant,
            &keys,
        )
    }

    /// Answers a two-step challenge with a code (authenticator, e-mail, YubiKey OTP, Duo result,
    /// recovery code, or a WebAuthn assertion as JSON).
    pub async fn answer_two_factor(
        &mut self,
        provider: TwoFactorProvider,
        token: Zeroizing<String>,
        remember: bool,
    ) -> Result<Step> {
        let token = match provider {
            // The callback link (or what the user pasted from the browser) becomes `code|state`.
            TwoFactorProvider::Duo | TwoFactorProvider::OrganizationDuo => {
                Zeroizing::new(crate::duo::token(&token)?)
            }
            _ => Zeroizing::new(token.trim().replace(' ', "")),
        };
        if token.is_empty() {
            return Err(BwError::Invalid("enter the code".into()));
        }
        let second = SecondFactor {
            provider,
            token,
            remember,
        };
        self.attempt(Some(&second), None).await
    }

    /// Answers the two-step challenge with a security key or passkey. `authenticate` shows the
    /// system prompt for the request (blocking until the user finishes) and returns its answer.
    pub async fn answer_webauthn(
        &mut self,
        authenticate: impl FnOnce(&AssertionRequest) -> Result<Assertion>,
        remember: bool,
    ) -> Result<Step> {
        let options = self.webauthn_challenge().ok_or_else(|| {
            BwError::Invalid("this account has no security key for two-step login".into())
        })?;
        let request = webauthn::request(options, &webauthn::origin(&self.api.env.web_vault)?)?;
        let assertion = authenticate(&request)?;
        let second = SecondFactor {
            provider: TwoFactorProvider::Webauthn,
            token: Zeroizing::new(webauthn::token(&request, &assertion)),
            remember,
        };
        let result = self.attempt(Some(&second), None).await;
        if result.is_err() {
            // Servers may treat the challenge as used (Vaultwarden deletes it on any attempt).
            // Fetch a fresh one so that trying again works; keep the original error.
            let _ = self.attempt(None, None).await;
        }
        result
    }

    pub async fn answer_new_device(&mut self, otp: &str) -> Result<Step> {
        let otp = otp.trim();
        if otp.is_empty() {
            return Err(BwError::Invalid("enter the code from the e-mail".into()));
        }
        self.attempt(None, Some(otp)).await
    }

    /// E-mails the two-step login code.
    pub async fn send_two_factor_email(&self) -> Result<()> {
        auth::send_two_factor_email(&self.api, &self.creds, &self.challenge).await
    }

    /// E-mails a new new-device verification code.
    pub async fn resend_new_device_code(&self) -> Result<()> {
        auth::resend_new_device_otp(&self.api, &self.creds).await
    }
}
