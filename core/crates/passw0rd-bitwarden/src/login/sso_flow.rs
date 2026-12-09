//! The single sign-on steps of a [`PendingLogin`]: waiting for the browser, then whatever the
//! vault needs to unlock (see [`crate::sso`]).

use std::sync::Arc;
use std::time::Instant;

use passw0rd_crypto::b64;
use passw0rd_crypto::bitwarden::{Kdf, normalize_email};
use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_proto::v1::MasterPasswordPolicy;

use super::{LOGIN_TIMEOUT, PendingLogin, Step, account_kdf};
use crate::account::Account;
use crate::api::{DeviceInfo, TokenGrant};
use crate::auth::{self, Credentials, LoginKeys, Prelogin, Proof, SecondFactor};
use crate::auth_request::{self, Answer, ApprovedKey, Outgoing};
use crate::env::Environment;
use crate::json::str_field;
use crate::keys::unlock_user_key;
use crate::sso::{self, TrustedDeviceOption, Unlock};
use crate::store::Store;
use crate::{BwError, Result};

/// Trusted devices: how an untrusted device may get the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceTrustChoices {
    /// Another device of the user's can approve (one is logged in and trusted).
    pub other_device: bool,
    /// An organization admin can approve.
    pub admin: bool,
    /// The account has a master password.
    pub master_password: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustChoice {
    OtherDevice,
    Admin,
    MasterPassword,
}

/// A login request for the key (trusted devices).
struct TrustRequest {
    outgoing: Outgoing,
    admin: bool,
    sent: Instant,
}

/// An SSO login after its token grant.
pub(super) struct AfterGrant {
    grant: TokenGrant,
    user_id: String,
    email: String,
    pre: Prelogin,
    identifier: String,
    unlock: Unlock,
    policy: MasterPasswordPolicy,
    request: Option<TrustRequest>,
    /// Trusted devices: trust this device once the vault is unlocked.
    trust: bool,
}

impl PendingLogin {
    /// Starts single sign-on for an organization: its SSO identifier, or (empty) the organization
    /// that claimed the domain of `email`. Open the address of [`Step::Sso`] in the browser, then
    /// call [`Self::wait_for_sso`].
    pub async fn begin_sso(
        env: Environment,
        device: DeviceInfo,
        store: Arc<Store>,
        identifier: &str,
        email: &str,
    ) -> Result<(Self, Step)> {
        let api = Arc::new(crate::api::Api::new(env, device)?);
        let start = sso::start(&api, identifier, email).await?;
        let url = start.url.clone();
        // Replaced by the code the browser brings back.
        let creds = Credentials {
            email: String::new(),
            kdf: Kdf::Pbkdf2 {
                iterations: Kdf::PBKDF2_RECOMMENDED,
            },
            salt: String::new(),
            proof: Proof::Unlocked(None),
        };
        let mut login = Self::new(api, store, creds);
        login.sso = Some(start);
        Ok((login, Step::Sso(url)))
    }

    /// The address the browser comes back to (tests stand in for the browser).
    #[must_use]
    pub fn sso_redirect_uri(&self) -> Option<String> {
        self.sso.as_ref().map(sso::Start::redirect_uri)
    }

    /// Waits until the identity provider sends the browser back, then logs in (which may still
    /// ask for two-step login). `cancelled` is checked twice a second.
    pub async fn wait_for_sso(&mut self, cancelled: impl Fn() -> bool) -> Result<Step> {
        let start = self.sso.as_ref().ok_or_else(|| {
            BwError::Invalid("this login is not waiting for single sign-on".into())
        })?;
        let code = start.wait(cancelled, self.started + LOGIN_TIMEOUT).await?;
        self.sso = None;
        self.creds = Credentials::sso(code);
        self.attempt(None, None).await
    }

    /// The SSO token grant succeeded: works out how the vault unlocks.
    pub(super) async fn sso_granted(
        &mut self,
        grant: TokenGrant,
        second: Option<&SecondFactor>,
    ) -> Result<Step> {
        let Proof::Sso(code) = &self.creds.proof else {
            return Err(BwError::Protocol("not a single sign-on login".into()));
        };
        let identifier = code.identifier.clone();
        let email = grant
            .email()
            .or_else(|| str_field(&self.challenge, "email").map(str::to_owned))
            .ok_or_else(|| {
                BwError::Protocol("the server did not say which account this is".into())
            })?;
        let email = normalize_email(&email);
        self.creds.email.clone_from(&email);
        if let (Some(token), Some(s)) = (str_field(&grant.body, "twoFactorToken"), second)
            && s.remember
        {
            self.store
                .set_remember_token(&self.api.env.display_host(), &email, Some(token))?;
        }
        let user_id = str_field(&grant.claims(), "sub")
            .ok_or_else(|| BwError::Protocol("the access token has no user id".into()))?
            .to_owned();
        let unlock = sso::unlock_method(&grant.body)?;
        let policy = sso::password_policy(&grant.body);
        let pre = account_kdf(&self.api, &grant.body, &email).await?;
        // Key Connector, login requests, setting a password and trusting the device need the
        // session.
        self.api.set_grant(&grant);
        self.after = Some(AfterGrant {
            grant,
            user_id,
            email,
            pre,
            identifier,
            unlock,
            policy,
            request: None,
            trust: true,
        });
        self.unlock_after_grant().await
    }

    fn after_grant(&self) -> Result<&AfterGrant> {
        self.after
            .as_ref()
            .ok_or_else(|| BwError::Invalid("this login has not finished single sign-on".into()))
    }

    fn after_mut(&mut self) -> Result<&mut AfterGrant> {
        self.after
            .as_mut()
            .ok_or_else(|| BwError::Invalid("this login has not finished single sign-on".into()))
    }

    async fn unlock_after_grant(&mut self) -> Result<Step> {
        let after = self.after_grant()?;
        match after.unlock.clone() {
            Unlock::MasterPassword => self.finish_sso(None, None).await,
            Unlock::KeyConnector { url, enroll: false } => {
                let master_key = sso::key_connector_master_key(&self.api, &url).await?;
                let keys = auth::login_keys(&after.grant.body, &self.creds)?;
                let user_key = unlock_user_key(&master_key, &keys.protected_user_key)?;
                self.finish_sso(Some(user_key), None).await
            }
            Unlock::KeyConnector { url, enroll: true } => {
                let host = sso::key_connector_url(&url)?
                    .host_str()
                    .unwrap_or_default()
                    .to_owned();
                Ok(Step::KeyConnector(host))
            }
            Unlock::TrustedDevice {
                option,
                has_master_password,
            } => self.trusted_device(&option, has_master_password).await,
            Unlock::SetPassword => Ok(Step::SetPassword(after.policy)),
        }
    }

    /// Trusted devices: this device's key, else an admin's answer to an earlier request, else
    /// the user chooses.
    async fn trusted_device(
        &mut self,
        option: &TrustedDeviceOption,
        has_master_password: bool,
    ) -> Result<Step> {
        let host = self.api.env.display_host();
        let (user_id, email) = {
            let a = self.after_grant()?;
            (a.user_id.clone(), a.email.clone())
        };
        if let Some(saved) = self.store.device_key(&host, &user_id) {
            let device_key = b64::decode(&saved).and_then(|k| SymmetricKey::from_bytes(&k).ok());
            if let Some(Ok(Some(user_key))) =
                device_key.map(|k| sso::unlock_with_device_key(&k, option))
            {
                // Already trusted.
                self.after_mut()?.trust = false;
                return self.finish_sso(Some(user_key), None).await;
            }
            // The server no longer trusts this device (or the key no longer fits).
            self.store.set_device_key(&host, &user_id, None)?;
        }
        if let Some(saved) = self.store.admin_request(&host, &user_id) {
            match Outgoing::restore(&email, &saved) {
                Ok(outgoing) => match auth_request::poll_admin(&self.api, &outgoing).await? {
                    Answer::Approved(key) => {
                        self.store.set_admin_request(&host, &user_id, None)?;
                        return self.approved(key).await;
                    }
                    Answer::Pending => {
                        let fingerprint = outgoing.fingerprint.clone();
                        self.after_mut()?.request = Some(TrustRequest {
                            outgoing,
                            admin: true,
                            sent: Instant::now(),
                        });
                        return Ok(Step::AdminApproval(fingerprint));
                    }
                    Answer::Denied => self.store.set_admin_request(&host, &user_id, None)?,
                },
                Err(_) => self.store.set_admin_request(&host, &user_id, None)?,
            }
        }
        Ok(Step::DeviceTrust(DeviceTrustChoices {
            other_device: option.has_login_approving_device,
            admin: option.has_admin_approval,
            master_password: has_master_password,
        }))
    }

    /// Trusted devices: how this device gets the key; `remember` trusts it afterwards.
    pub async fn answer_device_trust(
        &mut self,
        choice: TrustChoice,
        remember: bool,
    ) -> Result<Step> {
        let after = self.after_grant()?;
        let Unlock::TrustedDevice {
            option,
            has_master_password,
        } = &after.unlock
        else {
            return Err(BwError::Invalid(
                "this login is not asking how to trust the device".into(),
            ));
        };
        let (admin_allowed, has_master_password) =
            (option.has_admin_approval, *has_master_password);
        let (email, user_id) = (after.email.clone(), after.user_id.clone());
        self.after_mut()?.trust = remember;
        match choice {
            TrustChoice::OtherDevice => {
                let outgoing = auth_request::create(&self.api, &email).await?;
                let fingerprint = outgoing.fingerprint.clone();
                self.after_mut()?.request = Some(TrustRequest {
                    outgoing,
                    admin: false,
                    sent: Instant::now(),
                });
                Ok(Step::Approval(fingerprint))
            }
            TrustChoice::Admin => {
                if !admin_allowed {
                    return Err(BwError::Invalid(
                        "your organization does not offer admin approval".into(),
                    ));
                }
                let outgoing = auth_request::create_admin(&self.api, &email).await?;
                self.store.set_admin_request(
                    &self.api.env.display_host(),
                    &user_id,
                    Some(&outgoing.save()),
                )?;
                let fingerprint = outgoing.fingerprint.clone();
                self.after_mut()?.request = Some(TrustRequest {
                    outgoing,
                    admin: true,
                    sent: Instant::now(),
                });
                Ok(Step::AdminApproval(fingerprint))
            }
            TrustChoice::MasterPassword => {
                if !has_master_password {
                    return Err(BwError::Invalid(
                        "this account has no master password".into(),
                    ));
                }
                let mut account = self.account(None, None)?;
                if remember {
                    account.trust_device_on_unlock()?;
                }
                self.after = None;
                Ok(Step::Done(Box::new(account)))
            }
        }
    }

    /// Trusted devices: waits for the other device's or the admin's answer.
    pub(super) async fn wait_for_trust_approval(
        &mut self,
        cancelled: impl Fn() -> bool,
    ) -> Result<Step> {
        let host = self.api.env.display_host();
        loop {
            if cancelled() {
                return Err(BwError::Cancelled("the login was cancelled".into()));
            }
            let after = self.after_grant()?;
            let user_id = after.user_id.clone();
            let request = after.request.as_ref().ok_or_else(|| {
                BwError::Invalid("this login is not waiting for an approval".into())
            })?;
            let admin = request.admin;
            if request.sent.elapsed()
                > if admin {
                    LOGIN_TIMEOUT
                } else {
                    auth_request::REQUEST_LIFETIME
                }
            {
                return Err(BwError::Invalid(if admin {
                    "no answer from an admin yet; the request stays open, so log in again later \
                     to continue"
                        .into()
                } else {
                    "the login request has expired; start again".into()
                }));
            }
            let answer = if admin {
                auth_request::poll_admin(&self.api, &request.outgoing).await?
            } else {
                auth_request::poll(&self.api, &request.outgoing).await?
            };
            match answer {
                Answer::Pending => tokio::time::sleep(auth_request::POLL_INTERVAL).await,
                Answer::Approved(key) => {
                    if admin {
                        self.store.set_admin_request(&host, &user_id, None)?;
                    }
                    return self.approved(key).await;
                }
                Answer::Denied => {
                    if admin {
                        self.store.set_admin_request(&host, &user_id, None)?;
                    }
                    self.after_mut()?.request = None;
                    return Err(BwError::Invalid(
                        "the request was denied or has expired".into(),
                    ));
                }
            }
        }
    }

    async fn approved(&mut self, key: ApprovedKey) -> Result<Step> {
        let user_key = match key {
            ApprovedKey::User(k) => k,
            // Older clients sent the master key.
            ApprovedKey::Master(master_key) => {
                let keys = auth::login_keys(&self.after_grant()?.grant.body, &self.creds)?;
                unlock_user_key(&master_key, &keys.protected_user_key)?
            }
        };
        self.finish_sso(Some(user_key), None).await
    }

    /// A member single sign-on just created sets a master password (checked against the
    /// organization's policy). The vault unlocks.
    pub async fn set_password(&mut self, password: &[u8], hint: &str) -> Result<Step> {
        let after = self.after_grant()?;
        if after.unlock != Unlock::SetPassword {
            return Err(BwError::Invalid(
                "this account already has a way to unlock".into(),
            ));
        }
        sso::check_password(password, &after.policy)?;
        let kdf = after.pre.kdf;
        let keys = sso::set_password(
            &self.api,
            &after.email,
            password,
            hint,
            kdf,
            &after.identifier,
        )
        .await?;
        let after = self.after_mut()?;
        after.pre.salt = normalize_email(&after.email);
        let login_keys = keys.login_keys(kdf);
        self.finish_sso(Some(keys.user_key), Some(login_keys)).await
    }

    /// Key Connector: a new member, after confirming the organization's Key Connector, enrolls
    /// with it. The vault unlocks.
    pub async fn confirm_key_connector(&mut self) -> Result<Step> {
        let after = self.after_grant()?;
        let Unlock::KeyConnector { url, enroll: true } = &after.unlock else {
            return Err(BwError::Invalid(
                "this login is not setting up Key Connector".into(),
            ));
        };
        let kdf = after.pre.kdf;
        let keys =
            sso::enroll_key_connector(&self.api, url, &after.email, kdf, &after.identifier).await?;
        let login_keys = keys.login_keys(kdf);
        self.finish_sso(Some(keys.user_key), Some(login_keys)).await
    }

    /// The account of this login; `user_key`: unlocked, `None`: locked.
    fn account(&self, user_key: Option<SymmetricKey>, keys: Option<LoginKeys>) -> Result<Account> {
        let after = self.after_grant()?;
        let creds = Credentials {
            email: after.email.clone(),
            kdf: after.pre.kdf,
            salt: after.pre.salt.clone(),
            proof: Proof::Unlocked(user_key),
        };
        let keys = match keys {
            Some(k) => k,
            None => auth::login_keys(&after.grant.body, &creds)?,
        };
        Account::from_login(
            Arc::clone(&self.api),
            Arc::clone(&self.store),
            &creds,
            &after.grant,
            &keys,
        )
    }

    /// Finishes the login, trusting this device first if asked (trusted devices).
    async fn finish_sso(
        &mut self,
        user_key: Option<SymmetricKey>,
        keys: Option<LoginKeys>,
    ) -> Result<Step> {
        let after = self.after_grant()?;
        let trust = after.trust && matches!(after.unlock, Unlock::TrustedDevice { .. });
        let trust_key = user_key
            .as_ref()
            .filter(|_| trust)
            .map(SymmetricKey::duplicate);
        let user_id = after.user_id.clone();
        let account = self.account(user_key, keys)?;
        if let Some(user_key) = trust_key {
            // Logged in either way: a device that could not be trusted asks again next time.
            if let Ok(device_key) = sso::trust_device(&self.api, &user_key).await {
                let _ = self.store.set_device_key(
                    &self.api.env.display_host(),
                    &user_id,
                    Some(&b64::encode(&device_key.to_bytes())),
                );
            }
        }
        self.after = None;
        Ok(Step::Done(Box::new(account)))
    }
}
