//! HTTP client for one Bitwarden server: device headers, bearer tokens with automatic refresh,
//! uniform error mapping.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use passw0rd_crypto::Zeroizing;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use serde_json::Value;

use crate::env::{Environment, endpoint};
use crate::json::{self, error_message, str_field};
use crate::trust::{self, ServerTrust};
use crate::{BwError, COMPATIBLE_CLIENT_VERSION, Result};

/// OAuth client id and device type of a Windows desktop client.
pub const CLIENT_ID: &str = "desktop";
pub const DEVICE_TYPE_WINDOWS_DESKTOP: u8 = 6;

/// How this installation identifies itself to the server.
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    /// Random, stable per installation.
    pub identifier: String,
    pub name: String,
}

impl DeviceInfo {
    #[must_use]
    pub fn new(identifier: String) -> Self {
        Self {
            identifier,
            name: "windows".into(),
        }
    }
}

struct Tokens {
    access: Zeroizing<String>,
    refresh: Option<Zeroizing<String>>,
    expires_at: Instant,
}

/// Refresh this long before the access token expires.
const REFRESH_MARGIN: Duration = Duration::from_secs(60);

pub struct Api {
    http: reqwest::Client,
    /// For file transfers to storage URLs (no bearer token, redirects allowed, long timeout).
    files: reqwest::Client,
    pub env: Environment,
    pub device: DeviceInfo,
    tokens: Mutex<Option<Tokens>>,
    /// Serializes refreshes so concurrent requests do not race the refresh token.
    refreshing: tokio::sync::Mutex<()>,
    /// Bumped whenever the refresh token changes, so the owner knows to persist it.
    refresh_generation: AtomicU64,
    /// Remembered TLS roots (self-hosted servers).
    trust: Arc<ServerTrust>,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("server", &self.env.display_host())
            .finish_non_exhaustive()
    }
}

pub(crate) fn user_agent() -> String {
    format!("Passw0rd/{} (Windows)", env!("CARGO_PKG_VERSION"))
}

fn headers(device: &DeviceInfo) -> Result<HeaderMap> {
    let mut h = HeaderMap::new();
    let value = |s: &str| {
        HeaderValue::from_str(s).map_err(|_| BwError::Invalid("invalid header value".into()))
    };
    h.insert("Bitwarden-Client-Name", value(CLIENT_ID)?);
    h.insert(
        "Bitwarden-Client-Version",
        value(COMPATIBLE_CLIENT_VERSION)?,
    );
    h.insert(
        "Device-Type",
        value(&DEVICE_TYPE_WINDOWS_DESKTOP.to_string())?,
    );
    h.insert("Device-Identifier", value(&device.identifier)?);
    Ok(h)
}

pub(crate) fn network(e: &reqwest::Error) -> BwError {
    let what = if e.is_timeout() {
        "timed out".to_owned()
    } else if e.is_connect() {
        // The innermost cause says why: no such host, refused, a certificate. Never a URL.
        let mut cause = std::error::Error::source(e);
        let mut innermost = None;
        while let Some(c) = cause {
            innermost = Some(c);
            cause = c.source();
        }
        innermost.map_or_else(
            || "connection failed".to_owned(),
            |c| format!("connection failed: {c}"),
        )
    } else {
        // reqwest errors carry the URL but never request bodies. Query strings can hold
        // secrets (login request access codes, storage signatures), so they are left out.
        let mut s = e.to_string();
        if let Some(url) = e.url()
            && url.query().is_some()
        {
            let mut clean = url.clone();
            clean.set_query(None);
            s = s.replace(url.as_str(), clean.as_str());
        }
        if let Some(src) = std::error::Error::source(e) {
            s = format!("{s}: {src}");
        }
        s
    };
    BwError::Network(what)
}

/// Maps a non-success response to an error with the server's message.
pub(crate) fn status_error(status: StatusCode, body: &Value) -> BwError {
    let message = error_message(body);
    match status {
        StatusCode::UNAUTHORIZED => {
            BwError::LoggedOut(message.unwrap_or_else(|| "the session expired".into()))
        }
        StatusCode::NOT_FOUND => BwError::NotFound,
        StatusCode::TOO_MANY_REQUESTS => {
            BwError::Server("too many requests; wait a moment and try again".into())
        }
        s if s.is_server_error() => BwError::Network(format!(
            "server error {}{}",
            s.as_u16(),
            message.map(|m| format!(": {m}")).unwrap_or_default()
        )),
        s => BwError::Server(message.unwrap_or_else(|| format!("request failed ({})", s.as_u16()))),
    }
}

/// A token-endpoint success.
#[derive(Debug, Clone)]
pub struct TokenGrant {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub expires_in: u64,
    /// The rest of the (normalized) response: keys, KDF, decryption options, ...
    pub body: Value,
}

impl TokenGrant {
    /// The access token's claims (not verified: the token came straight from the server over
    /// TLS, and the server checks it on every use).
    #[must_use]
    pub fn claims(&self) -> Value {
        self.access_token
            .split('.')
            .nth(1)
            .and_then(passw0rd_crypto::b64::decode_url)
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or(Value::Null)
    }

    /// The account's e-mail address, if the access token names it.
    #[must_use]
    pub fn email(&self) -> Option<String> {
        str_field(&self.claims(), "email")
            .filter(|e| e.contains('@'))
            .map(str::to_owned)
    }
}

pub(crate) fn parse_grant(body: Value) -> Result<TokenGrant> {
    let access = str_field(&body, "access_token")
        .ok_or_else(|| BwError::Protocol("token response without access_token".into()))?
        .to_owned();
    let refresh = str_field(&body, "refresh_token").map(|s| Zeroizing::new(s.to_owned()));
    let expires_in = body
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(3600);
    Ok(TokenGrant {
        access_token: Zeroizing::new(access),
        refresh_token: refresh,
        expires_in,
        body,
    })
}

impl Api {
    pub fn new(env: Environment, device: DeviceInfo) -> Result<Self> {
        let default_headers = headers(&device)?;
        // Self-hosted servers: Windows' validation plus the remembered root (crate::trust).
        let trust = Arc::new(ServerTrust::new(
            env.region == passw0rd_proto::v1::BitwardenRegion::SelfHosted,
        ));
        let tls = trust::client_config(&trust, &[b"h2", b"http/1.1"])?;
        let http = reqwest::Client::builder()
            .user_agent(user_agent())
            .default_headers(default_headers)
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(90))
            // Never follow redirects with a bearer token attached.
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(tls.clone())
            .build()
            .map_err(|e| network(&e))?;
        let files = reqwest::Client::builder()
            .user_agent(user_agent())
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(30 * 60))
            .redirect(reqwest::redirect::Policy::limited(5))
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|e| network(&e))?;
        Ok(Self {
            http,
            files,
            env,
            device,
            tokens: Mutex::new(None),
            refreshing: tokio::sync::Mutex::new(()),
            refresh_generation: AtomicU64::new(0),
            trust,
        })
    }

    /// The remembered TLS roots of this account's servers.
    #[must_use]
    pub fn trust(&self) -> &Arc<ServerTrust> {
        &self.trust
    }

    /// A request's error: a refused root shows as such, everything else as a network error.
    fn net(&self, e: &reqwest::Error) -> BwError {
        self.trust.error_for(e).unwrap_or_else(|| network(e))
    }

    fn tokens(&self) -> std::sync::MutexGuard<'_, Option<Tokens>> {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Installs tokens from a grant (login or refresh).
    pub fn set_grant(&self, grant: &TokenGrant) {
        let mut t = self.tokens();
        let previous_refresh = t.as_mut().and_then(|t| t.refresh.take());
        let changed = match (&grant.refresh_token, &previous_refresh) {
            (Some(new), Some(old)) => new.as_str() != old.as_str(),
            (None, _) => false,
            (Some(_), None) => true,
        };
        let refresh = grant.refresh_token.clone().or(previous_refresh);
        *t = Some(Tokens {
            access: grant.access_token.clone(),
            refresh,
            expires_at: Instant::now() + Duration::from_secs(grant.expires_in),
        });
        if changed {
            self.refresh_generation.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Restores a persisted refresh token (the access token is fetched on first use).
    pub fn set_refresh_token(&self, refresh: Zeroizing<String>) {
        *self.tokens() = Some(Tokens {
            access: Zeroizing::new(String::new()),
            refresh: Some(refresh),
            expires_at: Instant::now(),
        });
    }

    pub fn clear_tokens(&self) {
        *self.tokens() = None;
        self.refresh_generation.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn refresh_token(&self) -> Option<Zeroizing<String>> {
        self.tokens().as_ref().and_then(|t| t.refresh.clone())
    }

    #[must_use]
    pub fn refresh_generation(&self) -> u64 {
        self.refresh_generation.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn has_session(&self) -> bool {
        self.tokens().is_some()
    }

    fn valid_access_token(&self) -> Option<Zeroizing<String>> {
        let t = self.tokens();
        let t = t.as_ref()?;
        (!t.access.is_empty() && t.expires_at > Instant::now() + REFRESH_MARGIN)
            .then(|| t.access.clone())
    }

    /// A usable access token, refreshing it first if it is missing or about to expire.
    pub async fn access_token(&self) -> Result<Zeroizing<String>> {
        if let Some(t) = self.valid_access_token() {
            return Ok(t);
        }
        let _guard = self.refreshing.lock().await;
        // Another task may have refreshed while we waited.
        if let Some(t) = self.valid_access_token() {
            return Ok(t);
        }
        self.refresh().await?;
        self.valid_access_token()
            .ok_or_else(|| BwError::Protocol("refreshed token already expired".into()))
    }

    async fn refresh(&self) -> Result<()> {
        let refresh = self
            .refresh_token()
            .ok_or_else(|| BwError::LoggedOut("no session".into()))?;
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", CLIENT_ID),
            ("refresh_token", refresh.as_str()),
        ];
        let response = self
            .http
            .post(endpoint(&self.env.identity, "/connect/token"))
            .form(&form)
            .send()
            .await
            .map_err(|e| self.net(&e))?;
        let status = response.status();
        let body = json::parse_body(&response.bytes().await.map_err(|e| self.net(&e))?)
            .unwrap_or(Value::Null);
        if !status.is_success() {
            // invalid_grant: the refresh token was revoked or expired.
            if status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED {
                return Err(BwError::LoggedOut(
                    error_message(&body).unwrap_or_else(|| "the session expired".into()),
                ));
            }
            return Err(status_error(status, &body));
        }
        self.set_grant(&parse_grant(body)?);
        Ok(())
    }

    /// An unauthenticated request; returns the normalized body. Used for prelogin, the token
    /// endpoint and other pre-login calls. Error statuses are returned, not mapped, so callers can
    /// inspect bodies (two-step login, new device).
    pub(crate) async fn anonymous(
        &self,
        builder: impl FnOnce(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<(StatusCode, Value)> {
        let response = builder(&self.http).send().await.map_err(|e| self.net(&e))?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(|e| self.net(&e))?;
        let body = json::parse_body(&bytes).unwrap_or(Value::Null);
        Ok((status, body))
    }

    /// An authenticated JSON request against the API service. `path` starts with '/'.
    pub async fn api(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = endpoint(&self.env.api, path);
        self.authorized(method, &url, body).await
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        self.api(Method::GET, path, None).await
    }

    /// An authenticated JSON request to another of the server's services (events).
    pub async fn request_url(
        &self,
        method: Method,
        url: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        self.authorized(method, url, body).await
    }

    async fn authorized(&self, method: Method, url: &str, body: Option<&Value>) -> Result<Value> {
        let mut retried = false;
        loop {
            let token = self.access_token().await?;
            let mut req = self
                .http
                .request(method.clone(), url)
                .bearer_auth(token.as_str());
            if let Some(b) = body {
                req = req.json(b);
            } else if method != Method::GET && method != Method::DELETE {
                // Some endpoints reject bodiless PUT/POST without a content type.
                req = req.json(&Value::Object(serde_json::Map::new()));
            }
            let response = req.send().await.map_err(|e| self.net(&e))?;
            let status = response.status();
            let bytes = response.bytes().await.map_err(|e| self.net(&e))?;
            let parsed = json::parse_body(&bytes);
            if status == StatusCode::UNAUTHORIZED && !retried {
                // The access token was revoked early; refresh once and retry.
                retried = true;
                let _guard = self.refreshing.lock().await;
                self.refresh().await?;
                continue;
            }
            if !status.is_success() {
                return Err(status_error(status, &parsed.unwrap_or(Value::Null)));
            }
            return parsed;
        }
    }

    /// Authenticated multipart upload (direct attachment upload to the API).
    pub async fn upload_multipart(&self, path: &str, file_name: &str, data: Vec<u8>) -> Result<()> {
        let token = self.access_token().await?;
        let part = reqwest::multipart::Part::bytes(data)
            .file_name(file_name.to_owned())
            .mime_str("application/octet-stream")
            .map_err(|e| self.net(&e))?;
        let form = reqwest::multipart::Form::new().part("data", part);
        let response = self
            .files
            .post(endpoint(&self.env.api, path))
            .headers(headers(&self.device)?)
            .bearer_auth(token.as_str())
            .multipart(form)
            .send()
            .await
            .map_err(|e| self.net(&e))?;
        let status = response.status();
        if !status.is_success() {
            let body = json::parse_body(&response.bytes().await.map_err(|e| self.net(&e))?)
                .unwrap_or(Value::Null);
            return Err(status_error(status, &body));
        }
        Ok(())
    }

    /// Uploads to an Azure Blob Storage SAS URL (Bitwarden cloud attachments).
    pub async fn upload_azure(&self, url: &str, data: Vec<u8>) -> Result<()> {
        let response = self
            .files
            .put(url)
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-version", "2020-04-08")
            .body(data)
            .send()
            .await
            .map_err(|e| self.net(&e))?;
        if !response.status().is_success() {
            return Err(BwError::Network(format!(
                "file upload failed ({})",
                response.status().as_u16()
            )));
        }
        Ok(())
    }

    /// Downloads a file that its URL alone grants access to (a Send file's signed link). Never
    /// sends the session's token; relative URLs are on the API service.
    pub async fn download_public(&self, url: &str) -> Result<Vec<u8>> {
        let absolute = crate::send::absolute(&self.env.api, url);
        let parsed =
            url::Url::parse(&absolute).map_err(|_| BwError::Protocol("bad file URL".into()))?;
        let same_server = parsed.host_str() == self.env.api.host_str();
        if parsed.scheme() != "https" && !same_server {
            return Err(BwError::Protocol("refusing a non-https file URL".into()));
        }
        let response = self
            .files
            .get(parsed)
            .send()
            .await
            .map_err(|e| self.net(&e))?;
        if !response.status().is_success() {
            return Err(BwError::Network(format!(
                "download failed ({})",
                response.status().as_u16()
            )));
        }
        Ok(response.bytes().await.map_err(|e| self.net(&e))?.to_vec())
    }

    /// Downloads an attachment blob. Same-server URLs get the bearer token; storage URLs (signed)
    /// do not.
    pub async fn download(&self, url: &str) -> Result<Vec<u8>> {
        let parsed = url::Url::parse(url).map_err(|_| BwError::Protocol("bad file URL".into()))?;
        let same_server = parsed.host_str() == self.env.api.host_str();
        let mut req = self.files.get(url);
        if same_server {
            req = req.bearer_auth(self.access_token().await?.as_str());
        }
        if parsed.scheme() != "https" && !same_server {
            return Err(BwError::Protocol("refusing a non-https file URL".into()));
        }
        let response = req.send().await.map_err(|e| self.net(&e))?;
        if !response.status().is_success() {
            return Err(BwError::Network(format!(
                "download failed ({})",
                response.status().as_u16()
            )));
        }
        Ok(response.bytes().await.map_err(|e| self.net(&e))?.to_vec())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A refused connection says why, and never the URL (its query could hold a secret).
    #[tokio::test]
    async fn connect_error_names_the_cause_not_the_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let e = reqwest::Client::builder()
            .build()
            .unwrap()
            .get(format!("http://127.0.0.1:{port}/sync?code=secret"))
            .send()
            .await
            .expect_err("nothing listens there");
        let BwError::Network(what) = network(&e) else {
            panic!("not a network error");
        };
        assert!(what.starts_with("connection failed: "), "{what}");
        assert!(
            !what.contains("127.0.0.1") && !what.contains("secret"),
            "{what}"
        );
    }
}
