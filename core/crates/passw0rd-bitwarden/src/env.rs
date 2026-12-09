//! Bitwarden server environments.

use passw0rd_proto::v1::{BitwardenEnvironment, BitwardenRegion};
use url::Url;

use crate::{BwError, Result};

/// Validated service URLs of one Bitwarden server. Every URL has no trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    pub region: BitwardenRegion,
    pub base: Option<Url>,
    pub web_vault: Url,
    pub api: Url,
    pub identity: Url,
    pub icons: Url,
    pub notifications: Url,
    pub events: Url,
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Parses a server URL: https only (plain http for loopback hosts, for local test servers), no
/// credentials, query or fragment. A missing scheme means https.
pub fn parse_url(input: &str) -> Result<Url> {
    let text = input.trim();
    if text.is_empty() {
        return Err(BwError::Invalid("enter the server URL".into()));
    }
    let with_scheme = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    let mut url = Url::parse(&with_scheme)
        .map_err(|_| BwError::Invalid(format!("\"{text}\" is not a valid URL")))?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(&url) => {}
        "http" => {
            return Err(BwError::Invalid(
                "the server must use https:// (http:// is only allowed for localhost)".into(),
            ));
        }
        _ => {
            return Err(BwError::Invalid(
                "the server URL must start with https://".into(),
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(BwError::Invalid(
            "the server URL must not contain a user name or password".into(),
        ));
    }
    if url.host().is_none() {
        return Err(BwError::Invalid("the server URL has no host name".into()));
    }
    url.set_query(None);
    url.set_fragment(None);
    let trimmed = url.path().trim_end_matches('/').to_owned();
    url.set_path(&trimmed);
    Ok(url)
}

fn fixed(s: &str) -> Url {
    // Only called with the literal URLs below, which are valid.
    Url::parse(s).unwrap_or_else(|_| unreachable!("valid literal URL"))
}

impl Environment {
    #[must_use]
    pub fn us() -> Self {
        Self {
            region: BitwardenRegion::Us,
            base: None,
            web_vault: fixed("https://vault.bitwarden.com"),
            api: fixed("https://api.bitwarden.com"),
            identity: fixed("https://identity.bitwarden.com"),
            icons: fixed("https://icons.bitwarden.net"),
            notifications: fixed("https://notifications.bitwarden.com"),
            events: fixed("https://events.bitwarden.com"),
        }
    }

    #[must_use]
    pub fn eu() -> Self {
        Self {
            region: BitwardenRegion::Eu,
            base: None,
            web_vault: fixed("https://vault.bitwarden.eu"),
            api: fixed("https://api.bitwarden.eu"),
            identity: fixed("https://identity.bitwarden.eu"),
            icons: fixed("https://icons.bitwarden.eu"),
            notifications: fixed("https://notifications.bitwarden.eu"),
            events: fixed("https://events.bitwarden.eu"),
        }
    }

    /// A self-hosted server (Bitwarden or Vaultwarden) at `base`, services under `/api`,
    /// `/identity`, ... unless overridden.
    pub fn self_hosted(base: &str) -> Result<Self> {
        let base = parse_url(base)?;
        let sub = |path: &str| -> Result<Url> { parse_url(&endpoint(&base, path)) };
        Ok(Self {
            region: BitwardenRegion::SelfHosted,
            web_vault: base.clone(),
            api: sub("/api")?,
            identity: sub("/identity")?,
            icons: sub("/icons")?,
            notifications: sub("/notifications")?,
            events: sub("/events")?,
            base: Some(base),
        })
    }

    pub fn from_proto(p: &BitwardenEnvironment) -> Result<Self> {
        let region = BitwardenRegion::try_from(p.region).unwrap_or(BitwardenRegion::Us);
        let mut env = match region {
            BitwardenRegion::Us => return Ok(Self::us()),
            BitwardenRegion::Eu => return Ok(Self::eu()),
            BitwardenRegion::SelfHosted => {
                if p.base_url.trim().is_empty() {
                    // Every service given individually (no common base).
                    if p.api_url.trim().is_empty() || p.identity_url.trim().is_empty() {
                        return Err(BwError::Invalid("enter the server URL".into()));
                    }
                    let api = parse_url(&p.api_url)?;
                    Self {
                        region,
                        base: None,
                        web_vault: api.clone(),
                        icons: api.clone(),
                        notifications: api.clone(),
                        events: api.clone(),
                        identity: api.clone(),
                        api,
                    }
                } else {
                    Self::self_hosted(&p.base_url)?
                }
            }
        };
        let overrides = [
            (&p.web_vault_url, &mut env.web_vault),
            (&p.api_url, &mut env.api),
            (&p.identity_url, &mut env.identity),
            (&p.icons_url, &mut env.icons),
            (&p.notifications_url, &mut env.notifications),
            (&p.events_url, &mut env.events),
        ];
        for (value, slot) in overrides {
            if !value.trim().is_empty() {
                *slot = parse_url(value)?;
            }
        }
        Ok(env)
    }

    #[must_use]
    pub fn to_proto(&self) -> BitwardenEnvironment {
        let s = |u: &Url| u.as_str().trim_end_matches('/').to_owned();
        BitwardenEnvironment {
            region: self.region as i32,
            base_url: self.base.as_ref().map(s).unwrap_or_default(),
            web_vault_url: s(&self.web_vault),
            api_url: s(&self.api),
            identity_url: s(&self.identity),
            icons_url: s(&self.icons),
            notifications_url: s(&self.notifications),
            events_url: s(&self.events),
        }
    }

    /// Host name shown in the UI ("bitwarden.com", "vault.example.org").
    #[must_use]
    pub fn display_host(&self) -> String {
        match self.region {
            BitwardenRegion::Us => "bitwarden.com".into(),
            BitwardenRegion::Eu => "bitwarden.eu".into(),
            BitwardenRegion::SelfHosted => {
                let url = self.base.as_ref().unwrap_or(&self.web_vault);
                match url.port() {
                    Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
                    None => url.host_str().unwrap_or_default().to_owned(),
                }
            }
        }
    }
}

/// `base` + `path` (path starts with '/').
#[must_use]
pub fn endpoint(base: &Url, path: &str) -> String {
    format!("{}{path}", base.as_str().trim_end_matches('/'))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn url_rules() {
        assert_eq!(
            parse_url("vault.example.org/").unwrap().as_str(),
            "https://vault.example.org/"
        );
        assert!(parse_url("http://vault.example.org").is_err());
        assert!(parse_url("http://localhost:8080").is_ok());
        assert!(parse_url("http://127.0.0.1:8080").is_ok());
        assert!(parse_url("https://user:pw@example.org").is_err());
        assert!(parse_url("ftp://example.org").is_err());
        assert!(parse_url("").is_err());
        let u = parse_url("https://example.org/bw/?x=1#f").unwrap();
        assert_eq!(u.as_str(), "https://example.org/bw");
    }

    #[test]
    fn self_hosted_layout_and_overrides() {
        let root = Environment::self_hosted("http://localhost:8080").unwrap();
        assert_eq!(
            endpoint(&root.identity, "/connect/token"),
            "http://localhost:8080/identity/connect/token"
        );
        assert_eq!(
            endpoint(&root.api, "/sync"),
            "http://localhost:8080/api/sync"
        );
        let env = Environment::self_hosted("https://bw.example.org/sub/").unwrap();
        assert_eq!(
            endpoint(&env.api, "/sync"),
            "https://bw.example.org/sub/api/sync"
        );
        assert_eq!(
            endpoint(&env.identity, "/connect/token"),
            "https://bw.example.org/sub/identity/connect/token"
        );
        let p = BitwardenEnvironment {
            region: BitwardenRegion::SelfHosted as i32,
            base_url: "https://bw.example.org".into(),
            notifications_url: "https://push.example.org".into(),
            ..Default::default()
        };
        let env = Environment::from_proto(&p).unwrap();
        assert_eq!(env.notifications.as_str(), "https://push.example.org/");
        assert_eq!(env.display_host(), "bw.example.org");
        assert_eq!(Environment::from_proto(&env.to_proto()).unwrap(), env);
        assert_eq!(
            Environment::from_proto(&BitwardenEnvironment::default()).unwrap(),
            Environment::us()
        );
    }
}
