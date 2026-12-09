//! Which saved login URIs match a page, with Bitwarden's rules so items behave as in its apps:
//!
//! * **Domain** (the default): the registrable domain (public suffix list, private suffixes
//!   included, so `alice.github.io` is its own site) of the saved URI is the page's, or in an
//!   equivalent-domain set with it. `localhost` and IP addresses compare as they are.
//! * **Host**: host and port are equal.
//! * **Starts with** / **Exact**: plain text comparison with the page URL.
//! * **Regular expression**: case-insensitive, against the whole page URL (Rust's regex
//!   syntax: linear time, no look-around; an invalid or too large expression matches nothing).
//! * **Never**.
//!
//! URIs without a scheme (`example.com/login`) are read as `http://`. Only http(s) URIs have a
//! domain or host for Domain and Host matching.

use std::collections::BTreeSet;

use passw0rd_proto::v1::UriMatch;

/// How one saved URI is compared (Bitwarden's `UriMatchStrategy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    #[default]
    Domain,
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
}

impl Strategy {
    /// A saved URI's strategy; `URI_MATCH_DEFAULT` takes `default`.
    #[must_use]
    pub fn of(saved: UriMatch, default: Self) -> Self {
        match saved {
            UriMatch::Default => default,
            UriMatch::Domain => Self::Domain,
            UriMatch::Host => Self::Host,
            UriMatch::StartsWith => Self::StartsWith,
            UriMatch::Exact => Self::Exact,
            UriMatch::Regex => Self::Regex,
            UriMatch::Never => Self::Never,
        }
    }

    /// From a settings value (`UriMatch` numbering); unknown and "default" are Domain.
    #[must_use]
    pub fn from_setting(value: i32) -> Self {
        Self::of(UriMatch::try_from(value).unwrap_or_default(), Self::Domain)
    }
}

/// Domains that are distinct sites even though they share a registrable domain.
const DOMAIN_EXCLUSIONS: &[(&str, &[&str])] = &[("google.com", &["script.google.com"])];

/// Limit on compiled regular expressions (saved URIs are short; this stops pathological ones).
const REGEX_SIZE_LIMIT: usize = 256 * 1024;

fn parse(uri: &str) -> Option<url::Url> {
    let uri = uri.trim();
    if uri.is_empty() || uri.starts_with("data:") {
        return None;
    }
    let text = if !uri.contains("://") && uri.contains('.') {
        format!("http://{uri}")
    } else {
        uri.to_owned()
    };
    url::Url::parse(&text).ok()
}

fn is_http(u: &url::Url) -> bool {
    matches!(u.scheme(), "http" | "https")
}

/// The site a URI belongs to: its registrable domain, or the host itself for `localhost` and IP
/// addresses. `None` for non-web URIs and hosts that are a public suffix.
#[must_use]
pub fn domain_of(uri: &str) -> Option<String> {
    let u = parse(uri).filter(is_http)?;
    match u.host()? {
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(format!("[{ip}]")),
        url::Host::Domain(host) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host == "localhost" {
                return Some(host);
            }
            psl::domain_str(&host).map(str::to_owned)
        }
    }
}

/// `host[:port]` of a URI (the port only when it is not the scheme's default).
#[must_use]
pub fn host_of(uri: &str) -> Option<String> {
    let u = parse(uri)?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some(match u.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Sets of domains that are the same site (Bitwarden's equivalent domains: built-in global sets
/// the account did not exclude, plus the user's own).
#[derive(Debug, Clone, Default)]
pub struct Equivalents {
    sets: Vec<BTreeSet<String>>,
}

impl Equivalents {
    #[must_use]
    pub fn new<I, S, D>(sets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: IntoIterator<Item = D>,
        D: AsRef<str>,
    {
        let sets = sets
            .into_iter()
            .map(|s| {
                s.into_iter()
                    .map(|d| d.as_ref().trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect::<BTreeSet<_>>()
            })
            .filter(|s| s.len() > 1)
            .collect();
        Self { sets }
    }

    /// The page's own domain and every domain equivalent to it.
    #[must_use]
    pub fn for_page(&self, page_url: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(domain) = domain_of(page_url) {
            for set in self.sets.iter().filter(|s| s.contains(&domain)) {
                out.extend(set.iter().cloned());
            }
            out.insert(domain);
        }
        out
    }
}

/// A page to match items against, with its equivalent domains worked out once.
#[derive(Debug, Clone)]
pub struct Page {
    url: String,
    host: Option<String>,
    domains: BTreeSet<String>,
}

impl Page {
    #[must_use]
    pub fn new(url: &str, equivalents: &Equivalents) -> Self {
        Self {
            url: url.trim().to_owned(),
            host: host_of(url),
            domains: equivalents.for_page(url),
        }
    }

    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Whether the saved URI matches this page.
    #[must_use]
    pub fn matches(&self, saved: &str, strategy: Strategy) -> bool {
        let saved = saved.trim();
        if saved.is_empty() || self.url.is_empty() {
            return false;
        }
        match strategy {
            Strategy::Domain => {
                let Some(domain) = domain_of(saved) else {
                    return false;
                };
                if !self.domains.contains(&domain) {
                    return false;
                }
                DOMAIN_EXCLUSIONS
                    .iter()
                    .find(|(d, _)| *d == domain)
                    .is_none_or(|(_, hosts)| {
                        self.host.as_deref().is_none_or(|h| !hosts.contains(&h))
                    })
            }
            Strategy::Host => self.host.is_some() && self.host == host_of(saved),
            Strategy::StartsWith => self.url.starts_with(saved),
            Strategy::Exact => self.url == saved,
            Strategy::Regex => regex::RegexBuilder::new(saved)
                .case_insensitive(true)
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .is_ok_and(|re| re.is_match(&self.url)),
            Strategy::Never => false,
        }
    }

    /// Whether any of a login's URIs matches (`default` for URIs without their own strategy).
    #[must_use]
    pub fn matches_login(&self, uris: &[passw0rd_proto::v1::LoginUri], default: Strategy) -> bool {
        uris.iter()
            .any(|u| self.matches(&u.uri, Strategy::of(u.r#match(), default)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(url: &str) -> Page {
        Page::new(url, &Equivalents::default())
    }

    #[test]
    fn domains() {
        assert_eq!(
            domain_of("https://www.example.co.uk/login").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            domain_of("accounts.google.com").as_deref(),
            Some("google.com")
        );
        assert_eq!(
            domain_of("https://alice.github.io/x").as_deref(),
            Some("alice.github.io")
        );
        assert_eq!(
            domain_of("http://localhost:8080").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            domain_of("https://192.168.1.10/").as_deref(),
            Some("192.168.1.10")
        );
        assert_eq!(domain_of("https://[::1]:8443/").as_deref(), Some("[::1]"));
        assert_eq!(domain_of("androidapp://com.example.app"), None);
        assert_eq!(domain_of("https://co.uk/"), None);
        assert_eq!(domain_of(""), None);
        assert_eq!(domain_of("data:text/html,hi"), None);
        assert_eq!(
            host_of("https://Example.com:8443/a").as_deref(),
            Some("example.com:8443")
        );
        assert_eq!(
            host_of("https://example.com:443/a").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn domain_strategy() {
        let p = page("https://login.example.com/signin?next=/");
        assert!(p.matches("example.com", Strategy::Domain));
        assert!(p.matches("https://www.example.com", Strategy::Domain));
        assert!(!p.matches("https://example.org", Strategy::Domain));
        assert!(!p.matches("https://examplecom.evil.net", Strategy::Domain));
        // A phishing look-alike under another registrable domain.
        assert!(!page("https://example.com.evil.net/").matches("example.com", Strategy::Domain));
        // Private suffixes separate sites.
        assert!(
            !page("https://mallory.github.io/")
                .matches("https://alice.github.io", Strategy::Domain)
        );
        // script.google.com is not google.com.
        assert!(page("https://accounts.google.com/").matches("google.com", Strategy::Domain));
        assert!(!page("https://script.google.com/").matches("google.com", Strategy::Domain));
    }

    #[test]
    fn equivalent_domains() {
        let eq = Equivalents::new([vec!["example.com", "example.net"], vec!["solo.com"]]);
        let p = Page::new("https://www.example.net/", &eq);
        assert!(p.matches("example.com", Strategy::Domain));
        assert!(p.matches("example.net", Strategy::Domain));
        assert!(!p.matches("solo.com", Strategy::Domain));
        // Host matching ignores equivalents.
        assert!(!p.matches("https://www.example.com", Strategy::Host));
    }

    #[test]
    fn other_strategies() {
        let p = page("https://app.example.com:8443/login?x=1");
        assert!(p.matches("app.example.com:8443", Strategy::Host));
        assert!(!p.matches("app.example.com", Strategy::Host));
        assert!(!p.matches("other.example.com:8443", Strategy::Host));
        assert!(p.matches("https://app.example.com:8443/log", Strategy::StartsWith));
        assert!(!p.matches("https://app.example.com/", Strategy::StartsWith));
        assert!(p.matches("https://app.example.com:8443/login?x=1", Strategy::Exact));
        assert!(!p.matches("https://app.example.com:8443/login", Strategy::Exact));
        assert!(p.matches(r"^https://APP\.example\.com", Strategy::Regex));
        assert!(!p.matches(r"^https://evil", Strategy::Regex));
        assert!(!p.matches("(unclosed", Strategy::Regex));
        assert!(!p.matches("(?=look-ahead)", Strategy::Regex));
        assert!(!p.matches("example.com", Strategy::Never));
        assert!(!p.matches("", Strategy::Domain));
    }

    #[test]
    fn login_uris_and_defaults() {
        use passw0rd_proto::v1::LoginUri;
        let uris = vec![
            LoginUri {
                uri: "https://example.com".into(),
                r#match: UriMatch::Never as i32,
            },
            LoginUri {
                uri: "https://app.example.com/".into(),
                r#match: UriMatch::Default as i32,
            },
        ];
        let p = page("https://app.example.com/login");
        assert!(p.matches_login(&uris, Strategy::Domain));
        assert!(p.matches_login(&uris, Strategy::Host));
        assert!(!p.matches_login(&uris, Strategy::Exact));
        assert!(!page("https://example.org/").matches_login(&uris, Strategy::Domain));
        assert_eq!(Strategy::from_setting(2), Strategy::Host);
        assert_eq!(Strategy::from_setting(99), Strategy::Domain);
    }
}
