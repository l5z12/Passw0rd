//! Duo two-step login (Duo Universal Prompt).
//!
//! The server hands out a Duo URL, which the client opens in the browser. Once the user approves,
//! Duo sends the browser to the web vault's connector page, which opens
//! `bitwarden://duo-callback?code=…&state=…` for desktop clients. The app registered for that
//! link type receives it, and the server wants `code|state` back.

use url::Url;

use crate::{BwError, Result};

/// The link type the connector page opens for desktop clients.
pub const CALLBACK_SCHEME: &str = "bitwarden";
pub const CALLBACK_HOST: &str = "duo-callback";

/// The token the server expects (`code|state`), from any of:
/// * the callback link (`bitwarden://duo-callback?code=…&state=…`);
/// * the connector page's address from the browser (same query);
/// * `code|state` itself.
pub fn token(input: &str) -> Result<String> {
    let input = input.trim();
    let parts = match Url::parse(input) {
        Ok(url) if url.query().is_some() => from_query(&url),
        _ => input
            .split_once('|')
            .map(|(c, s)| (c.to_owned(), s.to_owned())),
    };
    match parts {
        Some((code, state)) if valid(&code) && valid(&state) => Ok(format!("{code}|{state}")),
        _ => Err(BwError::Invalid(
            "that is not a Duo result: after approving in Duo, copy the address of the browser's last page"
                .into(),
        )),
    }
}

/// `code` and `state` from a query; `None` if either is missing or repeated.
fn from_query(url: &Url) -> Option<(String, String)> {
    let (mut code, mut state) = (None, None);
    for (key, value) in url.query_pairs() {
        let slot = match &*key {
            "code" => &mut code,
            "state" => &mut state,
            _ => continue,
        };
        if slot.replace(value.into_owned()).is_some() {
            return None;
        }
    }
    code.zip(state)
}

/// Duo codes and states are short printable tokens; anything else is not a Duo result.
fn valid(part: &str) -> bool {
    (1..=2048).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_graphic() && b != b'|')
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn callback_link() {
        assert_eq!(
            token("bitwarden://duo-callback?code=abc123&state=st%2Fate").unwrap(),
            "abc123|st/ate"
        );
        assert_eq!(
            token("  bitwarden://duo-callback?state=s&code=c\n").unwrap(),
            "c|s"
        );
    }

    #[test]
    fn connector_page_address() {
        assert_eq!(
            token("https://vault.bitwarden.com/duo-redirect-connector.html?client=desktop&code=c1&state=s1")
                .unwrap(),
            "c1|s1"
        );
    }

    #[test]
    fn code_and_state() {
        assert_eq!(token("c1|s1").unwrap(), "c1|s1");
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "",
            "123456",
            "bitwarden://duo-callback",
            "bitwarden://duo-callback?code=c",
            "bitwarden://duo-callback?state=s",
            "bitwarden://duo-callback?code=&state=s",
            "bitwarden://duo-callback?code=a&code=b&state=s",
            "bitwarden://duo-callback?code=a%7Cb&state=s",
            "bitwarden://duo-callback?code=a%20b&state=s",
            "c|",
            "|s",
            "c|s|t",
        ] {
            assert!(token(bad).is_err(), "{bad:?}");
        }
        let long = format!("bitwarden://duo-callback?code={}&state=s", "a".repeat(2049));
        assert!(token(&long).is_err());
    }
}
