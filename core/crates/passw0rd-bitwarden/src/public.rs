//! Public services the health report and website icons use (only when the user turned them on):
//!
//! * Have I Been Pwned's password range API (k-anonymity: only the first five characters of
//!   the SHA-1 go out, with padding so the response size gives nothing away);
//! * 2fa.directory's list of sites that support TOTP;
//! * the Bitwarden server's data breach report for an e-mail address (premium);
//! * website icons from the Bitwarden icons service.

use std::time::Duration;

use reqwest::Method;
use serde_json::Value;

use crate::api::{Api, network, user_agent};
use crate::{BwError, Result};

const PWNED_RANGE: &str = "https://api.pwnedpasswords.com/range/";
const TWO_FACTOR_DIRECTORY: &str = "https://api.2fa.directory/v3/totp.json";
/// Icons larger than this are not icons.
const ICON_MAX: usize = 256 * 1024;

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(user_agent())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(3))
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .build()
        .map_err(|e| network(&e))
}

async fn get_text(client: &reqwest::Client, url: &str, padding: bool) -> Result<String> {
    let mut req = client.get(url);
    if padding {
        req = req.header("Add-Padding", "true");
    }
    let resp = req.send().await.map_err(|e| network(&e))?;
    if !resp.status().is_success() {
        return Err(BwError::Invalid(format!(
            "the service answered {}",
            resp.status().as_u16()
        )));
    }
    resp.text().await.map_err(|e| network(&e))
}

/// Range counts for SHA-1 prefixes (5 hex characters each). Returns (prefix, body).
pub async fn pwned_ranges(prefixes: &[String]) -> Result<Vec<(String, String)>> {
    let client = client()?;
    let mut out = Vec::with_capacity(prefixes.len());
    for p in prefixes {
        if p.len() != 5 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let body = get_text(&client, &format!("{PWNED_RANGE}{p}"), true).await?;
        out.push((p.clone(), body));
    }
    Ok(out)
}

/// 2fa.directory's TOTP list.
pub async fn two_factor_directory() -> Result<Value> {
    let body = get_text(&client()?, TWO_FACTOR_DIRECTORY, false).await?;
    serde_json::from_str(&body)
        .map_err(|_| BwError::Invalid("unexpected 2fa.directory list".into()))
}

/// Breaches an e-mail address appears in (Bitwarden premium). An empty list when none.
pub async fn breaches(api: &Api, username: &str) -> Result<Vec<Value>> {
    let encoded: String = username
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    match api
        .api(
            Method::GET,
            &format!("/hibp/breach?username={encoded}"),
            None,
        )
        .await
    {
        Ok(Value::Array(a)) => Ok(a),
        Ok(_) | Err(BwError::NotFound) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// SHA-256 of the grey globe Vaultwarden's icons service sends, with status 200, when it found no
/// icon for a site (both versions of its `fallback-icon.png`). It is no site's icon: items keep
/// their type glyph, as when Bitwarden's service answers 404.
const NO_ICON_PLACEHOLDERS: [&str; 2] = [
    "01d7ddb3c3c46ca24f7d911abd32849aa19627c8be515273bdfb98100460aacb",
    "db3cef1105d46fb2b391c6b3165e0b57243adbcd2c7daafeb7703ce39c9755b5",
];

fn is_placeholder(bytes: &[u8]) -> bool {
    let hash: String = passw0rd_crypto::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    NO_ICON_PLACEHOLDERS.contains(&hash.as_str())
}

/// A website's icon (PNG or ICO bytes) from an icons service (`base` like
/// "https://icons.bitwarden.net"). `None` when the service has none.
pub async fn icon(base: &str, domain: &str) -> Result<Option<Vec<u8>>> {
    if domain.is_empty()
        || domain.len() > 253
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Ok(None);
    }
    let url = format!("{}/{domain}/icon.png", base.trim_end_matches('/'));
    let resp = client()?.get(&url).send().await.map_err(|e| network(&e))?;
    if !resp.status().is_success() {
        return Ok(None);
    }
    let bytes = resp.bytes().await.map_err(|e| network(&e))?;
    if bytes.is_empty() || bytes.len() > ICON_MAX || is_placeholder(&bytes) {
        return Ok(None);
    }
    Ok(Some(bytes.to_vec()))
}
