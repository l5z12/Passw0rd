//! Password health: weak (zxcvbn score 0-2, as Bitwarden counts it), reused, old, unsecured
//! (`http://`) websites, exposed in data breaches (Have I Been Pwned range counts, fetched by the
//! caller), and sites that support two-step login while the item has no TOTP (2fa.directory
//! list, fetched by the caller). Everything is computed in memory; nothing is stored.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use passw0rd_crypto::sha1;
use passw0rd_proto::v1::Item;
use passw0rd_proto::v1::item::Data;
use zeroize::Zeroizing;

/// A password older than this is "old".
pub const OLD_AFTER_MS: i64 = 365 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    /// zxcvbn score 0, 1 or 2.
    Weak(u8),
    /// The same password is used by this many items (including this one).
    Reused(u32),
    /// Seen this many times in breaches.
    Exposed(u64),
    /// Days since the password changed.
    Old(u32),
    /// A website address that starts with `http://`.
    InsecureUri(String),
    /// The site supports two-step login (by its domain).
    MissingTwoFactor(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub item_id: String,
    pub issues: Vec<Issue>,
}

fn login_of(item: &Item) -> Option<&passw0rd_proto::v1::Login> {
    match &item.data {
        Some(Data::Login(l)) if item.deleted_date == 0 => Some(l),
        _ => None,
    }
}

/// "example.com" for "https://www.example.com:443/path".
#[must_use]
pub fn domain_of(uri: &str) -> String {
    let s = uri.trim();
    let s = s.split_once("://").map_or(s, |(_, r)| r);
    let host = s.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next().unwrap_or("");
    host.trim_start_matches("www.").to_lowercase()
}

/// zxcvbn score with the item's own words (user name, title, site) as known inputs.
#[must_use]
pub fn strength(password: &str, inputs: &[&str]) -> u8 {
    if password.is_empty() {
        return 0;
    }
    // zxcvbn's cost grows with length; past 100 characters the score is 4 regardless.
    if password.chars().count() > 100 {
        return 4;
    }
    u8::from(zxcvbn::zxcvbn(password, inputs).score())
}

/// The local checks (weak, reused, old, insecure URIs). `now_ms` decides "old".
#[must_use]
pub fn analyze(items: &[Item], now_ms: i64) -> Vec<Finding> {
    analyze_with_progress(items, now_ms, |_, _| {})
}

fn analyze_login(
    item: &Item,
    l: &passw0rd_proto::v1::Login,
    by_password: &HashMap<[u8; 20], u32>,
    now_ms: i64,
) -> Option<Finding> {
    let mut issues = Vec::new();
    if !l.password.is_empty() {
        let domains: Vec<String> = l.uris.iter().map(|u| domain_of(&u.uri)).collect();
        let mut inputs: Vec<&str> = vec![l.username.as_str(), item.name.as_str()];
        inputs.extend(domains.iter().map(String::as_str));
        let score = strength(&l.password, &inputs);
        if score <= 2 {
            issues.push(Issue::Weak(score));
        }
        let count = by_password
            .get(&sha1(l.password.as_bytes()))
            .copied()
            .unwrap_or(0);
        if count > 1 {
            issues.push(Issue::Reused(count));
        }
        let changed = if l.password_revision_date > 0 {
            l.password_revision_date
        } else {
            item.creation_date
        };
        if changed > 0 && now_ms - changed > OLD_AFTER_MS {
            let days = (now_ms - changed) / (24 * 60 * 60 * 1000);
            issues.push(Issue::Old(u32::try_from(days).unwrap_or(u32::MAX)));
        }
    }
    if let Some(u) = l
        .uris
        .iter()
        .find(|u| u.uri.trim().to_lowercase().starts_with("http://"))
    {
        issues.push(Issue::InsecureUri(u.uri.clone()));
    }
    if issues.is_empty() {
        None
    } else {
        Some(Finding {
            item_id: item.id.clone(),
            issues,
        })
    }
}

/// Like [`analyze`], reporting `(completed, total)` logins as they are checked.
#[must_use]
pub fn analyze_with_progress(
    items: &[Item],
    now_ms: i64,
    mut on_progress: impl FnMut(usize, usize),
) -> Vec<Finding> {
    let mut by_password: HashMap<[u8; 20], u32> = HashMap::new();
    let mut logins: Vec<(&Item, &passw0rd_proto::v1::Login)> = Vec::new();
    for item in items {
        if let Some(l) = login_of(item) {
            logins.push((item, l));
            if !l.password.is_empty() {
                *by_password.entry(sha1(l.password.as_bytes())).or_default() += 1;
            }
        }
    }
    let total = logins.len();
    on_progress(0, total);
    if total == 0 {
        return Vec::new();
    }

    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(total);
    if workers <= 1 || total < 8 {
        let mut out = Vec::new();
        for (i, (item, l)) in logins.into_iter().enumerate() {
            if let Some(f) = analyze_login(item, l, &by_password, now_ms) {
                out.push(f);
            }
            on_progress(i + 1, total);
        }
        return out;
    }

    let next = AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Option<Finding>)>();
    let mut indexed = Vec::new();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let tx = tx.clone();
            let logins = &logins;
            let by_password = &by_password;
            let next = &next;
            scope.spawn(move || {
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(item, l)) = logins.get(idx) else {
                        break;
                    };
                    let finding = analyze_login(item, l, by_password, now_ms);
                    if tx.send((idx, finding)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut done = 0usize;
        for (idx, finding) in rx {
            if let Some(f) = finding {
                indexed.push((idx, f));
            }
            done += 1;
            on_progress(done, total);
        }
    });
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, f)| f).collect()
}

/// The SHA-1 of every distinct login password, upper-case hex (Have I Been Pwned's form),
/// with the ids of the items using it.
#[must_use]
pub fn password_hashes(items: &[Item]) -> Vec<(Zeroizing<String>, Vec<String>)> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for item in items {
        if let Some(l) = login_of(item)
            && !l.password.is_empty()
        {
            let hex: String = sha1(l.password.as_bytes())
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            map.entry(hex).or_default().push(item.id.clone());
        }
    }
    map.into_iter()
        .map(|(h, ids)| (Zeroizing::new(h), ids))
        .collect()
}

/// The count for `suffix` in a Have I Been Pwned range response (`SUFFIX:COUNT` lines; padding
/// lines have count 0).
#[must_use]
pub fn range_count(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|l| l.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, c)| c.trim().parse().ok())
        .unwrap_or(0)
}

/// Domains of 2fa.directory's TOTP list (`api.2fa.directory/v3/totp.json`: an array of
/// `[name, {"domain": ..., "additional-domains": [...], ...}]`).
#[must_use]
pub fn two_factor_domains(json: &serde_json::Value) -> HashSet<String> {
    let mut out = HashSet::new();
    for entry in json.as_array().into_iter().flatten() {
        let Some(site) = entry.get(1) else { continue };
        if let Some(d) = site.get("domain").and_then(serde_json::Value::as_str) {
            out.insert(d.to_lowercase());
        }
        for d in site
            .get("additional-domains")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
        {
            out.insert(d.to_lowercase());
        }
    }
    out
}

/// Logins on sites that support two-step login (by registrable domain or a parent of it) that
/// have no TOTP. Returns (item id, domain).
#[must_use]
pub fn missing_two_factor(items: &[Item], domains: &HashSet<String>) -> Vec<(String, String)> {
    missing_two_factor_with_progress(items, domains, |_, _| {})
}

/// Like [`missing_two_factor`], reporting `(completed, total)` logins as they are checked.
#[must_use]
pub fn missing_two_factor_with_progress(
    items: &[Item],
    domains: &HashSet<String>,
    mut on_progress: impl FnMut(usize, usize),
) -> Vec<(String, String)> {
    let total = items.iter().filter(|i| login_of(i).is_some()).count();
    on_progress(0, total);
    let mut out = Vec::new();
    let mut done = 0usize;
    for item in items {
        let Some(l) = login_of(item) else { continue };
        if l.totp.is_empty() {
            let hit = l.uris.iter().find_map(|u| {
                let host = domain_of(&u.uri);
                let mut d = host.as_str();
                loop {
                    if domains.contains(d) {
                        return Some(d.to_owned());
                    }
                    match d.split_once('.') {
                        Some((_, rest)) if rest.contains('.') => d = rest,
                        _ => return None,
                    }
                }
            });
            if let Some(d) = hit {
                out.push((item.id.clone(), d));
            }
        }
        done += 1;
        on_progress(done, total);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use passw0rd_proto::v1::{Login, LoginUri};

    use super::*;

    fn login(id: &str, password: &str, url: &str, changed: i64) -> Item {
        Item {
            id: id.into(),
            name: id.into(),
            data: Some(Data::Login(Login {
                username: "alice".into(),
                password: password.into(),
                password_revision_date: changed,
                uris: vec![LoginUri {
                    uri: url.into(),
                    r#match: 0,
                }],
                ..Login::default()
            })),
            ..Item::default()
        }
    }

    #[test]
    fn weak_reused_old_and_insecure() {
        let now = 1_800_000_000_000;
        let items = vec![
            login("a", "password1", "http://a.example", now),
            login("b", "password1", "https://b.example", now),
            login(
                "c",
                "correct-Horse-battery-staple-42!",
                "https://c.example",
                now - OLD_AFTER_MS - 86_400_000,
            ),
        ];
        let f = analyze(&items, now);
        let a = &f.iter().find(|x| x.item_id == "a").unwrap().issues;
        assert!(a.iter().any(|i| matches!(i, Issue::Weak(_))));
        assert!(a.contains(&Issue::Reused(2)));
        assert!(a.iter().any(|i| matches!(i, Issue::InsecureUri(_))));
        let c = &f.iter().find(|x| x.item_id == "c").unwrap().issues;
        assert_eq!(c, &vec![Issue::Old(366)]);
    }

    #[test]
    fn hibp_and_two_factor_helpers() {
        let items = vec![login("a", "password", "https://login.github.com", 0)];
        let hashes = password_hashes(&items);
        assert_eq!(&hashes[0].0[..5], "5BAA6");
        let body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n0000000000000000000000000000000000A:0\r\n";
        assert_eq!(range_count(body, &hashes[0].0[5..]), 3_861_493);
        let list: serde_json::Value = serde_json::from_str(
            r#"[["GitHub",{"domain":"github.com","tfa":["totp"]}],["X",{"domain":"x.com","additional-domains":["twitter.com"]}]]"#,
        )
        .unwrap();
        let domains = two_factor_domains(&list);
        assert!(domains.contains("twitter.com"));
        assert_eq!(
            missing_two_factor(&items, &domains),
            vec![("a".into(), "github.com".into())]
        );
    }

    #[test]
    fn progress_callbacks_report_login_counts() {
        let now = 1_800_000_000_000;
        let mut deleted = login("del", "password", "https://del.example", now);
        deleted.deleted_date = now;
        let items = vec![
            login("a", "password1", "https://a.example", now),
            deleted,
            Item {
                id: "note".into(),
                name: "Note".into(),
                ..Item::default()
            },
            login(
                "b",
                "correct-Horse-battery-staple-42!",
                "https://github.com",
                now,
            ),
        ];

        let mut analyze_steps = Vec::new();
        let _ = analyze_with_progress(&items, now, |done, total| {
            analyze_steps.push((done, total));
        });
        assert_eq!(analyze_steps, vec![(0, 2), (1, 2), (2, 2)]);

        let domains: HashSet<String> = ["github.com".into()].into_iter().collect();
        let mut two_factor_steps = Vec::new();
        let missing = missing_two_factor_with_progress(&items, &domains, |done, total| {
            two_factor_steps.push((done, total));
        });
        assert_eq!(missing, vec![("b".into(), "github.com".into())]);
        assert_eq!(two_factor_steps, vec![(0, 2), (1, 2), (2, 2)]);
    }

    #[test]
    fn parallel_analyze_preserves_order_and_progress() {
        let now = 1_800_000_000_000;
        let items: Vec<Item> = (0..16)
            .map(|i| {
                let pw = if i % 2 == 0 {
                    "password1"
                } else {
                    "correct-Horse-battery-staple-42!"
                };
                login(&format!("item-{i:02}"), pw, "https://example.com", now)
            })
            .collect();
        let mut steps = Vec::new();
        let findings = analyze_with_progress(&items, now, |done, total| {
            steps.push((done, total));
        });
        assert_eq!(steps.len(), 17);
        assert_eq!(steps.first(), Some(&(0, 16)));
        assert_eq!(steps.last(), Some(&(16, 16)));
        let ids: Vec<&str> = findings.iter().map(|f| f.item_id.as_str()).collect();
        assert_eq!(
            ids,
            (0..16).map(|i| format!("item-{i:02}")).collect::<Vec<_>>()
        );
    }
}
