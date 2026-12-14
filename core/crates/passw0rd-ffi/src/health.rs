//! The vault health report and the Bitwarden breach report.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use passw0rd_bitwarden::public;
use passw0rd_kdbx::placeholders::has_reference;
use passw0rd_proto::v1::event;
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    Breach, BreachReport, BreachReportRequest, Event, HealthCheckStage, HealthEntry, HealthIssue,
    HealthIssueKind, HealthProgressEvent, HealthReport, HealthReportRequest, Item,
};
use passw0rd_tools::health::{self, Issue};
use passw0rd_vault::{document, now_ms};

use crate::bw;
use crate::core::State;
use crate::dispatch::{Failure, invalid};

fn block<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(f)
}

fn items_of(state: &State, vault_id: &str) -> Result<Vec<Item>, Failure> {
    // Bound first, so the registry lock isn't held while the account's lock is taken.
    let account = state.vaults().account(vault_id);
    if let Some(account) = account {
        return bw::with_doc(&account, |d| Ok(d.items.clone()));
    }
    let v = state.vaults();
    let file = v.get(vault_id)?;
    let items = &file.doc()?.items;
    let Some(p) = file.placeholders() else {
        return Ok(items.clone());
    };
    // KeePass databases: checked as resolved. A password that is another entry's (a field
    // reference) is checked there, not counted again as reused here (as in KeePassXC).
    Ok(items
        .iter()
        .map(|i| {
            let mut out = p.item(i).unwrap_or_else(|| i.clone());
            if let (Some(Data::Login(stored)), Some(Data::Login(shown))) = (&i.data, &mut out.data)
                && has_reference(&stored.password)
            {
                shown.password.clear();
            }
            out
        })
        .collect())
}

fn issue(kind: HealthIssueKind, value: u64, detail: &str) -> HealthIssue {
    HealthIssue {
        kind: kind as i32,
        value,
        detail: detail.to_owned(),
    }
}

const PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(50);
const TWO_FACTOR_CACHE_TTL: Duration = Duration::from_secs(60 * 60);

struct CachedTwoFactor {
    fetched_at: Instant,
    domains: Arc<HashSet<String>>,
}

/// In-memory only (cleared on process exit, never stored on disk).
static TWO_FACTOR_CACHE: Mutex<Option<CachedTwoFactor>> = Mutex::new(None);

fn cached_two_factor_domains() -> Option<Arc<HashSet<String>>> {
    let guard = TWO_FACTOR_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .as_ref()
        .filter(|c| c.fetched_at.elapsed() < TWO_FACTOR_CACHE_TTL)
        .map(|c| Arc::clone(&c.domains))
}

fn cache_two_factor_domains(domains: Arc<HashSet<String>>) {
    let mut guard = TWO_FACTOR_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(CachedTwoFactor {
        fetched_at: Instant::now(),
        domains,
    });
}

struct ProgressEmitter<'a> {
    state: &'a State,
    vault_id: &'a str,
    last_stage: Option<HealthCheckStage>,
    last_emit: Option<Instant>,
}

impl<'a> ProgressEmitter<'a> {
    fn new(state: &'a State, vault_id: &'a str) -> Self {
        Self {
            state,
            vault_id,
            last_stage: None,
            last_emit: None,
        }
    }

    fn emit(&mut self, stage: HealthCheckStage, completed: usize, total: usize) {
        let stage_changed = self.last_stage != Some(stage);
        let is_boundary = completed == 0 || (total > 0 && completed >= total);
        let now = Instant::now();
        if !stage_changed
            && !is_boundary
            && self
                .last_emit
                .is_some_and(|t| now.duration_since(t) < PROGRESS_MIN_INTERVAL)
        {
            return;
        }
        self.last_stage = Some(stage);
        self.last_emit = Some(now);
        self.state.emit(&Event {
            event: Some(event::Event::HealthProgress(HealthProgressEvent {
                vault_id: self.vault_id.to_owned(),
                stage: stage as i32,
                completed: u32::try_from(completed).unwrap_or(u32::MAX),
                total: u32::try_from(total).unwrap_or(u32::MAX),
            })),
        });
    }
}

pub(crate) fn report(state: &State, r: &HealthReportRequest) -> Result<R, Failure> {
    let mut progress = ProgressEmitter::new(state, &r.vault_id);
    progress.emit(HealthCheckStage::ReadingVault, 0, 0);
    let items = items_of(state, &r.vault_id)?;
    let mut by_item: HashMap<String, Vec<HealthIssue>> = HashMap::new();
    let now = now_ms();
    for f in health::analyze_with_progress(&items, now, |done, total| {
        progress.emit(HealthCheckStage::AnalyzingPasswords, done, total);
    }) {
        let list = by_item.entry(f.item_id).or_default();
        for i in f.issues {
            list.push(match i {
                Issue::Weak(score) => issue(HealthIssueKind::Weak, u64::from(score), ""),
                Issue::Reused(n) => issue(HealthIssueKind::Reused, u64::from(n), ""),
                Issue::Exposed(n) => issue(HealthIssueKind::Exposed, n, ""),
                Issue::Old(days) => issue(HealthIssueKind::Old, u64::from(days), ""),
                Issue::InsecureUri(u) => issue(HealthIssueKind::InsecureUri, 0, &u),
                Issue::MissingTwoFactor(d) => issue(HealthIssueKind::MissingTwoFactor, 0, &d),
            });
        }
    }
    let mut notes = Vec::new();
    let cached_domains = if r.check_two_factor {
        cached_two_factor_domains()
    } else {
        None
    };
    // Overlap the 2fa.directory download with the HIBP requests when both are enabled.
    let two_factor_task = if r.check_exposed && r.check_two_factor && cached_domains.is_none() {
        Some(tokio::runtime::Handle::current().spawn(public::two_factor_directory()))
    } else {
        None
    };

    if r.check_exposed {
        let hashes = health::password_hashes(&items);
        let prefixes: Vec<String> = hashes
            .iter()
            .map(|(h, _)| h[..5].to_owned())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        match block(public::pwned_ranges_with_progress(
            &prefixes,
            |done, total| {
                progress.emit(HealthCheckStage::CheckingExposed, done, total);
            },
        )) {
            Ok(ranges) => {
                let bodies: HashMap<String, String> = ranges.into_iter().collect();
                for (hash, ids) in &hashes {
                    let count = bodies
                        .get(&hash[..5])
                        .map_or(0, |b| health::range_count(b, &hash[5..]));
                    if count > 0 {
                        for id in ids {
                            by_item.entry(id.clone()).or_default().push(issue(
                                HealthIssueKind::Exposed,
                                count,
                                "",
                            ));
                        }
                    }
                }
            }
            Err(e) => notes.push(format!("Exposed passwords were not checked: {e}")),
        }
    }

    if r.check_two_factor {
        let domains = if let Some(domains) = cached_domains {
            Ok(domains)
        } else {
            let fetched = if let Some(task) = two_factor_task {
                if !task.is_finished() {
                    progress.emit(HealthCheckStage::DownloadingTwoFactor, 0, 0);
                }
                match block(task) {
                    Ok(res) => res.map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            } else {
                progress.emit(HealthCheckStage::DownloadingTwoFactor, 0, 0);
                block(public::two_factor_directory()).map_err(|e| e.to_string())
            };
            fetched.map(|list| {
                let domains = Arc::new(health::two_factor_domains(&list));
                cache_two_factor_domains(Arc::clone(&domains));
                domains
            })
        };
        match domains {
            Ok(domains) => {
                for (id, domain) in
                    health::missing_two_factor_with_progress(&items, &domains, |done, total| {
                        progress.emit(HealthCheckStage::CheckingTwoFactor, done, total);
                    })
                {
                    by_item.entry(id).or_default().push(issue(
                        HealthIssueKind::MissingTwoFactor,
                        0,
                        &domain,
                    ));
                }
            }
            Err(e) => notes.push(format!("Two-step login support was not checked: {e}")),
        }
    }

    // Expired, or expiring within 30 days, as KeePassXC's health check reports them.
    const DAY: i64 = 86_400_000;
    let expirable: Vec<&Item> = items
        .iter()
        .filter(|i| i.deleted_date == 0 && i.expiry_date != 0)
        .collect();
    if !expirable.is_empty() {
        let total = expirable.len();
        progress.emit(HealthCheckStage::CheckingExpiry, 0, total);
        for (idx, i) in expirable.into_iter().enumerate() {
            let left = i.expiry_date - now;
            let found = if left <= 0 {
                Some(issue(
                    HealthIssueKind::Expired,
                    u64::try_from(-left / DAY).unwrap_or(0),
                    "",
                ))
            } else if left <= 30 * DAY {
                // Whole days left, rounded up: "1 day" until the last moment.
                let days = (left + DAY - 1) / DAY;
                Some(issue(
                    HealthIssueKind::Expiring,
                    u64::try_from(days).unwrap_or(0),
                    "",
                ))
            } else {
                None
            };
            if let Some(found) = found {
                by_item.entry(i.id.clone()).or_default().push(found);
            }
            progress.emit(HealthCheckStage::CheckingExpiry, idx + 1, total);
        }
    }

    let count = |kind: HealthIssueKind| {
        u32::try_from(
            by_item
                .values()
                .filter(|l| l.iter().any(|i| i.kind == kind as i32))
                .count(),
        )
        .unwrap_or(u32::MAX)
    };
    let checked = items
        .iter()
        .filter(|i| {
            i.deleted_date == 0
                && matches!(&i.data, Some(passw0rd_proto::v1::item::Data::Login(l)) if !l.password.is_empty())
        })
        .count();
    let mut report = HealthReport {
        checked: u32::try_from(checked).unwrap_or(u32::MAX),
        weak: count(HealthIssueKind::Weak),
        reused: count(HealthIssueKind::Reused),
        exposed: count(HealthIssueKind::Exposed),
        old: count(HealthIssueKind::Old),
        insecure: count(HealthIssueKind::InsecureUri),
        missing_two_factor: count(HealthIssueKind::MissingTwoFactor),
        expired: count(HealthIssueKind::Expired),
        expiring: count(HealthIssueKind::Expiring),
        notes,
        ..HealthReport::default()
    };
    for item in &items {
        if let Some(issues) = by_item.remove(&item.id) {
            report.entries.push(HealthEntry {
                item: Some(document::summary(item)),
                issues,
            });
        }
    }
    report
        .entries
        .sort_by_key(|e| std::cmp::Reverse(e.issues.len()));
    Ok(R::HealthReport(report))
}

/// Text without HTML tags or entities (HIBP descriptions are HTML).
fn strip_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

pub(crate) fn breaches(state: &State, r: &BreachReportRequest) -> Result<R, Failure> {
    let account = state
        .vaults()
        .account(&r.vault_id)
        .ok_or_else(|| invalid("the data breach report needs a Bitwarden account"))?;
    let (api, email) = {
        let a = crate::vaults::lock_account(&account);
        (a.api(), a.email().to_owned())
    };
    let username = if r.username.trim().is_empty() {
        email
    } else {
        r.username.trim().to_owned()
    };
    let list = block(public::breaches(&api, &username))?;
    let text = |v: &serde_json::Value, k: &str| {
        v.get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    Ok(R::BreachReport(BreachReport {
        username,
        breaches: list
            .iter()
            .map(|b| Breach {
                title: text(b, "Title"),
                domain: text(b, "Domain"),
                breach_date: text(b, "BreachDate"),
                pwn_count: b
                    .get("PwnCount")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
                description: strip_html(&text(b, "Description")),
                data_classes: b
                    .get("DataClasses")
                    .and_then(serde_json::Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            })
            .collect(),
    }))
}
