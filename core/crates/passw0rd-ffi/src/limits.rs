//! Limits on how many different items hand out their secrets in a short time.
//!
//! A program running as the user can drive Passw0rd's window (UI Automation and simulated input
//! work at the same integrity level). While a vault is unlocked it could open items one after
//! another and press Copy or Show. People handle a few items at a time, so past [`RECENT_MAX`]
//! different items in [`RECENT`], or [`DAY_MAX`] in [`DAY`], the next one needs the user's OK,
//! confirmed with Windows Hello when it is set up. The browser has its own, tighter limit
//! (`browser.rs`), counted with [`distinct_counts`] too.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use passw0rd_proto::v1::ErrorCode;

use crate::dispatch::{Failure, fail};

pub(crate) const RECENT: Duration = Duration::from_secs(10 * 60);
pub(crate) const RECENT_MAX: usize = 10;
pub(crate) const DAY: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const DAY_MAX: usize = 50;

/// Items whose secrets were copied, shown, opened for editing, copied as JSON or saved as an
/// attachment.
#[derive(Default)]
pub(crate) struct SecretLimit {
    handed_out: Mutex<Vec<(String, Instant)>>,
}

impl SecretLimit {
    /// Records that `vault_id`/`item_id` hands out a secret now, or refuses with
    /// `ERROR_CODE_SECRET_LIMIT` when that would pass the limit.
    pub(crate) fn check(&self, vault_id: &str, item_id: &str) -> Result<(), Failure> {
        self.check_at(vault_id, item_id, Instant::now())
    }

    fn check_at(&self, vault_id: &str, item_id: &str, now: Instant) -> Result<(), Failure> {
        let key = format!("{vault_id}/{item_id}");
        let mut seen = self
            .handed_out
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match distinct_counts(&mut seen, &key, now, RECENT) {
            None => Ok(()),
            Some((recent, today)) if recent < RECENT_MAX && today < DAY_MAX => {
                seen.push((key, now));
                Ok(())
            }
            Some((recent, today)) => Err(fail(
                ErrorCode::SecretLimit,
                format!(
                    "Passw0rd paused: passwords and other secrets from {recent} different items were copied or shown in the last 10 minutes ({today} today)."
                ),
            )),
        }
    }

    /// The user allowed more: counting starts again.
    pub(crate) fn reset(&self) {
        self.handed_out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// Forgets entries older than [`DAY`]. `None` if `key` was handed out within it (the same item
/// again exposes nothing new); otherwise how many different keys were handed out within `recent`
/// and within [`DAY`].
pub(crate) fn distinct_counts(
    seen: &mut Vec<(String, Instant)>,
    key: &str,
    now: Instant,
    recent: Duration,
) -> Option<(usize, usize)> {
    seen.retain(|(_, at)| now.duration_since(*at) < DAY);
    if seen.iter().any(|(k, _)| k == key) {
        return None;
    }
    let in_recent = seen
        .iter()
        .filter(|(_, at)| now.duration_since(*at) < recent)
        .count();
    Some((in_recent, seen.len()))
}

#[cfg(test)]
mod tests {
    use super::{DAY_MAX, RECENT, RECENT_MAX, SecretLimit};
    use passw0rd_proto::v1::ErrorCode;
    use std::time::{Duration, Instant};

    #[test]
    fn many_different_items_pause_until_allowed() {
        let limit = SecretLimit::default();
        let start = Instant::now();
        for i in 0..RECENT_MAX {
            assert!(limit.check_at("v", &format!("{i}"), start).is_ok());
        }
        // The same items again cost nothing; a new one is refused.
        assert!(limit.check_at("v", "0", start).is_ok());
        let refused = limit.check_at("v", "new", start).err().map(|f| f.code);
        assert_eq!(refused, Some(ErrorCode::SecretLimit));
        // Ten minutes later the recent count is clear again.
        let later = start + RECENT + Duration::from_secs(1);
        assert!(limit.check_at("v", "new", later).is_ok());
        // Allowing starts the counts again.
        limit.reset();
        assert!(limit.check_at("v", "after", later).is_ok());
    }

    #[test]
    fn the_day_has_its_own_limit() {
        let limit = SecretLimit::default();
        let mut now = Instant::now();
        let mut allowed = 0;
        for i in 0..DAY_MAX + 5 {
            // Spread out, so the 10-minute limit never applies.
            now += RECENT / 2;
            if limit.check_at("v", &format!("{i}"), now).is_ok() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, DAY_MAX);
    }
}
