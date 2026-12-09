//! KeePass timestamps: KDBX 4 stores seconds since 0001-01-01 UTC as base64 of an i64; KDBX 3.1
//! stores ISO 8601 text. Passw0rd uses Unix epoch milliseconds.

use passw0rd_crypto::b64;

/// Seconds from 0001-01-01T00:00:00Z to the Unix epoch.
const EPOCH_OFFSET: i64 = 62_135_596_800;

/// Base64 KDBX 4 form of a Unix-millisecond time (rounded down to the second).
pub(crate) fn encode(ms: i64) -> String {
    let secs = ms.div_euclid(1000).saturating_add(EPOCH_OFFSET).max(0);
    b64::encode(&secs.to_le_bytes())
}

/// Unix milliseconds from either form, or `None` if the text is neither.
pub(crate) fn decode(text: &str) -> Option<i64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains('-') && t.contains(':') {
        return parse_iso(t);
    }
    let raw = b64::decode(t)?;
    let mut bytes = [0u8; 8];
    let n = raw.len().min(8);
    bytes[..n].copy_from_slice(&raw[..n]);
    let secs = i64::from_le_bytes(bytes);
    Some(secs.saturating_sub(EPOCH_OFFSET).saturating_mul(1000))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Year, month, day, hour, minute, second (UTC) of a Unix-millisecond time.
pub(crate) fn civil(ms: i64) -> [u16; 6] {
    let secs = ms.div_euclid(1000);
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let part = |v: i64| u16::try_from(v).unwrap_or(0);
    [
        part(y),
        part(m),
        part(d),
        part(rest / 3600),
        part(rest / 60 % 60),
        part(rest % 60),
    ]
}

fn num(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]`; no zone means UTC (KeePass writes UTC with `Z`).
fn parse_iso(t: &str) -> Option<i64> {
    let (date, rest) = t.split_once(['T', ' '])?;
    let mut d = date.splitn(3, '-');
    let (y, mo, da) = (num(d.next()?)?, num(d.next()?)?, num(d.next()?)?);
    let (clock, offset_secs) = if let Some(c) = rest.strip_suffix('Z') {
        (c, 0)
    } else if let Some(i) = rest.rfind(['+', '-']) {
        let (c, z) = rest.split_at(i);
        let sign = if z.starts_with('-') { -1 } else { 1 };
        let (zh, zm) = z[1..].split_once(':').unwrap_or((&z[1..], "0"));
        (c, sign * (num(zh)? * 3600 + num(zm)? * 60))
    } else {
        (rest, 0)
    };
    let clock = clock.split('.').next()?;
    let mut c = clock.splitn(3, ':');
    let (h, mi, s) = (
        num(c.next()?)?,
        num(c.next()?)?,
        num(c.next().unwrap_or("0"))?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let secs = days_from_civil(y, mo, da) * 86_400 + h * 3600 + mi * 60 + s - offset_secs;
    Some(secs.saturating_mul(1000))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn base64_form_round_trips_at_second_precision() {
        let ms = 1_700_000_000_123;
        assert_eq!(decode(&encode(ms)), Some(1_700_000_000_000));
        // 0001-01-01 is zero seconds.
        assert_eq!(
            decode(&b64::encode(&0i64.to_le_bytes())),
            Some(-EPOCH_OFFSET * 1000)
        );
    }

    #[test]
    fn iso_forms() {
        assert_eq!(decode("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(decode("2000-03-01T12:30:15Z"), Some(951_913_815_000));
        assert_eq!(decode("2000-03-01T13:30:15+01:00"), Some(951_913_815_000));
        assert_eq!(decode("2000-03-01T12:30:15.5Z"), Some(951_913_815_000));
        assert_eq!(decode("not a time"), None);
    }

    #[test]
    fn civil_parts() {
        assert_eq!(civil(0), [1970, 1, 1, 0, 0, 0]);
        assert_eq!(civil(951_913_815_000), [2000, 3, 1, 12, 30, 15]);
        assert_eq!(civil(1_709_164_799_000), [2024, 2, 28, 23, 59, 59]);
        assert_eq!(civil(1_709_251_199_000), [2024, 2, 29, 23, 59, 59]);
    }
}
