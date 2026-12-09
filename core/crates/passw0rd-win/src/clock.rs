//! The local date and time (Windows' time zone and daylight saving), for KeePass's `{DT_*}`
//! placeholders.

/// Year, month, day, hour, minute, second in local time; `None` where Windows isn't there.
#[must_use]
pub fn local_now() -> Option<[u16; 6]> {
    imp::local_now()
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn local_now() -> Option<[u16; 6]> {
        None
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    pub(super) fn local_now() -> Option<[u16; 6]> {
        let mut t = SYSTEMTIME {
            wYear: 0,
            wMonth: 0,
            wDayOfWeek: 0,
            wDay: 0,
            wHour: 0,
            wMinute: 0,
            wSecond: 0,
            wMilliseconds: 0,
        };
        // SAFETY: GetLocalTime only writes the SYSTEMTIME it is given, which is valid and
        // writable; it cannot fail.
        unsafe { GetLocalTime(&mut t) };
        Some([t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn local_time_is_a_date() {
        if let Some([y, mo, d, h, mi, s]) = super::local_now() {
            assert!(y >= 2024 && (1..=12).contains(&mo) && (1..=31).contains(&d));
            assert!(h < 24 && mi < 60 && s < 61);
        }
    }
}
