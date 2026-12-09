//! The Windows accent colour (Settings › Personalization › Colors) and its shades, so the browser
//! extension's pages use the same accent as Windows and the app (WinUI's `SystemAccentColor*`).
//!
//! Read from `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Accent\AccentPalette`,
//! which Windows rewrites whenever the accent changes: eight RGBA entries, lightest first
//! (light 3, 2, 1, the accent, dark 1, 2, 3, then one Windows doesn't use for these). Not through
//! WinRT's `UISettings`: activating it on the core's pipe threads crashed the process.

/// `#rrggbb` colours: the accent, then its three lighter and three darker shades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccentPalette {
    pub base: String,
    pub light: [String; 3],
    pub dark: [String; 3],
}

/// The palette from the registry value's bytes; `None` unless it holds at least seven colours.
#[must_use]
pub fn from_bytes(bytes: &[u8]) -> Option<AccentPalette> {
    if bytes.len() < 28 {
        return None;
    }
    let hex = |i: usize| {
        format!(
            "#{:02x}{:02x}{:02x}",
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2]
        )
    };
    Some(AccentPalette {
        base: hex(3),
        light: [hex(2), hex(1), hex(0)],
        dark: [hex(4), hex(5), hex(6)],
    })
}

/// The current palette; `None` where Windows doesn't keep one.
#[must_use]
pub fn palette() -> Option<AccentPalette> {
    imp::palette_bytes().and_then(|b| from_bytes(&b))
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn palette_bytes() -> Option<Vec<u8>> {
        None
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, RRF_RT_REG_BINARY, RegGetValueW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn palette_bytes() -> Option<Vec<u8>> {
        let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent");
        let value = wide("AccentPalette");
        let mut buf = [0u8; 64];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: the strings are NUL-terminated UTF-16; `buf` is writable for `len` bytes and
        // RegGetValueW writes at most that many, reporting the size it wrote in `len`.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_BINARY,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        Some(buf[..usize::try_from(len).ok()?.min(buf.len())].to_vec())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::from_bytes;

    #[test]
    fn windows_default_blue() {
        // Windows 11's default accent, as the registry stores it.
        let bytes = [
            0x99, 0xeb, 0xff, 0, 0x4c, 0xc2, 0xff, 0, 0x00, 0x91, 0xf8, 0, 0x00, 0x78, 0xd4, 0,
            0x00, 0x67, 0xc0, 0, 0x00, 0x3e, 0x92, 0, 0x00, 0x1a, 0x68, 0, 0xf7, 0x63, 0x0c, 0,
        ];
        let p = from_bytes(&bytes).unwrap();
        assert_eq!(p.base, "#0078d4");
        assert_eq!(p.light, ["#0091f8", "#4cc2ff", "#99ebff"]);
        assert_eq!(p.dark, ["#0067c0", "#003e92", "#001a68"]);
        assert!(from_bytes(&bytes[..20]).is_none());
    }

    #[test]
    fn this_machine_reports_hex_colours() {
        if let Some(p) = super::palette() {
            for c in std::iter::once(&p.base).chain(&p.light).chain(&p.dark) {
                assert!(c.len() == 7 && c.starts_with('#'), "{c}");
            }
        }
    }
}
