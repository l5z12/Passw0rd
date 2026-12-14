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
    use windows_registry::{CURRENT_USER, Type};

    pub(super) fn palette_bytes() -> Option<Vec<u8>> {
        let key = CURRENT_USER
            .open(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent")
            .ok()?;
        let value = key.get_value("AccentPalette").ok()?;
        (value.ty() == Type::Bytes).then(|| value.to_vec())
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
