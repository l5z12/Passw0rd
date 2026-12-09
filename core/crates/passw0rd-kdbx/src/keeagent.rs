//! KeeAgent SSH key settings: the KeePass 2 plugin's, which KeePassXC's SSH agent reads too.
//! They live in an entry's `KeeAgent.settings` attachment (XML) and point at the private key,
//! either another attachment of the entry or a file. A passphrase-protected key opens with the
//! entry's password.

use std::path::{Path, PathBuf};

use passw0rd_crypto::Zeroizing;
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{CustomFieldType, Item};

use crate::xml;

/// The attachment holding the settings.
pub const SETTINGS: &str = "KeeAgent.settings";

/// KeePassXC's limit on a key file.
const MAX_KEY_FILE: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// An attachment of the entry, by name.
    Attachment(String),
    /// A file, as typed: relative to the database's folder, with `%VAR%` and a leading `~`.
    File(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// "Allow KeeAgent to use this entry" (KeePassXC: "Add key to agent" may be used).
    pub allowed: bool,
    pub add_at_open: bool,
    pub remove_at_close: bool,
    /// Ask before every use of the key.
    pub confirm: bool,
    /// How long a key added to the agent stays, in seconds, when limited.
    pub lifetime: Option<u32>,
    /// Where the private key is; `None` when none is set.
    pub key: Option<KeySource>,
}

/// The entry's KeeAgent settings, if it has them.
#[must_use]
pub fn settings(item: &Item) -> Option<Settings> {
    let a = item.attachments.iter().find(|a| a.file_name == SETTINGS)?;
    let text = decode_text(&a.data);
    let root = xml::parse_plain(&text).ok()?;
    if root.name != "EntrySettings" {
        return None;
    }
    // KeePassXC reads a setting as true when its text starts with "t".
    let flag = |name: &str| {
        root.child(name)
            .is_some_and(|e| e.text().trim().to_ascii_lowercase().starts_with('t'))
    };
    let location = root.child("Location");
    let text_of = |name: &str| {
        location
            .map(|l| l.child_text(name).trim().to_owned())
            .unwrap_or_default()
    };
    let key = if text_of("SelectedType").eq_ignore_ascii_case("attachment") {
        Some(text_of("AttachmentName"))
            .filter(|n| !n.is_empty())
            .map(KeySource::Attachment)
    } else {
        Some(text_of("FileName"))
            .filter(|n| !n.is_empty())
            .map(KeySource::File)
    };
    Some(Settings {
        allowed: flag("AllowUseOfSshKey"),
        add_at_open: flag("AddAtDatabaseOpen"),
        remove_at_close: flag("RemoveAtDatabaseClose"),
        confirm: flag("UseConfirmConstraintWhenAdding"),
        lifetime: flag("UseLifetimeConstraintWhenAdding").then(|| {
            root.child_text("LifetimeConstraintDuration")
                .trim()
                .parse()
                .unwrap_or(600)
        }),
        key,
    })
}

/// Where a key file is: `%VAR%` and a leading `~` expanded (as KeePassXC does on Windows), and
/// a relative path taken from the database's folder.
#[must_use]
pub fn key_path(typed: &str, database: &Path) -> PathBuf {
    let mut s = typed.to_owned();
    if s.starts_with("~/") || s.starts_with("~\\") {
        s.replace_range(..1, &std::env::var("USERPROFILE").unwrap_or_default());
    }
    s = expand_vars(&s);
    let p = PathBuf::from(&s);
    if p.is_absolute() {
        p
    } else {
        database.parent().unwrap_or(Path::new("")).join(p)
    }
}

fn expand_vars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let name_len = after
            .char_indices()
            .take_while(|&(i, c)| {
                if i == 0 {
                    c.is_ascii_alphabetic()
                } else {
                    c.is_ascii_alphanumeric() || c == '_'
                }
            })
            .count();
        if name_len > 0 && after[name_len..].starts_with('%') {
            out.push_str(&rest[..start]);
            out.push_str(&std::env::var(&after[..name_len]).unwrap_or_default());
            rest = &after[name_len + 1..];
        } else {
            out.push_str(&rest[..=start]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The private key's text and its file name, from the attachment or the file the settings name.
pub fn private_key(
    item: &Item,
    key: &KeySource,
    database: &Path,
) -> std::result::Result<(Zeroizing<String>, String), String> {
    let (bytes, name) = match key {
        KeySource::Attachment(name) => {
            let a = item
                .attachments
                .iter()
                .find(|a| &a.file_name == name)
                .ok_or_else(|| format!("the entry has no attachment \u{201c}{name}\u{201d}"))?;
            (Zeroizing::new(a.data.clone()), name.clone())
        }
        KeySource::File(typed) => {
            let path = key_path(typed, database);
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            return Ok((read_key_file(&path)?, name));
        }
    };
    if bytes.is_empty() {
        return Err("the private key is empty".into());
    }
    Ok((Zeroizing::new(decode_text(&bytes)), name))
}

/// A private key file's text (at most 1 MiB, as KeePassXC allows).
pub fn read_key_file(path: &Path) -> std::result::Result<Zeroizing<String>, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if size > MAX_KEY_FILE {
        return Err(format!(
            "{} is too large to be a private key",
            path.display()
        ));
    }
    let data = Zeroizing::new(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
    if data.is_empty() {
        return Err("the private key is empty".into());
    }
    Ok(Zeroizing::new(decode_text(&data)))
}

/// An entry's password or user name as KeePass apps see it.
#[must_use]
pub fn entry_string<'i>(item: &'i Item, key: &str) -> &'i str {
    match (&item.data, key) {
        (Some(Data::Login(l)), "Password") => &l.password,
        (Some(Data::Login(l)), "UserName") => &l.username,
        (Some(Data::Identity(i)), "UserName") if !i.username.is_empty() => &i.username,
        _ => item
            .fields
            .iter()
            .find(|f| f.name == key && f.r#type != CustomFieldType::Linked as i32)
            .map_or("", |f| f.value.as_str()),
    }
}

/// Text from a file that may be UTF-16 (KeeAgent writes its settings so) or UTF-8.
fn decode_text(bytes: &[u8]) -> String {
    let utf16 = |be: bool, b: &[u8]| {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| {
                if be {
                    u16::from_be_bytes(c)
                } else {
                    u16::from_le_bytes(c)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(false, rest),
        [0xFE, 0xFF, rest @ ..] => utf16(true, rest),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [b'<', 0, ..] => utf16(false, bytes),
        [0, b'<', ..] => utf16(true, bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use passw0rd_proto::v1::{Attachment, Login};

    fn item_with(settings: &[u8], extra: Vec<Attachment>) -> Item {
        let mut attachments = vec![Attachment {
            id: "s".into(),
            file_name: SETTINGS.into(),
            size: settings.len() as u64,
            data: settings.to_vec(),
        }];
        attachments.extend(extra);
        Item {
            name: "Server".into(),
            data: Some(Data::Login(Login {
                username: "deploy".into(),
                password: "keepass".into(),
                ..Login::default()
            })),
            attachments,
            ..Item::default()
        }
    }

    // As KeePassXC writes them.
    const KEEPASSXC: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <AllowUseOfSshKey>true</AllowUseOfSshKey>
  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>
  <UseConfirmConstraintWhenAdding>true</UseConfirmConstraintWhenAdding>
  <UseLifetimeConstraintWhenAdding>true</UseLifetimeConstraintWhenAdding>
  <LifetimeConstraintDuration>300</LifetimeConstraintDuration>
  <Location>
    <SelectedType>attachment</SelectedType>
    <AttachmentName>id_ed25519</AttachmentName>
    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>
    <FileName/>
  </Location>
</EntrySettings>"#;

    #[test]
    fn reads_keepassxc_and_keeagent_settings() {
        let key = Attachment {
            id: "k".into(),
            file_name: "id_ed25519".into(),
            size: 3,
            data: b"KEY".to_vec(),
        };
        let item = item_with(KEEPASSXC.as_bytes(), vec![key]);
        let s = settings(&item).unwrap();
        assert!(s.allowed && s.add_at_open && s.remove_at_close && s.confirm);
        assert_eq!(s.lifetime, Some(300));
        assert_eq!(s.key, Some(KeySource::Attachment("id_ed25519".into())));
        let (text, name) =
            private_key(&item, s.key.as_ref().unwrap(), Path::new("C:\\db.kdbx")).unwrap();
        assert_eq!((text.as_str(), name.as_str()), ("KEY", "id_ed25519"));
        assert_eq!(entry_string(&item, "Password"), "keepass");
        assert_eq!(entry_string(&item, "UserName"), "deploy");

        // KeeAgent itself writes UTF-16 with a byte-order mark; a file key, nothing allowed.
        let xml = "<?xml version=\"1.0\" encoding=\"utf-16\"?><EntrySettings>\
                   <AllowUseOfSshKey>false</AllowUseOfSshKey><Location>\
                   <SelectedType>file</SelectedType><FileName>keys\\id_rsa</FileName>\
                   </Location></EntrySettings>";
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        let s = settings(&item_with(&utf16, Vec::new())).unwrap();
        assert!(!s.allowed && !s.confirm);
        assert_eq!(s.lifetime, None);
        assert_eq!(s.key, Some(KeySource::File("keys\\id_rsa".into())));

        // Not KeeAgent's: no settings.
        assert!(settings(&item_with(b"<Other/>", Vec::new())).is_none());
        assert!(settings(&Item::default()).is_none());
    }

    #[test]
    fn key_files_resolve_as_keepassxc_does() {
        let db = Path::new(r"C:\Vaults\home.kdbx");
        assert_eq!(
            key_path(r"keys\id_rsa", db),
            PathBuf::from(r"C:\Vaults\keys\id_rsa")
        );
        assert_eq!(key_path(r"D:\k\id", db), PathBuf::from(r"D:\k\id"));
        let profile = std::env::var("USERPROFILE").unwrap_or_default();
        if !profile.is_empty() && cfg!(windows) {
            assert_eq!(
                key_path(r"~\.ssh\id", db),
                PathBuf::from(format!(r"{profile}\.ssh\id"))
            );
            assert_eq!(
                key_path(r"%USERPROFILE%\.ssh\id", db),
                PathBuf::from(format!(r"{profile}\.ssh\id"))
            );
        }
        assert_eq!(expand_vars("100% sure %"), "100% sure %");
        assert_eq!(expand_vars("%P0_SURELY_UNSET_VAR%x"), "x");
    }
}
