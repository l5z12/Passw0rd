//! Import from other password managers, and export.
//!
//! * Import: Bitwarden (JSON, password-protected JSON, CSV), browsers (Chrome, Edge, Firefox,
//!   Safari CSV), 1Password (`.1pux`, CSV), LastPass, KeePass 2 XML, KeePassXC CSV, KeePass
//!   databases, Dashlane, Proton Pass, Keeper, Enpass, NordPass and RoboForm. The result is items
//!   and folders with temporary folder ids; the caller adds them to a vault with new ids.
//! * Export: Bitwarden JSON (plain or password-protected), Bitwarden CSV and KDBX, for a whole
//!   vault or a selection, plus one item as Bitwarden JSON.
//!
//! The mapping of other formats follows Bitwarden's importers (bitwarden/clients,
//! `libs/importer`, GPL-3.0; the logic was rewritten in Rust, not copied).

pub mod bitwarden;
pub mod csv;
pub mod keepass;
pub mod onepassword;
pub mod others;
pub mod time;
pub mod zip;

use std::collections::HashMap;

use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{CustomField, CustomFieldType, Folder, Item, Login, LoginUri, SecureNote};
use passw0rd_vault::VaultError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("not supported: {0}")]
    Unsupported(&'static str),
    #[error("wrong password")]
    Authentication,
    #[error(transparent)]
    Vault(#[from] VaultError),
}

impl From<Error> for VaultError {
    fn from(e: Error) -> Self {
        match e {
            Error::Invalid(s) => Self::Invalid(s),
            Error::Unsupported(s) => Self::Unsupported(s),
            Error::Authentication => Self::Authentication,
            Error::Vault(v) => v,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// The formats Passw0rd imports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    BitwardenJson,
    BitwardenCsv,
    /// Chrome, Edge, Brave, Opera, Vivaldi.
    ChromeCsv,
    FirefoxCsv,
    SafariCsv,
    OnePassword1pux,
    OnePasswordCsv,
    LastPassCsv,
    KeePassXml,
    KeePassXcCsv,
    DashlaneCsv,
    ProtonPass,
    KeeperCsv,
    KeeperJson,
    EnpassJson,
    NordPassCsv,
    RoboFormCsv,
}

impl Format {
    pub const ALL: [Self; 17] = [
        Self::BitwardenJson,
        Self::BitwardenCsv,
        Self::ChromeCsv,
        Self::FirefoxCsv,
        Self::SafariCsv,
        Self::OnePassword1pux,
        Self::OnePasswordCsv,
        Self::LastPassCsv,
        Self::KeePassXml,
        Self::KeePassXcCsv,
        Self::DashlaneCsv,
        Self::ProtonPass,
        Self::KeeperCsv,
        Self::KeeperJson,
        Self::EnpassJson,
        Self::NordPassCsv,
        Self::RoboFormCsv,
    ];

    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::BitwardenJson => "bitwarden-json",
            Self::BitwardenCsv => "bitwarden-csv",
            Self::ChromeCsv => "chrome-csv",
            Self::FirefoxCsv => "firefox-csv",
            Self::SafariCsv => "safari-csv",
            Self::OnePassword1pux => "1password-1pux",
            Self::OnePasswordCsv => "1password-csv",
            Self::LastPassCsv => "lastpass-csv",
            Self::KeePassXml => "keepass-xml",
            Self::KeePassXcCsv => "keepassxc-csv",
            Self::DashlaneCsv => "dashlane",
            Self::ProtonPass => "protonpass",
            Self::KeeperCsv => "keeper-csv",
            Self::KeeperJson => "keeper-json",
            Self::EnpassJson => "enpass-json",
            Self::NordPassCsv => "nordpass-csv",
            Self::RoboFormCsv => "roboform-csv",
        }
    }

    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.id() == id)
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::BitwardenJson => "Bitwarden (JSON)",
            Self::BitwardenCsv => "Bitwarden (CSV)",
            Self::ChromeCsv => "Chrome, Edge and other Chromium browsers (CSV)",
            Self::FirefoxCsv => "Firefox (CSV)",
            Self::SafariCsv => "Safari and Apple Passwords (CSV)",
            Self::OnePassword1pux => "1Password (1PUX)",
            Self::OnePasswordCsv => "1Password (CSV)",
            Self::LastPassCsv => "LastPass (CSV)",
            Self::KeePassXml => "KeePass 2 (XML)",
            Self::KeePassXcCsv => "KeePassXC (CSV)",
            Self::DashlaneCsv => "Dashlane (CSV or ZIP)",
            Self::ProtonPass => "Proton Pass (ZIP, JSON or CSV)",
            Self::KeeperCsv => "Keeper (CSV)",
            Self::KeeperJson => "Keeper (JSON)",
            Self::EnpassJson => "Enpass (JSON)",
            Self::NordPassCsv => "NordPass (CSV)",
            Self::RoboFormCsv => "RoboForm (CSV)",
        }
    }
}

/// What an import produced. Folder ids are temporary ("import:N"); items refer to them.
#[derive(Debug, Default, Clone)]
pub struct Imported {
    pub folders: Vec<Folder>,
    pub items: Vec<Item>,
    /// Things skipped or simplified, for the user.
    pub warnings: Vec<String>,
}

/// Reads an export. `password` opens password-protected Bitwarden exports.
pub fn import(format: Format, data: &[u8], password: Option<&[u8]>) -> Result<Imported> {
    match format {
        Format::BitwardenJson => bitwarden::import_json(data, password),
        Format::BitwardenCsv => bitwarden::import_csv(data),
        Format::ChromeCsv | Format::FirefoxCsv | Format::SafariCsv => others::browser_csv(data),
        Format::OnePassword1pux => onepassword::import_1pux(data),
        Format::OnePasswordCsv => onepassword::import_csv(data),
        Format::LastPassCsv => others::lastpass_csv(data),
        Format::KeePassXml => keepass::import_xml(data),
        Format::KeePassXcCsv => others::keepassxc_csv(data),
        Format::DashlaneCsv => others::dashlane(data),
        Format::ProtonPass => others::protonpass(data),
        Format::KeeperCsv => others::keeper_csv(data),
        Format::KeeperJson => others::keeper_json(data),
        Format::EnpassJson => others::enpass_json(data),
        Format::NordPassCsv => others::nordpass_csv(data),
        Format::RoboFormCsv => others::roboform_csv(data),
    }
}

/// Guesses the format from the content.
#[must_use]
pub fn detect(data: &[u8]) -> Option<Format> {
    if zip::is_zip(data) {
        let names: Vec<String> = zip::entries(data)
            .ok()?
            .into_iter()
            .map(|e| e.name.to_lowercase())
            .collect();
        if names.iter().any(|n| n.ends_with("export.data")) {
            return Some(Format::OnePassword1pux);
        }
        if names.iter().any(|n| n.ends_with("data.json")) {
            return Some(Format::ProtonPass);
        }
        if names.iter().any(|n| n.ends_with("credentials.csv")) {
            return Some(Format::DashlaneCsv);
        }
        return None;
    }
    let text = std::str::from_utf8(data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data)).ok()?;
    let head = text.trim_start();
    if head.starts_with('<') {
        return head.contains("<KeePassFile").then_some(Format::KeePassXml);
    }
    if head.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(head).ok()?;
        if v.get("encrypted").is_some() && (v.get("items").is_some() || v.get("data").is_some()) {
            return Some(Format::BitwardenJson);
        }
        if v.get("vaults").is_some() && v.get("version").is_some() {
            return Some(Format::ProtonPass);
        }
        if v.get("records").is_some() {
            return Some(Format::KeeperJson);
        }
        if v.get("items").is_some() && v.get("folders").is_some() {
            return Some(Format::EnpassJson);
        }
        return None;
    }
    let first = head.lines().next()?.to_lowercase();
    let cols: Vec<String> = csv::parse(first.as_bytes(), ',')
        .ok()?
        .into_iter()
        .next()?
        .into_iter()
        .map(|c| c.trim().to_owned())
        .collect();
    let has = |n: &str| cols.iter().any(|c| c == n);
    if has("login_uri") && has("login_password") {
        Some(Format::BitwardenCsv)
    } else if has("grouping") && has("extra") {
        Some(Format::LastPassCsv)
    } else if has("httprealm") && has("formactionorigin") {
        Some(Format::FirefoxCsv)
    } else if has("otpauth") && has("title") && has("url") {
        Some(Format::SafariCsv)
    } else if has("group") && has("title") && has("last modified") {
        Some(Format::KeePassXcCsv)
    } else if has("username2") || has("otpsecret") || has("otpurl") {
        Some(Format::DashlaneCsv)
    } else if has("cardholdername") && has("additional_urls") {
        Some(Format::NordPassCsv)
    } else if has("rffieldsv2") || has("matchurl") {
        Some(Format::RoboFormCsv)
    } else if has("vault") && has("createtime") {
        Some(Format::ProtonPass)
    } else if has("name") && has("url") && has("username") && has("password") {
        Some(Format::ChromeCsv)
    } else if has("title") && (has("website") || has("url")) {
        Some(Format::OnePasswordCsv)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------------
// Building items

/// Collects items and folders, creating each folder path once.
#[derive(Default)]
pub(crate) struct Builder {
    out: Imported,
    folders: HashMap<String, String>,
}

impl Builder {
    /// The id of the folder at `path` ("A/B"; backslashes count as separators too), created if
    /// needed. Empty paths have no folder.
    pub(crate) fn folder(&mut self, path: &str) -> String {
        let normalized: Vec<&str> = path
            .split(['/', '\\'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if normalized.is_empty() {
            return String::new();
        }
        let name = normalized.join("/");
        let key = name.to_lowercase();
        if let Some(id) = self.folders.get(&key) {
            return id.clone();
        }
        let id = format!("import:{}", self.folders.len());
        self.folders.insert(key, id.clone());
        self.out.folders.push(Folder {
            id: id.clone(),
            name,
            revision_date: 0,
        });
        id
    }

    pub(crate) fn push(&mut self, mut item: Item) {
        if item.name.trim().is_empty() {
            item.name = default_name(&item);
        }
        self.out.items.push(item);
    }

    pub(crate) fn warn(&mut self, w: impl Into<String>) {
        self.out.warnings.push(w.into());
    }

    pub(crate) fn finish(self) -> Imported {
        self.out
    }
}

/// "example.com" for "https://www.example.com/login".
#[must_use]
pub fn host_of(url: &str) -> String {
    let s = url.trim();
    let s = s.split_once("://").map_or(s, |(_, r)| r);
    let host = s.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next().unwrap_or("");
    host.strip_prefix("www.").unwrap_or(host).to_owned()
}

fn default_name(item: &Item) -> String {
    if let Some(Data::Login(l)) = &item.data
        && let Some(u) = l.uris.first()
    {
        let h = host_of(&u.uri);
        if !h.is_empty() {
            return h;
        }
    }
    "--".into()
}

pub(crate) fn uris(urls: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<LoginUri> {
    let mut out: Vec<LoginUri> = Vec::new();
    for u in urls {
        let u = u.as_ref().trim();
        if !u.is_empty() && !out.iter().any(|x| x.uri == u) {
            out.push(LoginUri {
                uri: u.to_owned(),
                r#match: 0,
            });
        }
    }
    out
}

pub(crate) fn login_item(
    name: &str,
    username: &str,
    password: &str,
    urls: Vec<LoginUri>,
    totp: &str,
    notes: &str,
) -> Item {
    Item {
        name: name.trim().to_owned(),
        notes: notes.to_owned(),
        data: Some(Data::Login(Login {
            username: username.to_owned(),
            password: password.to_owned(),
            totp: totp.trim().to_owned(),
            uris: urls,
            ..Login::default()
        })),
        ..Item::default()
    }
}

pub(crate) fn note_item(name: &str, notes: &str) -> Item {
    Item {
        name: name.trim().to_owned(),
        notes: notes.to_owned(),
        data: Some(Data::SecureNote(SecureNote {})),
        ..Item::default()
    }
}

pub(crate) fn field(name: &str, value: &str, hidden: bool) -> CustomField {
    CustomField {
        name: name.to_owned(),
        value: value.to_owned(),
        r#type: if hidden {
            CustomFieldType::Hidden
        } else {
            CustomFieldType::Text
        } as i32,
        linked_id: 0,
    }
}

/// Appends "label: value" to the notes (for values without a better place).
pub(crate) fn append_note(item: &mut Item, label: &str, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    if !item.notes.is_empty() {
        item.notes.push('\n');
    }
    if label.is_empty() {
        item.notes.push_str(value);
    } else {
        item.notes.push_str(&format!("{label}: {value}"));
    }
}

/// JSON parse with a friendly error.
pub(crate) fn json(data: &[u8]) -> Result<serde_json::Value> {
    let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    serde_json::from_slice(data).map_err(|_| Error::Invalid("the file is not valid JSON".into()))
}

/// A JSON string field ("" if missing or not a string; numbers as text).
pub(crate) fn s<'a>(v: &'a serde_json::Value, key: &str) -> std::borrow::Cow<'a, str> {
    match v.get(key) {
        Some(serde_json::Value::String(x)) => std::borrow::Cow::Borrowed(x.as_str()),
        Some(serde_json::Value::Number(n)) => std::borrow::Cow::Owned(n.to_string()),
        Some(serde_json::Value::Bool(b)) => std::borrow::Cow::Owned(b.to_string()),
        _ => std::borrow::Cow::Borrowed(""),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_folders() {
        assert_eq!(
            host_of("https://user@www.example.com:8443/x?y"),
            "example.com"
        );
        assert_eq!(host_of("example.org"), "example.org");
        let mut b = Builder::default();
        let a = b.folder("Work\\Servers");
        assert_eq!(b.folder("work/servers"), a);
        assert_eq!(b.folder(""), "");
        assert_eq!(b.finish().folders[0].name, "Work/Servers");
    }

    #[test]
    fn detects_formats_by_content() {
        assert_eq!(
            detect(b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"),
            Some(Format::BitwardenCsv)
        );
        assert_eq!(
            detect(b"name,url,username,password,note\n"),
            Some(Format::ChromeCsv)
        );
        assert_eq!(
            detect(b"url,username,password,totp,extra,name,grouping,fav\n"),
            Some(Format::LastPassCsv)
        );
        assert_eq!(
            detect(br#"{"encrypted":false,"items":[]}"#),
            Some(Format::BitwardenJson)
        );
        assert_eq!(
            detect(b"<?xml version=\"1.0\"?><KeePassFile/>"),
            Some(Format::KeePassXml)
        );
    }
}
