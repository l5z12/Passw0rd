//! KeePass placeholders and field references, resolved the way KeePassXC resolves them when it
//! shows, copies or fills a field.
//!
//! * `{REF:<field>@<search in>:<text>}`, a field of another entry. Fields are T(itle), U(sername),
//!   P(assword), A (URL), N(otes) and I (UUID). Search in is one of those or O (other strings).
//!   An exact match comes first, as in KeePassXC, then a match anywhere in the field, as in
//!   KeePass 2.
//! * `{TITLE}`, `{USERNAME}`, `{PASSWORD}`, `{URL}`, `{NOTES}`, `{UUID}`, `{TOTP}`, `{S:<name>}`.
//! * `{URL:RMVSCM}`, `{URL:SCM}`, `{URL:HOST}`, `{URL:PORT}`, `{URL:PATH}`, `{URL:QUERY}`,
//!   `{URL:FRAGMENT}`, `{URL:USERINFO}`, `{URL:USERNAME}`, `{URL:PASSWORD}`.
//! * `{DT_SIMPLE}`, `{DT_YEAR}` … `{DT_SECOND}` and the `{DT_UTC_*}` forms.
//! * `{T-CONV:/<text>/<upper|lower|base64|hex|uri|uri-dec|raw>/}` and
//!   `{T-REPLACE-RX:/<text>/<regex>/<replacement>/}`.
//! * KeePass 2's `{GROUP}`, `{GROUP_PATH}`, `{GROUP_NOTES}`, `{DB_PATH}`, `{DB_DIR}`,
//!   `{DB_NAME}`, `{DB_BASENAME}`, `{DB_EXT}`, `{ENV_DIRSEP}` and `{C:<comment>}`.
//!
//! Anything else in braces stays as typed. That includes auto-type's key codes such as `{TAB}`,
//! since Passw0rd doesn't auto-type. A field that is exactly `\{…\}` is the literal `{…}`. Files
//! keep the text as typed; only what Passw0rd shows, copies and fills is resolved.

use std::path::Path;

use passw0rd_crypto::{Zeroizing, b64};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{CustomField, CustomFieldType, Item, VaultDocument};

use crate::{map, time};

/// How deep placeholders and references may nest (KeePassXC's `ResolveMaximumDepth`).
const MAX_DEPTH: u32 = 10;

/// The standard strings, which `{REF:…@O:…}` searches only for an exact match.
const STANDARD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

/// Year, month, day, hour, minute, second.
pub type DateTime = [u16; 6];

/// Resolves placeholders in the items of one KeePass database.
pub struct Placeholders<'a> {
    doc: &'a VaultDocument,
    path: Option<&'a Path>,
    local: DateTime,
    utc: DateTime,
    unix_seconds: u64,
}

impl<'a> Placeholders<'a> {
    /// The current time is UTC until [`Self::with_local_time`] says otherwise.
    #[must_use]
    pub fn new(doc: &'a VaultDocument) -> Self {
        Self::at(doc, passw0rd_vault::now_ms(), None)
    }

    /// At a given time (Unix milliseconds), with the local time for `{DT_*}`.
    #[must_use]
    pub fn at(doc: &'a VaultDocument, unix_ms: i64, local: Option<DateTime>) -> Self {
        let utc = time::civil(unix_ms);
        Self {
            doc,
            path: None,
            local: local.unwrap_or(utc),
            utc,
            unix_seconds: u64::try_from(unix_ms.div_euclid(1000)).unwrap_or(0),
        }
    }

    /// The database file, for `{DB_PATH}`, `{DB_DIR}`, `{DB_NAME}`, `{DB_BASENAME}`, `{DB_EXT}`.
    #[must_use]
    pub fn with_path(mut self, path: &'a Path) -> Self {
        self.path = Some(path);
        self
    }

    /// The local date and time for `{DT_*}`.
    #[must_use]
    pub fn with_local_time(mut self, local: DateTime) -> Self {
        self.local = local;
        self
    }

    /// `text`, a field of `item`, with its placeholders and references resolved.
    #[must_use]
    pub fn resolve(&self, item: &Item, text: &str) -> Zeroizing<String> {
        if !text.contains('{') {
            return Zeroizing::new(text.to_owned());
        }
        let mut run = Run {
            p: self,
            secret: false,
        };
        Zeroizing::new(run.many(item, text, MAX_DEPTH))
    }

    /// `item` as KeePass apps show it, with placeholders resolved in every field that has them.
    /// A field that isn't secret (title, username, websites, notes, text fields) keeps its text
    /// when resolving it would show a secret, so a view without secrets stays without them.
    /// `None` when nothing changes. Old passwords, TOTP secrets and passkeys are never resolved.
    #[must_use]
    pub fn item(&self, item: &Item) -> Option<Item> {
        let mut name = item.name.clone();
        let mut notes = item.notes.clone();
        let mut data = item.data.clone();
        let mut fields = item.fields.clone();
        let mut changed = false;
        let mut set = |s: &mut String, secret: bool| {
            if !s.contains('{') {
                return;
            }
            let mut run = Run {
                p: self,
                secret: false,
            };
            let v = run.many(item, s, MAX_DEPTH);
            if (secret || !run.secret) && v != *s {
                *s = v;
                changed = true;
            }
        };
        texts(&mut name, &mut notes, &mut data, &mut fields, &mut set);
        if !changed {
            return None;
        }
        let mut out = item.clone();
        out.name = name;
        out.notes = notes;
        out.data = data;
        out.fields = fields;
        Some(out)
    }

    /// The items other than `target_id` whose fields refer to it by its UUID
    /// (`{REF:…@I:<uuid>}`), which deleting it for good would leave empty. KeePassXC asks about
    /// these before it deletes an entry permanently.
    #[must_use]
    pub fn referrers(&self, target_id: &str) -> Vec<&'a Item> {
        let hex = uuid_hex_of(target_id);
        self.doc
            .items
            .iter()
            .filter(|i| i.id != target_id && self.inlined(i, &hex).is_some())
            .collect()
    }

    /// `item` with each reference to `target_id` by its UUID replaced by the value it stands
    /// for, so it keeps working once the target is gone (KeePassXC's "Overwrite"). `None` when
    /// it has none.
    #[must_use]
    pub fn inline(&self, item: &Item, target_id: &str) -> Option<Item> {
        self.inlined(item, &uuid_hex_of(target_id))
    }

    fn inlined(&self, item: &Item, hex: &str) -> Option<Item> {
        let mut name = item.name.clone();
        let mut notes = item.notes.clone();
        let mut data = item.data.clone();
        let mut fields = item.fields.clone();
        let mut changed = false;
        let mut set = |s: &mut String, _secret: bool| {
            if !s.contains('{') || !s.to_ascii_lowercase().contains("{ref:") {
                return;
            }
            let mut out = String::with_capacity(s.len());
            let mut last = 0;
            for (start, end) in pairs(s) {
                let ph = &s[start..end];
                let points_here = reference_parts(ph).is_some_and(|(_, search_in, text)| {
                    search_in == b'I' && hex_digits(text) == hex
                });
                if start < last || !points_here {
                    continue;
                }
                let mut run = Run {
                    p: self,
                    secret: false,
                };
                out.push_str(&s[last..start]);
                out.push_str(&run.reference(item, ph, MAX_DEPTH));
                last = end;
            }
            if last > 0 {
                out.push_str(&s[last..]);
                *s = out;
                changed = true;
            }
        };
        texts(&mut name, &mut notes, &mut data, &mut fields, &mut set);
        if !changed {
            return None;
        }
        let mut out = item.clone();
        out.name = name;
        out.notes = notes;
        out.data = data;
        out.fields = fields;
        Some(out)
    }

    /// The entry a reference points at: the first whose field is `term`, else the first whose
    /// field contains it.
    fn find(&self, search_in: u8, term: &str) -> Option<&'a Item> {
        let items = &self.doc.items;
        if search_in == b'I' {
            let want = hex_digits(term);
            return (want.len() == 32)
                .then(|| items.iter().find(|i| uuid_hex(i) == want))
                .flatten();
        }
        let part_of = |v: &str| !term.is_empty() && v.contains(term);
        if search_in == b'O' {
            let mut partial = None;
            for i in items {
                let strings = map::entry_strings(i);
                if strings.iter().any(|(_, v, _)| v == term) {
                    return Some(i);
                }
                if partial.is_none()
                    && strings
                        .iter()
                        .any(|(k, v, _)| !STANDARD.contains(&k.as_str()) && part_of(v))
                {
                    partial = Some(i);
                }
            }
            return partial;
        }
        let field = Std::of(search_in)?;
        items
            .iter()
            .find(|i| standard(i, field) == term)
            .or_else(|| items.iter().find(|i| part_of(standard(i, field))))
    }

    fn totp(&self, item: &Item) -> String {
        let Some(Data::Login(l)) = &item.data else {
            return String::new();
        };
        if l.totp.is_empty() {
            return String::new();
        }
        passw0rd_tools::totp::Totp::parse(&l.totp)
            .and_then(|t| t.code_at(self.unix_seconds))
            .map(|(code, _)| code.as_str().to_owned())
            .unwrap_or_default()
    }

    fn group(&self, item: &Item, what: &str) -> String {
        let folder = self.doc.folders.iter().find(|f| f.id == item.folder_id);
        let root_name = || {
            map::group_element(self.doc, "")
                .map(|g| g.child_text("Name"))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| self.doc.name.clone())
        };
        match what {
            "GROUP" => folder.map_or_else(root_name, |f| {
                f.name.rsplit('/').next().unwrap_or("").to_owned()
            }),
            // KeePass's `GetFullPath()`: names below the root, joined by dots.
            "GROUP_PATH" => folder.map_or_else(root_name, |f| f.name.replace('/', ".")),
            _ => map::group_element(self.doc, folder.map_or("", |f| f.id.as_str()))
                .map(|g| g.child_text("Notes"))
                .unwrap_or_default(),
        }
    }

    fn database(&self, what: &str) -> String {
        let Some(path) = self.path else {
            return String::new();
        };
        let text = |p: Option<&std::ffi::OsStr>| p.map(|s| s.to_string_lossy().into_owned());
        match what {
            "DB_PATH" => Some(path.to_string_lossy().into_owned()),
            "DB_DIR" => path.parent().map(|d| d.to_string_lossy().into_owned()),
            "DB_NAME" => text(path.file_name()),
            "DB_BASENAME" => text(path.file_stem()),
            _ => text(path.extension()),
        }
        .unwrap_or_default()
    }

    fn date_time(&self, what: &str) -> Option<String> {
        let (t, part) = match what.strip_prefix("DT_UTC_") {
            Some(p) => (self.utc, p),
            None => (self.local, what.strip_prefix("DT_")?),
        };
        let two = |v: u16| format!("{v:02}");
        Some(match part {
            "SIMPLE" => format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}",
                t[0], t[1], t[2], t[3], t[4], t[5]
            ),
            "YEAR" => format!("{:04}", t[0]),
            "MONTH" => two(t[1]),
            "DAY" => two(t[2]),
            "HOUR" => two(t[3]),
            "MINUTE" => two(t[4]),
            "SECOND" => two(t[5]),
            _ => return None,
        })
    }
}

/// Whether `text` holds a field reference (`{REF:…}`) anywhere.
#[must_use]
pub fn has_reference(text: &str) -> bool {
    text.contains('{')
        && pairs(text)
            .iter()
            .any(|&(s, e)| reference_parts(&text[s..e]).is_some())
}

/// One resolution, noting whether it read a secret.
struct Run<'r, 'a> {
    p: &'r Placeholders<'a>,
    secret: bool,
}

impl Run<'_, '_> {
    fn many(&mut self, item: &Item, s: &str, depth: u32) -> String {
        let Some(depth) = depth.checked_sub(1) else {
            return s.to_owned();
        };
        if s.len() >= 4 && s.starts_with("\\{") && s.ends_with("\\}") {
            return format!("{{{}}}", &s[2..s.len() - 2]);
        }
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for (start, end) in groups(s) {
            out.push_str(&s[last..start]);
            out.push_str(&self.one(item, &s[start..end], depth));
            last = end;
        }
        out.push_str(&s[last..]);
        out
    }

    fn one(&mut self, item: &Item, ph: &str, depth: u32) -> String {
        let Some(depth) = depth.checked_sub(1) else {
            return ph.to_owned();
        };
        let Some(inner) = ph.strip_prefix('{').and_then(|r| r.strip_suffix('}')) else {
            return self.many(item, ph, depth);
        };
        if let Some(key) = strip_ci(inner, "S:") {
            return self.string(item, key, depth);
        }
        if strip_ci(inner, "REF:").is_some() {
            return self.reference(item, ph, depth + 1);
        }
        if let Some(body) = strip_ci(inner, "T-CONV:") {
            return self.conversion(item, body, depth);
        }
        if let Some(body) = strip_ci(inner, "T-REPLACE-RX:") {
            return self.replace(item, body, depth);
        }
        if strip_ci(inner, "C:").is_some() {
            return String::new();
        }
        let p = self.p;
        let upper = inner.to_ascii_uppercase();
        match upper.as_str() {
            "TITLE" => return self.many(item, &item.name, depth),
            "USERNAME" => return self.many(item, standard(item, Std::UserName), depth),
            "PASSWORD" => {
                self.secret = true;
                return self.many(item, standard(item, Std::Password), depth);
            }
            "URL" => return self.many(item, standard(item, Std::Url), depth),
            "NOTES" => return self.many(item, &item.notes, depth),
            "UUID" => return uuid_hex(item),
            "TOTP" | "TIMEOTP" => {
                self.secret = true;
                return p.totp(item);
            }
            "URL:RMVSCM" | "URL:WITHOUTSCHEME" => {
                let url = self.many(item, standard(item, Std::Url), depth);
                return remove_scheme(&url).to_owned();
            }
            "GROUP" | "GROUP_PATH" | "GROUP_NOTES" => return p.group(item, &upper),
            "DB_PATH" | "DB_DIR" | "DB_NAME" | "DB_BASENAME" | "DB_EXT" => {
                return p.database(&upper);
            }
            "ENV_DIRSEP" => return "\\".to_owned(),
            _ => {}
        }
        if let Some(part) = upper.strip_prefix("URL:")
            && URL_PARTS.contains(&part)
        {
            let url = self.many(item, standard(item, Std::Url), depth);
            return url_part(&url, part);
        }
        if let Some(t) = p.date_time(&upper) {
            return t;
        }
        format!("{{{}}}", self.many(item, inner, depth))
    }

    /// `{S:<name>}`: any string of the entry, by its exact name.
    fn string(&mut self, item: &Item, key: &str, depth: u32) -> String {
        match map::entry_strings(item)
            .into_iter()
            .find(|(k, _, _)| k == key)
        {
            Some((_, value, protected)) => {
                self.secret |= protected;
                self.many(item, &value, depth)
            }
            None => String::new(),
        }
    }

    fn reference(&mut self, item: &Item, ph: &str, depth: u32) -> String {
        let Some(depth) = depth.checked_sub(1) else {
            return ph.to_owned();
        };
        let Some((wanted, search_in, text)) = reference_parts(ph) else {
            return ph.to_owned();
        };
        let term = self.many(item, text, depth);
        let Some(target) = self.p.find(search_in, &term) else {
            return String::new();
        };
        let field = match wanted {
            b'I' => return uuid_hex(target),
            b'P' => {
                self.secret = true;
                Std::Password
            }
            other => match Std::of(other) {
                Some(f) => f,
                None => return String::new(),
            },
        };
        self.many(target, standard(target, field), depth)
    }

    fn conversion(&mut self, item: &Item, body: &str, depth: u32) -> String {
        let parts = split_on_first(body);
        if parts.len() < 4 {
            return String::new();
        }
        let text = self.many(item, parts[1], depth);
        let out = match parts[2].to_lowercase().as_str() {
            "base64" => b64::encode(text.as_bytes()),
            "hex" => text.bytes().map(|b| format!("{b:02x}")).collect(),
            "uri" => percent_encode(&text),
            "uri-dec" => percent_decode(&text),
            "raw" => return text,
            k if k.starts_with('u') => text.to_uppercase(),
            k if k.starts_with('l') => text.to_lowercase(),
            _ => return String::new(),
        };
        self.many(item, &out, depth)
    }

    fn replace(&mut self, item: &Item, body: &str, depth: u32) -> String {
        let parts = split_on_first(body);
        if parts.len() < 5 {
            return String::new();
        }
        let text = self.many(item, parts[1], depth);
        let search = self.many(item, parts[2], depth);
        let replacement = self.many(item, parts[3], depth);
        let Ok(re) = regex::RegexBuilder::new(&search)
            .size_limit(1 << 20)
            .build()
        else {
            return String::new();
        };
        let out = re.replace_all(&text, rust_replacement(&replacement).as_str());
        self.many(item, &out, depth)
    }
}

#[derive(Clone, Copy)]
enum Std {
    Title,
    UserName,
    Password,
    Url,
    Notes,
}

impl Std {
    fn of(letter: u8) -> Option<Self> {
        Some(match letter {
            b'T' => Self::Title,
            b'U' => Self::UserName,
            b'P' => Self::Password,
            b'A' => Self::Url,
            b'N' => Self::Notes,
            _ => return None,
        })
    }
}

/// A standard string of an entry, as `map` writes it: typed items keep a username, password or
/// URL edited in KeePass in a custom field of that name.
fn standard(item: &Item, f: Std) -> &str {
    match (f, &item.data) {
        (Std::Title, _) => &item.name,
        (Std::Notes, _) => &item.notes,
        (Std::UserName, Some(Data::Login(l))) => &l.username,
        (Std::Password, Some(Data::Login(l))) => &l.password,
        (Std::Url, Some(Data::Login(l))) => l.uris.first().map_or("", |u| u.uri.as_str()),
        (Std::UserName, Some(Data::Identity(i))) if !i.username.is_empty() => &i.username,
        (Std::UserName, _) => custom(item, "UserName"),
        (Std::Password, _) => custom(item, "Password"),
        (Std::Url, _) => custom(item, "URL"),
    }
}

fn custom<'i>(item: &'i Item, name: &str) -> &'i str {
    item.fields
        .iter()
        .find(|f| f.name == name)
        .filter(|f| f.r#type != CustomFieldType::Linked as i32)
        .map_or("", |f| f.value.as_str())
}

fn table<T>(t: &[map::Field<T>], value: &mut T, set: &mut impl FnMut(&mut String, bool)) {
    for (_, get, secret) in t {
        set(get(value), *secret);
    }
}

/// Every text of an item that can hold placeholders, with whether it is secret: the name, the
/// notes, the type's fields and the text and hidden fields. Not old passwords, TOTP secrets or
/// passkeys.
fn texts(
    name: &mut String,
    notes: &mut String,
    data: &mut Option<Data>,
    fields: &mut [CustomField],
    set: &mut impl FnMut(&mut String, bool),
) {
    set(name, false);
    set(notes, false);
    match data {
        Some(Data::Login(l)) => {
            set(&mut l.username, false);
            set(&mut l.password, true);
            for u in &mut l.uris {
                set(&mut u.uri, false);
            }
        }
        Some(Data::Identity(i)) => {
            set(&mut i.username, false);
            table(map::IDENTITY, i, set);
        }
        Some(Data::Card(c)) => table(map::CARD, c, set),
        Some(Data::SshKey(k)) => table(map::SSH_KEY, k, set),
        Some(Data::BankAccount(b)) => table(map::BANK, b, set),
        Some(Data::DriversLicense(d)) => table(map::LICENSE, d, set),
        Some(Data::Passport(p)) => table(map::PASSPORT, p, set),
        Some(Data::SecureNote(_)) | None => {}
    }
    for f in fields {
        if f.r#type == CustomFieldType::Hidden as i32 {
            set(&mut f.value, true);
        } else if f.r#type == CustomFieldType::Text as i32 {
            set(&mut f.value, false);
        }
    }
}

/// An entry's UUID as 32 lowercase hex digits (KeePassXC's form; matching ignores case).
fn uuid_hex(item: &Item) -> String {
    uuid_hex_of(&item.id)
}

fn uuid_hex_of(id: &str) -> String {
    map::uuid_of(id)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The hex digits of `s`, lower case: how a `{REF:…@I:…}` search names a UUID.
fn hex_digits(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn strip_ci<'s>(s: &'s str, prefix: &str) -> Option<&'s str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// `{REF:<wanted>@<search in>:<text>}` as (wanted, search in, text), letters upper case.
fn reference_parts(ph: &str) -> Option<(u8, u8, &str)> {
    let rest = strip_ci(ph, "{REF:")?;
    let b = rest.as_bytes();
    if b.len() < 5 || b[1] != b'@' || b[3] != b':' || !rest.ends_with('}') {
        return None;
    }
    let wanted = b[0].to_ascii_uppercase();
    let search_in = b[2].to_ascii_uppercase();
    if !b"TUPANI".contains(&wanted) || !b"TUPANIO".contains(&search_in) {
        return None;
    }
    let text = &rest[4..rest.len() - 1];
    (!text.is_empty()).then_some((wanted, search_in, text))
}

/// Every `{…}` in `s` that can be a placeholder, as byte ranges sorted by start: balanced, and
/// with no empty `{}` inside (KeePassXC's `({(?>[^{}]+?|(?1))+?})`).
fn pairs(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    // Open braces, and whether something inside them can't be a placeholder.
    let mut open: Vec<(usize, bool)> = Vec::new();
    for (i, c) in s.bytes().enumerate() {
        match c {
            b'{' => open.push((i, false)),
            b'}' => {
                if let Some((o, bad)) = open.pop() {
                    if !bad && i > o + 1 {
                        out.push((o, i + 1));
                    } else if let Some(parent) = open.last_mut() {
                        parent.1 = true;
                    }
                }
            }
            _ => {}
        }
    }
    out.sort_unstable();
    out
}

/// The outermost [`pairs`], left to right.
fn groups(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut end = 0;
    for (start, stop) in pairs(s) {
        if start >= end {
            out.push((start, stop));
            end = stop;
        }
    }
    out
}

/// `T-CONV` / `T-REPLACE-RX` arguments, split on their first character.
fn split_on_first(body: &str) -> Vec<&str> {
    match body.chars().next() {
        Some(sep) => body.split(sep).collect(),
        None => Vec::new(),
    }
}

/// KeePassXC's `$1` group references for Rust's regex (where a lone `$` is literal).
fn rust_replacement(r: &str) -> String {
    let mut out = String::with_capacity(r.len());
    let mut chars = r.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        let mut digits = String::new();
        while let Some(d) = chars.peek().copied().filter(char::is_ascii_digit) {
            digits.push(d);
            chars.next();
        }
        if digits.is_empty() {
            out.push_str("$$");
        } else {
            out.push_str(&format!("${{{digits}}}"));
        }
    }
    out
}

/// KeePass's `UrlUtil.RemoveScheme`: drops `scheme:` and an authority's `//`.
fn remove_scheme(url: &str) -> &str {
    match url.find(':') {
        Some(i) => {
            let rest = &url[i + 1..];
            rest.strip_prefix("//").unwrap_or(rest)
        }
        None => url,
    }
}

const URL_PARTS: [&str; 10] = [
    "SCM", "SCHEME", "HOST", "PORT", "PATH", "QUERY", "FRAGMENT", "USERINFO", "USERNAME",
    "PASSWORD",
];

fn url_part(url: &str, part: &str) -> String {
    let Ok(u) = url::Url::parse(url) else {
        return String::new();
    };
    match part {
        "SCM" | "SCHEME" => u.scheme().to_owned(),
        "HOST" => u
            .host_str()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
        // The scheme's port when the URL has none, as KeePass 2 does.
        "PORT" => u
            .port_or_known_default()
            .map(|p| p.to_string())
            .unwrap_or_default(),
        "PATH" => u.path().to_owned(),
        "QUERY" => u.query().unwrap_or("").to_owned(),
        "FRAGMENT" => u.fragment().unwrap_or("").to_owned(),
        "USERINFO" => match u.password() {
            Some(p) => format!("{}:{p}", u.username()),
            None => u.username().to_owned(),
        },
        "USERNAME" => u.username().to_owned(),
        _ => u.password().unwrap_or("").to_owned(),
    }
}

/// Percent-encodes everything but RFC 3986's unreserved characters (`QUrl::toPercentEncoding`).
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| char::from(c).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(0));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use passw0rd_proto::v1::{Card, Folder, Login, LoginUri};

    const BANK: &str = "11111111-2222-3333-4444-555555555555";
    const BANK_HEX: &str = "11111111222233334444555555555555";

    fn login(id: &str, name: &str, user: &str, password: &str, url: &str) -> Item {
        Item {
            id: id.into(),
            name: name.into(),
            data: Some(Data::Login(Login {
                username: user.into(),
                password: password.into(),
                uris: vec![LoginUri {
                    uri: url.into(),
                    r#match: 0,
                }],
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn field(name: &str, value: &str, hidden: bool) -> CustomField {
        CustomField {
            name: name.into(),
            value: value.into(),
            r#type: if hidden {
                CustomFieldType::Hidden
            } else {
                CustomFieldType::Text
            } as i32,
            linked_id: 0,
        }
    }

    fn doc() -> VaultDocument {
        let mut bank = login(
            BANK,
            "Bank",
            "alice",
            "s3cret",
            "https://user:pw@bank.example:8443/login?x=1#top",
        );
        bank.notes = "Branch 12".into();
        bank.folder_id = "f-mail".into();
        bank.fields = vec![
            field("PIN", "1234", true),
            field("Greeting", "hello {USERNAME}", false),
        ];
        let mut shared = login(
            "aaaaaaaa-0000-0000-0000-000000000002",
            "Bank (shared)",
            &format!("{{REF:U@I:{BANK_HEX}}}"),
            &format!("{{REF:P@I:{}}}", BANK_HEX.to_uppercase()),
            "{REF:A@T:Bank}",
        );
        shared.notes = "{REF:P@I:11111111-2222-3333-4444-555555555555}".into();
        VaultDocument {
            name: "Home".into(),
            folders: vec![Folder {
                id: "f-mail".into(),
                name: "Internet/Mail".into(),
                revision_date: 0,
            }],
            items: vec![bank, shared],
            ..Default::default()
        }
    }

    fn at(doc: &VaultDocument) -> Placeholders<'_> {
        // 2000-03-01 12:30:15 UTC, 13:30:15 local.
        Placeholders::at(doc, 951_913_815_000, Some([2000, 3, 1, 13, 30, 15]))
    }

    fn resolve(doc: &VaultDocument, item: usize, text: &str) -> String {
        at(doc).resolve(&doc.items[item], text).as_str().to_owned()
    }

    fn login_of(item: &Item) -> &Login {
        match &item.data {
            Some(Data::Login(l)) => l,
            _ => panic!("not a login"),
        }
    }

    #[test]
    fn references_by_uuid_and_title() {
        let d = doc();
        let l = login_of(&d.items[1]);
        assert_eq!(resolve(&d, 1, &l.username), "alice");
        assert_eq!(resolve(&d, 1, &l.password), "s3cret");
        assert_eq!(
            resolve(&d, 1, &l.uris[0].uri),
            "https://user:pw@bank.example:8443/login?x=1#top"
        );
        // Not an exact title: KeePass 2 finds it anywhere in the field.
        assert_eq!(resolve(&d, 1, "{REF:N@T:ank}"), "Branch 12");
        // An exact match wins over a partial one ("Bank (shared)" also contains "Bank").
        assert_eq!(resolve(&d, 0, "{ref:i@t:Bank}"), BANK_HEX);
        assert_eq!(resolve(&d, 0, "{REF:T@U:alice}"), "Bank");
        assert_eq!(resolve(&d, 0, "{REF:T@O:1234}"), "Bank");
        assert_eq!(resolve(&d, 0, "{REF:T@O:ello}"), "Bank");
        // Nothing found: empty, as in KeePassXC.
        assert_eq!(resolve(&d, 0, "{REF:P@T:Nobody}"), "");
        // The search text may itself be a placeholder.
        assert_eq!(resolve(&d, 1, "{REF:N@I:{REF:I@T:Bank}}"), "Branch 12");
    }

    #[test]
    fn entry_placeholders() {
        let d = doc();
        assert_eq!(
            resolve(&d, 0, "{TITLE}/{username}/{PASSWORD}"),
            "Bank/alice/s3cret"
        );
        assert_eq!(resolve(&d, 0, "{NOTES}"), "Branch 12");
        assert_eq!(resolve(&d, 0, "{UUID}"), BANK_HEX);
        assert_eq!(
            resolve(&d, 0, "{S:PIN}-{S:Title}-{S:Missing}"),
            "1234-Bank-"
        );
        assert_eq!(resolve(&d, 0, "{S:Greeting}"), "hello alice");
        assert_eq!(resolve(&d, 0, "{GROUP} {GROUP_PATH}"), "Mail Internet.Mail");
        assert_eq!(resolve(&d, 1, "{GROUP} {GROUP_PATH}"), "Home Home");
        assert_eq!(resolve(&d, 0, "a{C:a comment}b{ENV_DIRSEP}"), "ab\\");
    }

    #[test]
    fn url_parts() {
        let d = doc();
        let cases = [
            ("{URL:SCM}", "https"),
            ("{URL:HOST}", "bank.example"),
            ("{URL:PORT}", "8443"),
            ("{URL:PATH}", "/login"),
            ("{URL:QUERY}", "x=1"),
            ("{URL:FRAGMENT}", "top"),
            ("{URL:USERINFO}", "user:pw"),
            ("{URL:USERNAME}", "user"),
            ("{URL:PASSWORD}", "pw"),
            ("{URL:RMVSCM}", "user:pw@bank.example:8443/login?x=1#top"),
        ];
        for (ph, want) in cases {
            assert_eq!(resolve(&d, 0, ph), want, "{ph}");
        }
        // Through a reference, and the scheme's port when the URL has none.
        let mut d = doc();
        if let Some(Data::Login(l)) = &mut d.items[0].data {
            l.uris[0].uri = "https://example.com/".into();
        }
        assert_eq!(resolve(&d, 1, "{URL:HOST}:{URL:PORT}"), "example.com:443");
    }

    #[test]
    fn dates_conversions_and_replacements() {
        let d = doc();
        assert_eq!(resolve(&d, 0, "{DT_SIMPLE}"), "20000301133015");
        assert_eq!(resolve(&d, 0, "{DT_UTC_SIMPLE}"), "20000301123015");
        assert_eq!(
            resolve(
                &d,
                0,
                "{DT_YEAR}-{DT_MONTH}-{DT_DAY} {DT_UTC_HOUR}:{DT_MINUTE}:{DT_SECOND}"
            ),
            "2000-03-01 12:30:15"
        );
        assert_eq!(resolve(&d, 0, "{T-CONV:/{USERNAME}/upper/}"), "ALICE");
        assert_eq!(resolve(&d, 0, "{t-conv:|{TITLE}|L|}"), "bank");
        assert_eq!(resolve(&d, 0, "{T-CONV:/{USERNAME}/base64/}"), "YWxpY2U=");
        assert_eq!(resolve(&d, 0, "{T-CONV:/{USERNAME}/hex/}"), "616c696365");
        assert_eq!(resolve(&d, 0, "{T-CONV:/a b&c/uri/}"), "a%20b%26c");
        assert_eq!(resolve(&d, 0, "{T-CONV:/a%20b/uri-dec/}"), "a b");
        assert_eq!(resolve(&d, 0, "{T-CONV:/x/nonsense/}"), "");
        assert_eq!(
            resolve(&d, 0, "{T-REPLACE-RX:/{USERNAME}/(a)(l)/$2$1-$/}"),
            "la-$ice"
        );
        assert_eq!(resolve(&d, 0, "{T-REPLACE-RX:/x/(/y/}"), "");
    }

    #[test]
    fn literal_braces() {
        let d = doc();
        for text in ["{TAB}", "{}", "{x{}y}", "a{b", "}{", "{ENTER 3}"] {
            assert_eq!(resolve(&d, 0, text), text);
        }
        assert_eq!(resolve(&d, 0, "\\{USERNAME\\}"), "{USERNAME}");
        assert_eq!(resolve(&d, 0, "{a{USERNAME}b}"), "{aaliceb}");
        assert_eq!(resolve(&d, 0, "{x{}y}{TITLE}"), "{x{}y}Bank");
    }

    #[test]
    fn loops_end() {
        let mut d = doc();
        if let Some(Data::Login(l)) = &mut d.items[0].data {
            l.password = format!("{{REF:P@I:{BANK_HEX}}}");
            l.username = "{USERNAME}".into();
        }
        let item = &d.items[0];
        let p = at(&d);
        let l = login_of(item);
        // Stops at the depth limit with the text it got to.
        assert!(p.resolve(item, &l.password).contains("{REF:P@I:"));
        assert_eq!(p.resolve(item, &l.username).as_str(), "{USERNAME}");
    }

    #[test]
    fn item_view_keeps_secrets_out_of_visible_fields() {
        let d = doc();
        let view = at(&d).item(&d.items[1]).unwrap();
        let l = login_of(&view);
        assert_eq!(l.username, "alice");
        assert_eq!(l.password, "s3cret");
        assert_eq!(
            l.uris[0].uri,
            "https://user:pw@bank.example:8443/login?x=1#top"
        );
        // The notes are visible, so a password they reference stays a reference.
        assert_eq!(view.notes, d.items[1].notes);
        // Hidden fields are secret; text fields show only what isn't.
        let mut item = d.items[1].clone();
        item.fields = vec![
            field("Code", "{S:PIN}", true),
            field("Shown", "{REF:P@T:Bank}", false),
            field("Who", "{REF:U@T:Bank}", false),
        ];
        let view = at(&d).item(&item).unwrap();
        // {S:PIN} reads this item's own PIN, which it doesn't have.
        assert_eq!(view.fields[0].value, "");
        assert_eq!(view.fields[1].value, "{REF:P@T:Bank}");
        assert_eq!(view.fields[2].value, "alice");
        assert!(
            at(&d)
                .item(&d.items[0])
                .is_some_and(|v| v.fields[1].value == "hello alice")
        );
        // Nothing to resolve: no copy.
        let plain = login(BANK, "Plain", "bob", "pw", "https://x.example");
        assert!(at(&d).item(&plain).is_none());
    }

    #[test]
    fn typed_items_and_database_paths() {
        let mut d = doc();
        d.items.push(Item {
            id: "cccccccc-0000-0000-0000-000000000003".into(),
            name: "Visa".into(),
            data: Some(Data::Card(Card {
                number: "4111111111111111".into(),
                cardholder_name: "{REF:U@T:Bank}".into(),
                ..Default::default()
            })),
            ..Default::default()
        });
        assert_eq!(resolve(&d, 2, "{S:Card Number}"), "4111111111111111");
        assert_eq!(resolve(&d, 0, "{REF:T@O:4111111111111111}"), "Visa");
        let view = at(&d).item(&d.items[2]).unwrap();
        let Some(Data::Card(c)) = &view.data else {
            panic!("not a card")
        };
        assert_eq!(c.cardholder_name, "alice");

        let path = Path::new(r"C:\Vaults\home.kdbx");
        let p = at(&d).with_path(path);
        let r = |t: &str| p.resolve(&d.items[0], t).as_str().to_owned();
        assert_eq!(r("{DB_PATH}"), r"C:\Vaults\home.kdbx");
        assert_eq!(r("{DB_NAME}|{DB_BASENAME}|{DB_EXT}"), "home.kdbx|home|kdbx");
        if cfg!(windows) {
            assert_eq!(r("{DB_DIR}"), r"C:\Vaults");
        }
        assert_eq!(resolve(&d, 0, "{DB_NAME}"), "");
    }

    #[test]
    fn totp_is_the_current_code() {
        let mut d = doc();
        let secret = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
        if let Some(Data::Login(l)) = &mut d.items[0].data {
            l.totp = secret.into();
        }
        let code = passw0rd_tools::totp::Totp::parse(secret)
            .unwrap()
            .code_at(951_913_815)
            .unwrap()
            .0;
        assert_eq!(resolve(&d, 0, "{TOTP}"), code.as_str());
        assert_eq!(resolve(&d, 1, "{TOTP}"), "");
    }

    #[test]
    fn reference_detection() {
        assert!(has_reference("{REF:P@I:0123}"));
        assert!(has_reference("x{ref:u@t:Bank}y"));
        assert!(!has_reference("{REF:Q@I:0123}"));
        assert!(!has_reference("{REF:P@I:}"));
        assert!(!has_reference("plain"));
    }

    #[test]
    fn references_are_replaced_with_their_values() {
        let mut d = doc();
        let mut third = login(
            "aaaaaaaa-0000-0000-0000-000000000003",
            "Other",
            "{REF:U@I:aaaaaaaa000000000000000000000002}",
            "x{REF:P@I:00000000000000000000000000000009}",
            "",
        );
        third.fields = vec![field("Code", &format!("<{{REF:P@i:{BANK_HEX}}}>"), true)];
        d.items.push(third);
        let p = at(&d);
        let ids = |v: Vec<&Item>| v.iter().map(|i| i.name.clone()).collect::<Vec<_>>();
        assert_eq!(ids(p.referrers(BANK)), ["Bank (shared)", "Other"]);
        // By title, not UUID: KeePassXC doesn't count it either.
        assert_eq!(
            ids(p.referrers("aaaaaaaa-0000-0000-0000-000000000001")),
            [] as [String; 0]
        );

        let shared = p.inline(&d.items[1], BANK).unwrap();
        let l = login_of(&shared);
        assert_eq!(l.username, "alice");
        assert_eq!(l.password, "s3cret");
        // Not a reference by UUID: kept.
        assert_eq!(l.uris[0].uri, "{REF:A@T:Bank}");
        assert_eq!(shared.notes, "s3cret");

        let other = p.inline(&d.items[2], BANK).unwrap();
        assert_eq!(other.fields[0].value, "<s3cret>");
        // References to other entries stay.
        assert_eq!(
            login_of(&other).username,
            "{REF:U@I:aaaaaaaa000000000000000000000002}"
        );
        assert!(p.inline(&d.items[0], BANK).is_none());
        // The shared entry's username resolves through it to the bank's.
        let via = p
            .inline(&d.items[2], "aaaaaaaa-0000-0000-0000-000000000002")
            .unwrap();
        assert_eq!(login_of(&via).username, "alice");
    }
}
