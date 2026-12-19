//! The KDBX tree to and from Passw0rd's [`VaultDocument`], losslessly.
//!
//! * Groups become folders with "/" paths (folder id = group UUID); the root group's entries
//!   have no folder. Entries become items (item id = entry UUID).
//! * Entries in the recycle bin are trashed items (`deleted_date` = when they were moved);
//!   `DeletedObjects` are tombstones.
//! * Title / UserName / Password / URL / Notes, `KP2A_URL*` (more websites), `otp` (TOTP),
//!   KeePassXC's `KPEX_PASSKEY_*` (passkey) and attachments map to Passw0rd fields; every other
//!   string is a custom field (protected = hidden).
//! * Passw0rd-only data (item type, favorite, re-prompt, archive, URI match, field types) is
//!   kept in the entry's `CustomData` under `Passw0rd.*`.
//! * Everything else (icons, colors, tags, auto-type, expiry, history, the database's Meta,
//!   group settings, the recycle bin's groups) is kept as XML text in `extensions` and written
//!   back on save.

use std::collections::{HashMap, HashSet};

use passw0rd_crypto::{Zeroizing, b64, sha256};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{
    Attachment, BankAccount, Card, CustomField, CustomFieldType, DriversLicense, Fido2Credential,
    Folder, Identity, Item, Login, LoginUri, Passport, PasswordHistoryEntry, Reprompt, SecureNote,
    SshKey, Tombstone, TombstoneKind, VaultDocument,
};

use crate::format::Binary;
use crate::xml::{self, Element, Node};
use crate::{Result, VaultError, corrupt, time};

/// Item extensions.
pub const EXT_ENTRY: &str = "kdbx.xml";
pub const EXT_HISTORY: &str = "kdbx.history";
pub const EXT_INDEX: &str = "kdbx.index";
/// Trashed items: the recycle-bin group they are in (when not the bin itself).
pub const EXT_PARENT: &str = "kdbx.parent";
/// Document extensions.
pub const EXT_META: &str = "kdbx.meta";
pub const EXT_ROOT: &str = "kdbx.root";
pub const EXT_BIN: &str = "kdbx.bin";
pub const EXT_GROUP: &str = "kdbx.group.";

const ATTR_INDEX: &str = "p0.index";
const ATTR_PARENT: &str = "p0.parent";
const ATTR_INLINE: &str = "p0.inline";

const P0: &str = "Passw0rd.";
const P0_TYPE: &str = "Passw0rd.Type";
const P0_FAVORITE: &str = "Passw0rd.Favorite";
const P0_REPROMPT: &str = "Passw0rd.Reprompt";
const P0_ARCHIVED: &str = "Passw0rd.Archived";
const P0_URI_MATCH: &str = "Passw0rd.UriMatch";
const P0_AUTOFILL: &str = "Passw0rd.AutofillOnPageLoad";
const P0_FIELD_TYPES: &str = "Passw0rd.FieldTypes";
/// The custom fields' order (one key per line) when it isn't sorted: KeePass apps keep an
/// entry's strings sorted by name, so a save there would lose it.
const P0_FIELD_ORDER: &str = "Passw0rd.FieldOrder";
/// Attachment ids Passw0rd gave out ("id\tname" lines), so they survive a save.
const P0_ATTACHMENT_IDS: &str = "Passw0rd.AttachmentIds";
const P0_PK_RP_NAME: &str = "Passw0rd.PasskeyRpName";
const P0_PK_DISPLAY: &str = "Passw0rd.PasskeyUserDisplayName";
const P0_PK_COUNTER: &str = "Passw0rd.PasskeyCounter";
const P0_PK_CREATED: &str = "Passw0rd.PasskeyCreated";
const P0_PK_NOT_DISCOVERABLE: &str = "Passw0rd.PasskeyNotDiscoverable";

const KPEX_USERNAME: &str = "KPEX_PASSKEY_USERNAME";
const KPEX_CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
const KPEX_PRIVATE_KEY: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
const KPEX_RP: &str = "KPEX_PASSKEY_RELYING_PARTY";
const KPEX_USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const KPEX_FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
const KPEX_FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";

const ZERO_UUID: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
/// Bitwarden keeps five previous passwords; so does the derived history.
const PASSWORD_HISTORY_MAX: usize = 5;

/// Whether an extension key belongs to KeePass databases (dropped when an item leaves one).
#[must_use]
pub fn is_kdbx_extension(key: &str) -> bool {
    key.starts_with("kdbx.")
}

/// Whether `item` carries KeePass-only metadata (tags, colors, custom icons, override URL, or
/// custom auto-type sequences) that `.pw0vault` files do not store.
#[must_use]
pub fn has_kdbx_only_metadata(item: &Item) -> bool {
    let Some(entry) = ext_element(&item.extensions, EXT_ENTRY, "Entry") else {
        return false;
    };
    let non_empty = |name: &str| !entry.child_text(name).trim().is_empty();
    if non_empty("Tags")
        || non_empty("ForegroundColor")
        || non_empty("BackgroundColor")
        || non_empty("OverrideURL")
    {
        return true;
    }
    if let Some(icon) = entry.child("IconID") {
        let text = icon.text();
        let trimmed = text.trim();
        if !trimmed.is_empty() && trimmed != "0" {
            return true;
        }
    }
    if let Some(custom_icon) = entry.child("CustomIconUUID") {
        let text = custom_icon.text();
        let trimmed = text.trim();
        if !trimmed.is_empty() && trimmed != ZERO_UUID {
            return true;
        }
    }
    if let Some(at) = entry.child("AutoType")
        && (!at.child_text("DefaultSequence").trim().is_empty()
            || at.children_named("Association").next().is_some())
    {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------------------------
// Ids and small helpers

/// `8-4-4-4-12` lowercase text of a UUID.
#[must_use]
pub fn uuid_text(u: &[u8; 16]) -> String {
    let h: String = u.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn uuid_from_b64(s: &str) -> Option<[u8; 16]> {
    let raw = b64::decode(s.trim())?;
    raw.as_slice().try_into().ok()
}

fn id_from_b64(s: &str) -> Option<String> {
    uuid_from_b64(s)
        .filter(|u| *u != [0u8; 16])
        .map(|u| uuid_text(&u))
}

/// The 16 bytes behind an id: the UUID itself, or (for ids that are not UUIDs) a hash of it.
#[must_use]
pub fn uuid_of(id: &str) -> [u8; 16] {
    let hex: Vec<u8> = id.bytes().filter(|&b| b != b'-').collect();
    if hex.len() == 32 && hex.iter().all(u8::is_ascii_hexdigit) {
        let mut u = [0u8; 16];
        for (i, pair) in hex.chunks(2).enumerate() {
            let s = std::str::from_utf8(pair).unwrap_or("00");
            u[i] = u8::from_str_radix(s, 16).unwrap_or(0);
        }
        return u;
    }
    let h = sha256(format!("passw0rd:{id}").as_bytes());
    let mut u = [0u8; 16];
    u.copy_from_slice(&h[..16]);
    u
}

fn b64_id(id: &str) -> String {
    b64::encode(&uuid_of(id))
}

fn el_time(el: Option<&Element>, name: &str) -> Option<i64> {
    el?.child(name).and_then(|c| time::decode(&c.text()))
}

fn is_true(s: &str) -> bool {
    s.trim().eq_ignore_ascii_case("true") || s.trim() == "1"
}

fn custom_data(e: &Element) -> Vec<(String, String)> {
    e.child("CustomData")
        .map(|cd| {
            cd.children_named("Item")
                .map(|i| (i.child_text("Key"), i.child_text("Value")))
                .collect()
        })
        .unwrap_or_default()
}

/// Moves the named children to the end, in the given order.
fn move_to_end(el: &mut Element, names: &[&str]) {
    for name in names {
        let (moved, kept): (Vec<Node>, Vec<Node>) = std::mem::take(&mut el.children)
            .into_iter()
            .partition(|n| matches!(n, Node::Element(e) if e.name == *name));
        el.children = kept;
        el.children.extend(moved);
    }
}

fn remove_named(el: &mut Element, names: &[&str]) {
    el.children
        .retain(|n| !matches!(n, Node::Element(e) if names.contains(&e.name.as_str())));
}

pub(crate) fn ext_element(map: &HashMap<String, String>, key: &str, name: &str) -> Option<Element> {
    map.get(key)
        .and_then(|t| xml::parse_plain(t).ok())
        .filter(|e| e.name == name)
}

// ---------------------------------------------------------------------------------------------
// Typed items as strings

/// A typed item's field: its KeePass string name, the field, and whether it is secret (protected).
pub(crate) type Field<T> = (&'static str, fn(&mut T) -> &mut String, bool);

pub(crate) const CARD: &[Field<Card>] = &[
    ("Cardholder Name", |c| &mut c.cardholder_name, false),
    ("Brand", |c| &mut c.brand, false),
    ("Card Number", |c| &mut c.number, true),
    ("Expiration Month", |c| &mut c.exp_month, false),
    ("Expiration Year", |c| &mut c.exp_year, false),
    ("Security Code", |c| &mut c.code, true),
];

pub(crate) const IDENTITY: &[Field<Identity>] = &[
    ("Identity Title", |i| &mut i.title, false),
    ("First Name", |i| &mut i.first_name, false),
    ("Middle Name", |i| &mut i.middle_name, false),
    ("Last Name", |i| &mut i.last_name, false),
    ("Address 1", |i| &mut i.address1, false),
    ("Address 2", |i| &mut i.address2, false),
    ("Address 3", |i| &mut i.address3, false),
    ("City", |i| &mut i.city, false),
    ("State", |i| &mut i.state, false),
    ("Postal Code", |i| &mut i.postal_code, false),
    ("Country", |i| &mut i.country, false),
    ("Company", |i| &mut i.company, false),
    ("Email", |i| &mut i.email, false),
    ("Phone", |i| &mut i.phone, false),
    ("SSN", |i| &mut i.ssn, true),
    ("Passport Number", |i| &mut i.passport_number, true),
    ("License Number", |i| &mut i.license_number, true),
];

pub(crate) const SSH_KEY: &[Field<SshKey>] = &[
    ("Private Key", |k| &mut k.private_key, true),
    ("Public Key", |k| &mut k.public_key, false),
    ("Fingerprint", |k| &mut k.fingerprint, false),
];

pub(crate) const BANK: &[Field<BankAccount>] = &[
    ("Bank Name", |b| &mut b.bank_name, false),
    ("Name on Account", |b| &mut b.name_on_account, false),
    ("Account Type", |b| &mut b.account_type, false),
    ("Account Number", |b| &mut b.account_number, true),
    ("Routing Number", |b| &mut b.routing_number, false),
    ("Branch Number", |b| &mut b.branch_number, false),
    ("PIN", |b| &mut b.pin, true),
    ("SWIFT Code", |b| &mut b.swift_code, false),
    ("IBAN", |b| &mut b.iban, true),
    ("Bank Contact Phone", |b| &mut b.bank_contact_phone, false),
];

pub(crate) const LICENSE: &[Field<DriversLicense>] = &[
    ("First Name", |d| &mut d.first_name, false),
    ("Middle Name", |d| &mut d.middle_name, false),
    ("Last Name", |d| &mut d.last_name, false),
    ("Date of Birth", |d| &mut d.date_of_birth, false),
    ("License Number", |d| &mut d.license_number, true),
    ("Issuing Country", |d| &mut d.issuing_country, false),
    ("Issuing State", |d| &mut d.issuing_state, false),
    ("Issue Date", |d| &mut d.issue_date, false),
    ("Issuing Authority", |d| &mut d.issuing_authority, false),
    ("Expiration Date", |d| &mut d.expiration_date, false),
    ("License Class", |d| &mut d.license_class, false),
];

pub(crate) const PASSPORT: &[Field<Passport>] = &[
    ("Surname", |p| &mut p.surname, false),
    ("Given Name", |p| &mut p.given_name, false),
    ("Date of Birth", |p| &mut p.date_of_birth, false),
    ("Sex", |p| &mut p.sex, false),
    ("Birth Place", |p| &mut p.birth_place, false),
    ("Nationality", |p| &mut p.nationality, false),
    ("Passport Number", |p| &mut p.passport_number, true),
    ("Passport Type", |p| &mut p.passport_type, false),
    ("Issuing Country", |p| &mut p.issuing_country, false),
    ("Issuing Authority", |p| &mut p.issuing_authority, false),
    ("Issue Date", |p| &mut p.issue_date, false),
    ("Expiration Date", |p| &mut p.expiration_date, false),
    (
        "National ID Number",
        |p| &mut p.national_identification_number,
        true,
    ),
];

fn read_table<T: Default>(table: &[Field<T>], s: &mut Strings) -> T {
    let mut v = T::default();
    for (key, get, _) in table {
        if let Some((value, _)) = s.take(key) {
            *get(&mut v) = value;
        }
    }
    v
}

fn write_table<T: Clone>(table: &[Field<T>], value: &T, out: &mut StringsOut) {
    let mut v = value.clone();
    for (key, get, protected) in table {
        let s = get(&mut v);
        if !s.is_empty() {
            out.push(key, s, *protected);
        }
    }
}

fn type_name(data: &Data) -> &'static str {
    match data {
        Data::Login(_) => "",
        Data::SecureNote(_) => "secure-note",
        Data::Card(_) => "card",
        Data::Identity(_) => "identity",
        Data::SshKey(_) => "ssh-key",
        Data::BankAccount(_) => "bank-account",
        Data::DriversLicense(_) => "drivers-license",
        Data::Passport(_) => "passport",
    }
}

// ---------------------------------------------------------------------------------------------
// Reading

/// An entry's strings, consumed as they are mapped.
struct Strings {
    list: Vec<(String, String, bool)>,
    used: Vec<bool>,
}

impl Strings {
    fn of(e: &Element) -> Self {
        let list: Vec<(String, String, bool)> = e
            .children_named("String")
            .map(|s| {
                let key = s.child_text("Key");
                match s.child("Value") {
                    Some(v) => {
                        let protected = v.is_protected()
                            || v.attr("ProtectInMemory")
                                .is_some_and(|p| p.eq_ignore_ascii_case("true"))
                            || v.children.iter().any(|n| matches!(n, Node::Protected(_)));
                        (key, v.text(), protected)
                    }
                    None => (key, String::new(), false),
                }
            })
            .collect();
        let used = vec![false; list.len()];
        Self { list, used }
    }

    fn peek(&self, key: &str) -> Option<&str> {
        self.list
            .iter()
            .zip(&self.used)
            .find(|((k, _, _), u)| k == key && !**u)
            .map(|((_, v, _), _)| v.as_str())
    }

    fn take(&mut self, key: &str) -> Option<(String, bool)> {
        let i = self
            .list
            .iter()
            .zip(&self.used)
            .position(|((k, _, _), u)| k == key && !*u)?;
        self.used[i] = true;
        Some((self.list[i].1.clone(), self.list[i].2))
    }

    fn take_value(&mut self, key: &str) -> String {
        self.take(key).map(|v| v.0).unwrap_or_default()
    }

    fn rest(&mut self) -> Vec<(String, String, bool)> {
        let mut out = Vec::new();
        for (i, item) in self.list.iter().enumerate() {
            if !self.used[i] {
                out.push(item.clone());
            }
        }
        self.used.iter_mut().for_each(|u| *u = true);
        out
    }
}

/// TOTP from KeePass 2's `TimeOtp-*` or KeePassXC's legacy `TOTP Seed` fields (which stay
/// custom fields).
fn derived_totp(get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    if let Some(secret) = get("TimeOtp-Secret-Base32") {
        let secret: String = secret.chars().filter(|c| !c.is_whitespace()).collect();
        if secret.is_empty() {
            return None;
        }
        let mut uri = format!("otpauth://totp/KeePass?secret={secret}");
        if let Some(p) = get("TimeOtp-Period").filter(|p| !p.trim().is_empty()) {
            uri.push_str(&format!("&period={}", p.trim()));
        }
        if let Some(d) = get("TimeOtp-Length").filter(|d| !d.trim().is_empty()) {
            uri.push_str(&format!("&digits={}", d.trim()));
        }
        if let Some(a) = get("TimeOtp-Algorithm") {
            let alg = match a.trim().to_ascii_uppercase().as_str() {
                "HMAC-SHA-256" => Some("SHA256"),
                "HMAC-SHA-512" => Some("SHA512"),
                _ => None,
            };
            if let Some(alg) = alg {
                uri.push_str(&format!("&algorithm={alg}"));
            }
        }
        return Some(uri);
    }
    let seed = get("TOTP Seed")?;
    let seed = seed.trim();
    if seed.is_empty() {
        return None;
    }
    if seed.to_ascii_lowercase().starts_with("otpauth://") {
        return Some(seed.to_owned());
    }
    let settings = get("TOTP Settings").unwrap_or_default();
    let mut parts = settings.split(';');
    let period = parts.next().map(str::trim).filter(|p| !p.is_empty());
    let digits = parts.next().map(str::trim).filter(|d| !d.is_empty());
    let secret: String = seed.chars().filter(|c| !c.is_whitespace()).collect();
    if digits == Some("S") {
        return Some(format!("steam://{secret}"));
    }
    let mut uri = format!("otpauth://totp/KeePass?secret={secret}");
    if let Some(p) = period {
        uri.push_str(&format!("&period={p}"));
    }
    if let Some(d) = digits {
        uri.push_str(&format!("&digits={d}"));
    }
    Some(uri)
}

fn pem_to_der(pem: &str) -> Option<Zeroizing<Vec<u8>>> {
    let body: String = pem
        .lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    let body = Zeroizing::new(body);
    b64::decode(&body).filter(|d| !d.is_empty())
}

fn der_to_pem(der: &[u8]) -> Zeroizing<String> {
    let body = Zeroizing::new(b64::encode(der));
    let mut pem = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
    for chunk in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

/// Reads one definite-length DER TLV `(tag, value, rest)`.
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, mut rest) = rest.split_first()?;
    let len = if first_len < 0x80 {
        usize::from(first_len)
    } else {
        let octets = usize::from(first_len & 0x7f);
        if octets == 0 || octets > 4 || rest.len() < octets {
            return None;
        }
        let mut n = 0usize;
        for &b in &rest[..octets] {
            n = (n << 8) | usize::from(b);
        }
        rest = &rest[octets..];
        n
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Extracts the `AlgorithmIdentifier` contents from a PKCS#8 `PrivateKeyInfo` DER sequence:
/// `SEQUENCE { version INTEGER, privateKeyAlgorithm SEQUENCE { algorithm OID, parameters ANY }, ... }`.
fn pkcs8_algorithm_id(der: &[u8]) -> Option<&[u8]> {
    let (0x30, body, _) = der_tlv(der)? else {
        return None;
    };
    let (0x02, _, rest) = der_tlv(body)? else {
        return None;
    };
    let (0x30, alg_id, _) = der_tlv(rest)? else {
        return None;
    };
    Some(alg_id)
}

/// Bitwarden's algorithm / curve names for a PKCS#8 key (parsed strictly from the PKCS#8
/// `AlgorithmIdentifier` TLV, never scanning private scalar bytes).
fn key_algorithm(der: &[u8]) -> (&'static str, &'static str) {
    const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    const P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
    const P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
    const ED25519: &[u8] = &[0x2B, 0x65, 0x70];
    const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    let Some(alg_id) = pkcs8_algorithm_id(der) else {
        return ("", "");
    };
    let Some((0x06, oid, params)) = der_tlv(alg_id) else {
        return ("", "");
    };
    match oid {
        EC_PUBLIC_KEY => {
            let curve = match der_tlv(params) {
                Some((0x06, P256, _)) => "P-256",
                Some((0x06, P384, _)) => "P-384",
                Some((0x06, P521, _)) => "P-521",
                _ => "",
            };
            ("ECDSA", curve)
        }
        ED25519 => ("EdDSA", "Ed25519"),
        RSA => ("RSA", ""),
        _ => ("", ""),
    }
}

/// Bitwarden's credential id text (UUID for 16-byte ids, else `b64.` + base64url).
fn credential_id_text(raw: &[u8]) -> String {
    match <[u8; 16]>::try_from(raw) {
        Ok(u) => uuid_text(&u),
        Err(_) => format!("b64.{}", b64::encode_url_unpadded(raw)),
    }
}

fn credential_id_raw(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix("b64.") {
        return b64::decode_lenient(rest)
            .map(|v| v.to_vec())
            .filter(|v| !v.is_empty());
    }
    let bytes = text.as_bytes();
    let hex: Vec<u8> = if bytes.len() == 36 && [8, 13, 18, 23].iter().all(|&i| bytes[i] == b'-') {
        bytes
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| (![8, 13, 18, 23].contains(&i)).then_some(b))
            .collect()
    } else if bytes.len() == 32 {
        bytes.to_vec()
    } else {
        return None;
    };
    if hex.len() == 32 && hex.iter().all(u8::is_ascii_hexdigit) {
        return Some(uuid_of(text).to_vec());
    }
    None
}

fn read_passkey(
    s: &mut Strings,
    p0: &HashMap<String, String>,
    created: i64,
) -> Option<Fido2Credential> {
    s.peek(KPEX_PRIVATE_KEY)?;
    let pem = s.take_value(KPEX_PRIVATE_KEY);
    let der = pem_to_der(&pem)?;
    let id_text = s.take_value(KPEX_CREDENTIAL_ID);
    let raw_id = b64::decode_lenient(&id_text).filter(|v| !v.is_empty())?;
    let (alg, curve) = key_algorithm(&der);
    for k in [KPEX_FLAG_BE, KPEX_FLAG_BS] {
        s.take(k);
    }
    Some(Fido2Credential {
        credential_id: credential_id_text(&raw_id),
        key_type: "public-key".into(),
        key_algorithm: alg.into(),
        key_curve: curve.into(),
        key_value: b64::encode_url_unpadded(&der),
        rp_id: s.take_value(KPEX_RP),
        user_handle: s.take_value(KPEX_USER_HANDLE).trim().to_owned(),
        user_name: s.take_value(KPEX_USERNAME),
        counter: p0
            .get(P0_PK_COUNTER)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0),
        rp_name: p0.get(P0_PK_RP_NAME).cloned().unwrap_or_default(),
        user_display_name: p0.get(P0_PK_DISPLAY).cloned().unwrap_or_default(),
        discoverable: !p0.contains_key(P0_PK_NOT_DISCOVERABLE),
        creation_date: p0
            .get(P0_PK_CREATED)
            .and_then(|c| c.parse().ok())
            .unwrap_or(created),
    })
}

/// A previous version of an entry: when it was saved, and its password.
struct Version {
    modified: i64,
    password: String,
}

fn read_login(
    s: &mut Strings,
    p0: &HashMap<String, String>,
    versions: &[Version],
    created: i64,
    modified: i64,
) -> Login {
    let username = s.take_value("UserName");
    let password = s.take_value("Password");
    let mut uris = vec![s.take_value("URL")];
    // KeePassXC / Keepass2Android extra URLs: KP2A_URL, KP2A_URL_1, KP2A_URL_2, ...
    let mut extra: Vec<(u32, String)> = Vec::new();
    loop {
        let next = s
            .list
            .iter()
            .zip(&s.used)
            .find(|((k, _, _), u)| !**u && extra_url_index(k).is_some())
            .map(|((k, _, _), _)| k.clone());
        let Some(key) = next else { break };
        let index = extra_url_index(&key).unwrap_or(0);
        extra.push((index, s.take_value(&key)));
    }
    extra.sort_by_key(|(i, _)| *i);
    uris.extend(extra.into_iter().map(|(_, u)| u));
    if uris.len() == 1 && uris[0].is_empty() {
        uris.clear();
    }
    let matches: Vec<i32> = p0
        .get(P0_URI_MATCH)
        .map(|m| {
            m.split(',')
                .map(|v| v.trim().parse().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default();
    let uris = uris
        .into_iter()
        .enumerate()
        .map(|(i, uri)| LoginUri {
            uri,
            r#match: matches.get(i).copied().unwrap_or(0),
        })
        .collect();

    let totp = match s.take("otp") {
        Some((v, _)) => v,
        None => derived_totp(&|k| s.peek(k).map(str::to_owned)).unwrap_or_default(),
    };
    let fido2_credentials = read_passkey(s, p0, created).into_iter().collect();

    // When the current password was set: the oldest version in the newest run that has it.
    let mut revision = modified;
    for v in versions.iter().rev() {
        if v.password != password {
            break;
        }
        revision = v.modified;
    }
    Login {
        username,
        password,
        password_revision_date: if revision > 0 { revision } else { created },
        totp,
        uris,
        fido2_credentials,
        autofill_on_page_load: p0.get(P0_AUTOFILL).is_some_and(|v| is_true(v)),
    }
}

fn extra_url_index(key: &str) -> Option<u32> {
    let rest = key.strip_prefix("KP2A_URL")?;
    if rest.is_empty() {
        return Some(0);
    }
    rest.strip_prefix('_')?.parse::<u32>().ok().map(|n| n + 1)
}

fn parse_field_types(text: Option<&String>) -> HashMap<String, (i32, u32)> {
    let mut out = HashMap::new();
    for line in text.map(String::as_str).unwrap_or("").lines() {
        let Some((kind, name)) = line.split_once('\t') else {
            continue;
        };
        let (t, linked) = kind.split_once(':').unwrap_or((kind, "0"));
        if let (Ok(t), Ok(linked)) = (t.parse(), linked.parse()) {
            out.insert(name.to_owned(), (t, linked));
        }
    }
    out
}

/// Stable id of an attachment (name and content), so re-reading keeps it.
fn attachment_id(name: &str, data: &[u8]) -> String {
    let mut buf = Vec::with_capacity(name.len() + 1 + 32);
    buf.extend_from_slice(name.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&sha256(data));
    let h = sha256(&buf);
    let mut u = [0u8; 16];
    u.copy_from_slice(&h[..16]);
    uuid_text(&u)
}

fn binary_value(v: &Element, pool: &[Binary]) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(r) = v.attr("Ref") {
        let i: usize = r
            .trim()
            .parse()
            .map_err(|_| corrupt("attachment reference"))?;
        return pool
            .get(i)
            .map(|b| b.data.clone())
            .ok_or_else(|| corrupt("attachment reference"));
    }
    if let Some(Node::Protected(p)) = v.children.first() {
        return Ok(p.clone());
    }
    let t: String = v.text().chars().filter(|c| !c.is_whitespace()).collect();
    if t.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    b64::decode(&t).ok_or_else(|| corrupt("attachment"))
}

/// Replaces pool references in an entry with the content (for history kept in `extensions`).
fn inline_binaries(entry: &mut Element, pool: &[Binary]) -> Result<()> {
    for b in entry.elements_mut().filter(|c| c.name == "Binary") {
        if let Some(v) = b.child_mut("Value")
            && v.attr("Ref").is_some()
        {
            let data = binary_value(v, pool)?;
            let mut nv = Element::new("Value");
            nv.set_attr(ATTR_INLINE, "True");
            nv.children.push(Node::Text(b64::encode(&data)));
            *v = nv;
        }
    }
    Ok(())
}

/// Turns inlined history attachments back into pool references.
fn pool_binaries(entry: &mut Element, bins: &mut BinOut<'_>) -> Result<()> {
    for b in entry.elements_mut().filter(|c| c.name == "Binary") {
        if let Some(v) = b.child_mut("Value")
            && v.attr(ATTR_INLINE).is_some()
        {
            let data = b64::decode(v.text().trim()).ok_or_else(|| corrupt("attachment"))?;
            *v = bins.value(&data);
        }
    }
    Ok(())
}

fn read_entry(e: &Element, pool: &[Binary]) -> Result<Item> {
    let uuid = e
        .child("UUID")
        .and_then(|u| uuid_from_b64(&u.text()))
        .ok_or_else(|| corrupt("entry UUID"))?;
    let mut s = Strings::of(e);
    let p0: HashMap<String, String> = custom_data(e)
        .into_iter()
        .filter(|(k, _)| k.starts_with(P0))
        .collect();
    let times = e.child("Times");
    let created = el_time(times, "CreationTime").unwrap_or(0);
    let modified = el_time(times, "LastModificationTime").unwrap_or(created);
    let expires = times
        .and_then(|t| t.child("Expires"))
        .is_some_and(|x| is_true(&x.text()));
    // 0 means "never"; an expiry at the epoch itself is a millisecond later.
    let expiry_date = if expires {
        el_time(times, "ExpiryTime").map_or(0, |t| if t == 0 { 1 } else { t })
    } else {
        0
    };
    let history = e.child("History");
    let versions: Vec<Version> = history
        .map(|h| {
            h.children_named("Entry")
                .map(|v| Version {
                    modified: el_time(v.child("Times"), "LastModificationTime").unwrap_or(0),
                    password: Strings::of(v).take_value("Password"),
                })
                .collect()
        })
        .unwrap_or_default();

    let name = s.take_value("Title");
    let notes = s.take_value("Notes");
    let kind = p0.get(P0_TYPE).map(String::as_str).unwrap_or("");
    let data = match kind {
        "secure-note" => Data::SecureNote(SecureNote {}),
        "card" => Data::Card(read_table(CARD, &mut s)),
        "identity" => {
            let mut i: Identity = read_table(IDENTITY, &mut s);
            i.username = s.take_value("UserName");
            Data::Identity(i)
        }
        "ssh-key" => Data::SshKey(read_table(SSH_KEY, &mut s)),
        "bank-account" => Data::BankAccount(read_table(BANK, &mut s)),
        "drivers-license" => Data::DriversLicense(read_table(LICENSE, &mut s)),
        "passport" => Data::Passport(read_table(PASSPORT, &mut s)),
        _ => Data::Login(read_login(&mut s, &p0, &versions, created, modified)),
    };
    let mut fields = Vec::new();
    if !matches!(data, Data::Login(_)) {
        // Standard strings the item type has no place for (edited in KeePass) stay visible.
        for key in ["UserName", "Password", "URL"] {
            if let Some((v, p)) = s.take(key)
                && !v.is_empty()
            {
                let hidden = p || key == "Password";
                fields.push(CustomField {
                    name: key.into(),
                    value: v,
                    r#type: if hidden {
                        CustomFieldType::Hidden
                    } else {
                        CustomFieldType::Text
                    } as i32,
                    linked_id: 0,
                });
            }
        }
    }
    let types = parse_field_types(p0.get(P0_FIELD_TYPES));
    for (key, value, protected) in s.rest() {
        let default = if protected {
            CustomFieldType::Hidden
        } else {
            CustomFieldType::Text
        } as i32;
        let (t, linked_id) = types.get(&key).copied().unwrap_or((default, 0));
        fields.push(CustomField {
            name: key,
            value,
            r#type: t,
            linked_id,
        });
    }
    if let Some(order) = p0.get(P0_FIELD_ORDER) {
        let pos: HashMap<&str, usize> = order.lines().enumerate().map(|(i, k)| (k, i)).collect();
        // Fields added elsewhere keep their order, after the known ones.
        fields.sort_by_key(|f| pos.get(f.name.as_str()).copied().unwrap_or(usize::MAX));
    }

    let given_ids: HashMap<&str, &str> = p0
        .get(P0_ATTACHMENT_IDS)
        .map(|v| {
            v.lines()
                .filter_map(|l| l.split_once('\t'))
                .map(|(i, n)| (n, i))
                .collect()
        })
        .unwrap_or_default();
    let mut attachments = Vec::new();
    for b in e.children_named("Binary") {
        let file_name = b.child_text("Key");
        let data = match b.child("Value") {
            Some(v) => binary_value(v, pool)?,
            None => Zeroizing::new(Vec::new()),
        };
        let id = match given_ids.get(file_name.as_str()) {
            Some(&id) if !id.is_empty() => id.to_owned(),
            _ => attachment_id(&file_name, &data),
        };
        attachments.push(Attachment {
            id,
            file_name,
            size: data.len() as u64,
            data: data.to_vec(),
        });
    }

    // Previous passwords, newest first.
    let mut password_history = Vec::new();
    if let Data::Login(l) = &data {
        let mut seen: HashSet<&str> = HashSet::from([l.password.as_str(), ""]);
        for v in versions.iter().rev() {
            if seen.insert(v.password.as_str()) {
                password_history.push(PasswordHistoryEntry {
                    password: v.password.clone(),
                    last_used_date: v.modified,
                });
            }
            if password_history.len() == PASSWORD_HISTORY_MAX {
                break;
            }
        }
    }

    let mut extensions = HashMap::new();
    if let Some(h) = history {
        let mut h = h.clone();
        for v in h.elements_mut() {
            inline_binaries(v, pool)?;
        }
        if h.elements().next().is_some() {
            extensions.insert(EXT_HISTORY.to_owned(), xml::to_store(&h));
        }
    }
    let mut t = e.clone();
    remove_named(&mut t, &["UUID", "String", "Binary", "History"]);
    if let Some(times) = t.child_mut("Times") {
        remove_named(times, &["CreationTime", "LastModificationTime"]);
    }
    if let Some(cd) = t.child_mut("CustomData") {
        cd.children
            .retain(|n| !matches!(n, Node::Element(i) if i.child_text("Key").starts_with(P0)));
        if cd.children.is_empty() {
            t.remove_children("CustomData");
        }
    }
    move_to_end(&mut t, &["AutoType", "CustomData"]);
    extensions.insert(EXT_ENTRY.to_owned(), xml::to_store(&t));

    Ok(Item {
        id: uuid_text(&uuid),
        name,
        notes,
        favorite: p0.get(P0_FAVORITE).is_some_and(|v| is_true(v)),
        folder_id: String::new(),
        reprompt: if p0.get(P0_REPROMPT).is_some_and(|v| is_true(v)) {
            Reprompt::Password as i32
        } else {
            Reprompt::None as i32
        },
        creation_date: created,
        revision_date: modified,
        deleted_date: 0,
        data: Some(data),
        fields,
        password_history,
        attachments,
        extensions,
        organization_id: String::new(),
        collection_ids: Vec::new(),
        archived_date: p0
            .get(P0_ARCHIVED)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        expiry_date,
    })
}

/// A group's own settings, without its entries and subgroups.
fn group_template(g: &Element) -> Element {
    let mut t = g.clone();
    remove_named(&mut t, &["Entry", "Group"]);
    t
}

/// The recycle bin's subtree without entries.
fn bin_skeleton(g: &Element) -> Element {
    let mut t = g.clone();
    t.remove_children("Entry");
    for c in t.elements_mut().filter(|c| c.name == "Group") {
        *c = bin_skeleton(c);
    }
    t
}

struct ReadCtx<'a> {
    pool: &'a [Binary],
    bin: Option<[u8; 16]>,
    doc: VaultDocument,
    /// Trashed items and the group they were deleted from.
    trashed: Vec<(usize, Option<String>)>,
}

fn walk(g: &Element, folder: Option<&str>, path: &str, ctx: &mut ReadCtx<'_>) -> Result<()> {
    for (i, e) in g.children_named("Entry").enumerate() {
        let mut item = read_entry(e, ctx.pool)?;
        item.folder_id = folder.unwrap_or("").to_owned();
        item.extensions.insert(EXT_INDEX.into(), i.to_string());
        ctx.doc.items.push(item);
    }
    for (i, c) in g.children_named("Group").enumerate() {
        let uuid = c
            .child("UUID")
            .and_then(|u| uuid_from_b64(&u.text()))
            .ok_or_else(|| corrupt("group UUID"))?;
        if Some(uuid) == ctx.bin {
            let mut skeleton = bin_skeleton(c);
            skeleton.set_attr(ATTR_INDEX, &i.to_string());
            ctx.doc
                .extensions
                .insert(EXT_BIN.into(), xml::to_store(&skeleton));
            read_bin(c, c, ctx)?;
            continue;
        }
        let id = uuid_text(&uuid);
        let name = c.child_text("Name");
        let full = if path.is_empty() {
            name
        } else {
            format!("{path}/{name}")
        };
        ctx.doc.folders.push(Folder {
            id: id.clone(),
            name: full.clone(),
            revision_date: el_time(c.child("Times"), "LastModificationTime").unwrap_or(0),
        });
        let mut t = group_template(c);
        t.set_attr(ATTR_INDEX, &i.to_string());
        t.set_attr(ATTR_PARENT, folder.unwrap_or(""));
        ctx.doc
            .extensions
            .insert(format!("{EXT_GROUP}{id}"), xml::to_store(&t));
        walk(c, Some(&id), &full, ctx)?;
    }
    Ok(())
}

fn read_bin(g: &Element, bin: &Element, ctx: &mut ReadCtx<'_>) -> Result<()> {
    let in_subgroup = !std::ptr::eq(g, bin);
    let gid = g
        .child("UUID")
        .and_then(|u| id_from_b64(&u.text()))
        .unwrap_or_default();
    for (i, e) in g.children_named("Entry").enumerate() {
        let mut item = read_entry(e, ctx.pool)?;
        let times = e.child("Times");
        let moved = el_time(times, "LocationChanged").unwrap_or(0);
        item.deleted_date = if moved > 0 {
            moved
        } else if item.revision_date > 0 {
            item.revision_date
        } else {
            1
        };
        item.extensions.insert(EXT_INDEX.into(), i.to_string());
        if in_subgroup {
            item.extensions.insert(EXT_PARENT.into(), gid.clone());
        }
        let previous = e
            .child("PreviousParentGroup")
            .and_then(|p| id_from_b64(&p.text()));
        ctx.trashed.push((ctx.doc.items.len(), previous));
        ctx.doc.items.push(item);
    }
    for c in g.children_named("Group") {
        read_bin(c, bin, ctx)?;
    }
    Ok(())
}

/// The Passw0rd document for a KDBX tree.
pub fn to_document(root: &Element, pool: &[Binary]) -> Result<VaultDocument> {
    let meta = root.child("Meta").ok_or_else(|| corrupt("XML Meta"))?;
    let tree = root.child("Root").ok_or_else(|| corrupt("XML Root"))?;
    let top = tree
        .child("Group")
        .ok_or_else(|| corrupt("XML root group"))?;
    let bin = meta
        .child("RecycleBinUUID")
        .and_then(|u| uuid_from_b64(&u.text()))
        .filter(|u| *u != [0u8; 16]);
    let mut ctx = ReadCtx {
        pool,
        bin,
        doc: VaultDocument {
            name: meta.child_text("DatabaseName"),
            created: el_time(top.child("Times"), "CreationTime").unwrap_or(0),
            ..VaultDocument::default()
        },
        trashed: Vec::new(),
    };
    ctx.doc
        .extensions
        .insert(EXT_META.into(), xml::to_store(meta));
    ctx.doc
        .extensions
        .insert(EXT_ROOT.into(), xml::to_store(&group_template(top)));
    walk(top, None, "", &mut ctx)?;
    let folders: HashSet<String> = ctx.doc.folders.iter().map(|f| f.id.clone()).collect();
    for (i, previous) in std::mem::take(&mut ctx.trashed) {
        if let Some(p) = previous.filter(|p| folders.contains(p)) {
            ctx.doc.items[i].folder_id = p;
        }
    }
    if let Some(deleted) = tree.child("DeletedObjects") {
        for d in deleted.children_named("DeletedObject") {
            if let Some(id) = d.child("UUID").and_then(|u| id_from_b64(&u.text())) {
                ctx.doc.tombstones.push(Tombstone {
                    id,
                    deleted_at: el_time(Some(d), "DeletionTime").unwrap_or(0),
                    kind: 0,
                });
            }
        }
    }
    Ok(ctx.doc)
}

// ---------------------------------------------------------------------------------------------
// Writing

/// Meta's `MemoryProtection`: which standard strings are written protected.
#[derive(Debug, Clone, Copy)]
struct Protection {
    title: bool,
    username: bool,
    password: bool,
    url: bool,
    notes: bool,
}

impl Protection {
    /// KeePass's defaults: only passwords are protected.
    const DEFAULT: Self = Self {
        title: false,
        username: false,
        password: true,
        url: false,
        notes: false,
    };

    fn of(meta: &Element) -> Self {
        let mp = meta.child("MemoryProtection");
        let flag = |name: &str, default: bool| {
            mp.and_then(|m| m.child(name))
                .map_or(default, |e| is_true(&e.text()))
        };
        let d = Self::DEFAULT;
        Self {
            title: flag("ProtectTitle", d.title),
            username: flag("ProtectUserName", d.username),
            password: flag("ProtectPassword", d.password),
            url: flag("ProtectURL", d.url),
            notes: flag("ProtectNotes", d.notes),
        }
    }
}

/// Where attachment contents go: the database's pool, inline (history in `extensions`), or
/// nowhere (when only an entry's strings are wanted).
enum BinOut<'a> {
    Pool {
        list: &'a mut Vec<Binary>,
        index: &'a mut HashMap<[u8; 32], usize>,
    },
    Inline,
    Skip,
}

impl BinOut<'_> {
    fn value(&mut self, data: &[u8]) -> Element {
        let mut v = Element::new("Value");
        match self {
            Self::Pool { list, index } => {
                let h = sha256(data);
                let i = *index.entry(h).or_insert_with(|| {
                    list.push(Binary {
                        protected: true,
                        data: Zeroizing::new(data.to_vec()),
                    });
                    list.len() - 1
                });
                v.set_attr("Ref", &i.to_string());
            }
            Self::Inline => {
                v.set_attr(ATTR_INLINE, "True");
                v.children.push(Node::Text(b64::encode(data)));
            }
            Self::Skip => {}
        }
        v
    }
}

/// An entry's strings in writing order, with unique keys.
#[derive(Default)]
struct StringsOut {
    els: Vec<(String, Element)>,
}

impl StringsOut {
    fn index(&self, key: &str) -> Option<usize> {
        self.els.iter().position(|(k, _)| k == key)
    }

    fn element(key: &str, value: &str, protected: bool) -> Element {
        let v = if protected {
            Element::protected_el("Value", value.as_bytes())
        } else {
            Element::text_el("Value", value)
        };
        Element::new("String")
            .with(Element::text_el("Key", key))
            .with(v)
    }

    /// Adds `key`, renamed "key (2)", "key (3)", ... if it is taken. Returns the key used.
    fn push(&mut self, key: &str, value: &str, protected: bool) -> String {
        let base = if key.trim().is_empty() { "Field" } else { key };
        let mut name = base.to_owned();
        let mut n = 2;
        while self.index(&name).is_some() {
            name = format!("{base} ({n})");
            n += 1;
        }
        self.els
            .push((name.clone(), Self::element(&name, value, protected)));
        name
    }

    /// Fills an empty standard string (non-login items) instead of adding a renamed copy.
    fn fill_or_push(&mut self, key: &str, value: &str, protected: bool) -> String {
        if ["UserName", "Password", "URL"].contains(&key)
            && let Some(i) = self.index(key)
            && self.els[i]
                .1
                .child("Value")
                .is_some_and(|v| v.text().is_empty())
        {
            self.els[i].1 = Self::element(key, value, protected);
            return key.to_owned();
        }
        self.push(key, value, protected)
    }
}

fn new_times(created: i64, modified: i64) -> Element {
    Element::new("Times")
        .with(Element::text_el("CreationTime", &time::encode(created)))
        .with(Element::text_el(
            "LastModificationTime",
            &time::encode(modified),
        ))
        .with(Element::text_el("LastAccessTime", &time::encode(modified)))
        .with(Element::text_el("ExpiryTime", &time::encode(modified)))
        .with(Element::text_el("Expires", "False"))
        .with(Element::text_el("UsageCount", "0"))
        .with(Element::text_el("LocationChanged", &time::encode(modified)))
}

fn new_entry_template() -> Element {
    Element::new("Entry")
        .with(Element::text_el("IconID", "0"))
        .with(Element::new("ForegroundColor"))
        .with(Element::new("BackgroundColor"))
        .with(Element::new("OverrideURL"))
        .with(Element::new("Tags"))
        .with(Element::new("Times"))
        .with(
            Element::new("AutoType")
                .with(Element::text_el("Enabled", "True"))
                .with(Element::text_el("DataTransferObfuscation", "0")),
        )
}

fn new_group(uuid_b64: &str, name: &str, icon: u32, created: i64) -> Element {
    Element::new("Group")
        .with(Element::text_el("UUID", uuid_b64))
        .with(Element::text_el("Name", name))
        .with(Element::new("Notes"))
        .with(Element::text_el("IconID", &icon.to_string()))
        .with(new_times(created, created))
        .with(Element::text_el("IsExpanded", "True"))
        .with(Element::new("DefaultAutoTypeSequence"))
        .with(Element::text_el("EnableAutoType", "null"))
        .with(Element::text_el("EnableSearching", "null"))
        .with(Element::text_el("LastTopVisibleEntry", ZERO_UUID))
}

/// The Meta of a new database.
fn new_meta(name: &str, created: i64) -> Element {
    let t = time::encode(created);
    Element::new("Meta")
        .with(Element::text_el("Generator", "Passw0rd"))
        .with(Element::text_el("DatabaseName", name))
        .with(Element::text_el("DatabaseNameChanged", &t))
        .with(Element::new("DatabaseDescription"))
        .with(Element::text_el("DatabaseDescriptionChanged", &t))
        .with(Element::new("DefaultUserName"))
        .with(Element::text_el("DefaultUserNameChanged", &t))
        .with(Element::text_el("MaintenanceHistoryDays", "365"))
        .with(Element::new("Color"))
        .with(Element::text_el("MasterKeyChanged", &t))
        .with(Element::text_el("MasterKeyChangeRec", "-1"))
        .with(Element::text_el("MasterKeyChangeForce", "-1"))
        .with(
            Element::new("MemoryProtection")
                .with(Element::text_el("ProtectTitle", "False"))
                .with(Element::text_el("ProtectUserName", "False"))
                .with(Element::text_el("ProtectPassword", "True"))
                .with(Element::text_el("ProtectURL", "False"))
                .with(Element::text_el("ProtectNotes", "False")),
        )
        .with(Element::text_el("RecycleBinEnabled", "True"))
        .with(Element::text_el("RecycleBinUUID", ZERO_UUID))
        .with(Element::text_el("RecycleBinChanged", &t))
        .with(Element::text_el("EntryTemplatesGroup", ZERO_UUID))
        .with(Element::text_el("EntryTemplatesGroupChanged", &t))
        .with(Element::text_el("HistoryMaxItems", "10"))
        .with(Element::text_el("HistoryMaxSize", "6291456"))
        .with(Element::text_el("LastSelectedGroup", ZERO_UUID))
        .with(Element::text_el("LastTopVisibleGroup", ZERO_UUID))
}

/// Templates for a new database: Meta and a root group with a fresh UUID.
pub fn new_document(name: &str, now: i64, root_uuid: [u8; 16]) -> VaultDocument {
    let mut doc = VaultDocument {
        name: name.to_owned(),
        created: now,
        ..VaultDocument::default()
    };
    doc.extensions
        .insert(EXT_META.into(), xml::to_store(&new_meta(name, now)));
    let root = new_group(&b64::encode(&root_uuid), name, 49, now);
    doc.extensions.insert(EXT_ROOT.into(), xml::to_store(&root));
    doc
}

/// Writes one item as an `<Entry>`.
fn write_entry(
    item: &Item,
    prot: Protection,
    bins: &mut BinOut<'_>,
    root_uuid: &str,
    with_history: bool,
) -> Result<Element> {
    let mut t =
        ext_element(&item.extensions, EXT_ENTRY, "Entry").unwrap_or_else(new_entry_template);
    remove_named(&mut t, &["UUID", "String", "Binary", "History"]);
    t.children.insert(
        0,
        Node::Element(Element::text_el("UUID", &b64_id(&item.id))),
    );

    let created = if item.creation_date != 0 {
        item.creation_date
    } else {
        item.revision_date
    };
    let times = t.child_or_insert("Times");
    times.set_child_text("CreationTime", &time::encode(created));
    times.set_child_text("LastModificationTime", &time::encode(item.revision_date));
    for name in ["LastAccessTime", "ExpiryTime", "LocationChanged"] {
        if times.child(name).is_none() {
            times.set_child_text(name, &time::encode(item.revision_date));
        }
    }
    // A time kept while the entry doesn't expire stays, as KeePass keeps it.
    if item.expiry_date != 0 {
        times.set_child_text("Expires", "True");
        times.set_child_text("ExpiryTime", &time::encode(item.expiry_date));
    } else {
        times.set_child_text("Expires", "False");
    }
    if times.child("UsageCount").is_none() {
        times.set_child_text("UsageCount", "0");
    }
    if item.deleted_date != 0 {
        times.set_child_text("LocationChanged", &time::encode(item.deleted_date));
        let previous = if item.folder_id.is_empty() {
            root_uuid.to_owned()
        } else {
            b64_id(&item.folder_id)
        };
        t.set_child_text("PreviousParentGroup", &previous);
    }

    let mut out = StringsOut::default();
    let mut p0: Vec<(&str, String)> = Vec::new();
    out.push("Title", &item.name, prot.title);
    let data = item.data.clone().unwrap_or(Data::SecureNote(SecureNote {}));
    let is_login = matches!(data, Data::Login(_));
    match &data {
        Data::Login(l) => {
            out.push("UserName", &l.username, prot.username);
            out.push("Password", &l.password, prot.password);
            out.push(
                "URL",
                l.uris.first().map_or("", |u| u.uri.as_str()),
                prot.url,
            );
        }
        Data::Identity(i) => {
            out.push("UserName", &i.username, prot.username);
            out.push("Password", "", prot.password);
            out.push("URL", "", prot.url);
        }
        _ => {
            out.push("UserName", "", prot.username);
            out.push("Password", "", prot.password);
            out.push("URL", "", prot.url);
        }
    }
    out.push("Notes", &item.notes, prot.notes);
    match &data {
        Data::Login(l) => {
            for (i, u) in l.uris.iter().enumerate().skip(1) {
                let key = if i == 1 {
                    "KP2A_URL".to_owned()
                } else {
                    format!("KP2A_URL_{}", i - 1)
                };
                out.push(&key, &u.uri, false);
            }
            if l.uris.iter().any(|u| u.r#match != 0) {
                let m: Vec<String> = l.uris.iter().map(|u| u.r#match.to_string()).collect();
                p0.push((P0_URI_MATCH, m.join(",")));
            }
            if l.autofill_on_page_load {
                p0.push((P0_AUTOFILL, "true".into()));
            }
            if let Some(c) = l.fido2_credentials.first() {
                write_passkey(c, created, &mut out, &mut p0)?;
            }
        }
        Data::Card(c) => write_table(CARD, c, &mut out),
        Data::Identity(i) => write_table(IDENTITY, i, &mut out),
        Data::SshKey(k) => write_table(SSH_KEY, k, &mut out),
        Data::BankAccount(b) => write_table(BANK, b, &mut out),
        Data::DriversLicense(d) => write_table(LICENSE, d, &mut out),
        Data::Passport(p) => write_table(PASSPORT, p, &mut out),
        Data::SecureNote(_) => {}
    }
    let mut field_types = Vec::new();
    let mut field_order: Vec<String> = Vec::new();
    for f in &item.fields {
        let hidden = f.r#type == CustomFieldType::Hidden as i32;
        let value = if f.r#type == CustomFieldType::Linked as i32 {
            ""
        } else {
            f.value.as_str()
        };
        let key = if is_login {
            out.push(&f.name, value, hidden)
        } else {
            out.fill_or_push(&f.name, value, hidden)
        };
        if (f.r#type == CustomFieldType::Boolean as i32
            || f.r#type == CustomFieldType::Linked as i32)
            && !key.contains(['\n', '\t'])
        {
            field_types.push(format!("{}:{}\t{key}", f.r#type, f.linked_id));
        }
        if !key.contains('\n') {
            field_order.push(key);
        }
    }
    // TOTP last: only if KeePass's own TOTP fields don't already say the same.
    if let Data::Login(l) = &data
        && !l.totp.is_empty()
    {
        let written = |k: &str| {
            out.index(k)
                .and_then(|i| out.els[i].1.child("Value").map(Element::text))
        };
        if derived_totp(&written).as_deref() != Some(l.totp.as_str()) {
            out.push("otp", &l.totp, true);
        }
    }

    let kind = type_name(&data);
    if !kind.is_empty() {
        p0.push((P0_TYPE, kind.into()));
    }
    if item.favorite {
        p0.push((P0_FAVORITE, "true".into()));
    }
    if item.reprompt == Reprompt::Password as i32 {
        p0.push((P0_REPROMPT, "true".into()));
    }
    if item.archived_date != 0 {
        p0.push((P0_ARCHIVED, item.archived_date.to_string()));
    }
    if !field_types.is_empty() {
        p0.push((P0_FIELD_TYPES, field_types.join("\n")));
    }
    // KeePassXC sorts by name, KeePass ignoring case; an order both keep needs no record.
    let sorted = field_order
        .windows(2)
        .all(|w| w[0] <= w[1] && w[0].to_lowercase() <= w[1].to_lowercase());
    if !sorted {
        p0.push((P0_FIELD_ORDER, field_order.join("\n")));
    }

    let mut binaries = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut given_ids = Vec::new();
    for a in &item.attachments {
        let base = if a.file_name.trim().is_empty() {
            "attachment"
        } else {
            a.file_name.as_str()
        };
        let mut name = base.to_owned();
        let mut n = 2;
        while !names.insert(name.clone()) {
            name = format!("{base} ({n})");
            n += 1;
        }
        if !a.id.is_empty() && a.id != attachment_id(&name, &a.data) && !name.contains(['\n', '\t'])
        {
            given_ids.push(format!("{}\t{name}", a.id));
        }
        binaries.push(
            Element::new("Binary")
                .with(Element::text_el("Key", &name))
                .with(bins.value(&a.data)),
        );
    }

    if !given_ids.is_empty() {
        p0.push((P0_ATTACHMENT_IDS, given_ids.join("\n")));
    }
    let auto_type: Vec<Node> = take_named(&mut t, "AutoType");
    let mut cd = take_named(&mut t, "CustomData")
        .into_iter()
        .find_map(|n| match n {
            Node::Element(e) => Some(e),
            _ => None,
        })
        .unwrap_or_else(|| Element::new("CustomData"));
    cd.children
        .retain(|n| !matches!(n, Node::Element(i) if i.child_text("Key").starts_with(P0)));
    for (k, v) in p0 {
        cd.push(
            Element::new("Item")
                .with(Element::text_el("Key", k))
                .with(Element::text_el("Value", &v)),
        );
    }
    t.children
        .extend(out.els.into_iter().map(|(_, e)| Node::Element(e)));
    t.children.extend(binaries.into_iter().map(Node::Element));
    t.children.extend(auto_type);
    if cd.elements().next().is_some() {
        t.push(cd);
    }
    if with_history && let Some(mut h) = ext_element(&item.extensions, EXT_HISTORY, "History") {
        for v in h.elements_mut() {
            pool_binaries(v, bins)?;
        }
        if h.elements().next().is_some() {
            t.push(h);
        }
    }
    Ok(t)
}

/// An item's strings as KeePass apps see them once it is saved: (key, value, protected), in file
/// order. Protected means secret: the password, hidden fields, card numbers, TOTP, ...
pub(crate) fn entry_strings(item: &Item) -> Vec<(String, String, bool)> {
    match write_entry(item, Protection::DEFAULT, &mut BinOut::Skip, "", false) {
        Ok(e) => Strings::of(&e).list,
        Err(_) => Vec::new(),
    }
}

/// The KeePass group a folder is (the root group for no folder), as last read or saved.
pub(crate) fn group_element(doc: &VaultDocument, folder_id: &str) -> Option<Element> {
    if folder_id.is_empty() {
        ext_element(&doc.extensions, EXT_ROOT, "Group")
    } else {
        ext_element(&doc.extensions, &format!("{EXT_GROUP}{folder_id}"), "Group")
    }
}

fn take_named(el: &mut Element, name: &str) -> Vec<Node> {
    let (taken, kept): (Vec<Node>, Vec<Node>) = std::mem::take(&mut el.children)
        .into_iter()
        .partition(|n| matches!(n, Node::Element(e) if e.name == name));
    el.children = kept;
    taken
}

/// `entry_created`: the entry's creation time, which a passkey without its own defaults to.
fn write_passkey(
    c: &Fido2Credential,
    entry_created: i64,
    out: &mut StringsOut,
    p0: &mut Vec<(&str, String)>,
) -> Result<()> {
    let Some(raw_id) = credential_id_raw(&c.credential_id) else {
        return Ok(());
    };
    let der = b64::decode_lenient(&c.key_value).ok_or_else(|| corrupt("passkey key"))?;
    out.push(KPEX_USERNAME, &c.user_name, false);
    out.push(KPEX_CREDENTIAL_ID, &b64::encode_url_unpadded(&raw_id), true);
    out.push(KPEX_PRIVATE_KEY, &der_to_pem(&der), true);
    out.push(KPEX_RP, &c.rp_id, false);
    out.push(KPEX_USER_HANDLE, &c.user_handle, true);
    out.push(KPEX_FLAG_BE, "1", false);
    out.push(KPEX_FLAG_BS, "1", false);
    if !c.rp_name.is_empty() {
        p0.push((P0_PK_RP_NAME, c.rp_name.clone()));
    }
    if !c.user_display_name.is_empty() {
        p0.push((P0_PK_DISPLAY, c.user_display_name.clone()));
    }
    if c.counter != 0 {
        p0.push((P0_PK_COUNTER, c.counter.to_string()));
    }
    if c.creation_date != 0 && c.creation_date != entry_created {
        p0.push((P0_PK_CREATED, c.creation_date.to_string()));
    }
    if !c.discoverable {
        p0.push((P0_PK_NOT_DISCOVERABLE, "true".into()));
    }
    Ok(())
}

fn index_of(map: &HashMap<String, String>) -> usize {
    map.get(EXT_INDEX)
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX)
}

/// Where a folder's group goes.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Parent {
    Root,
    Folder(String),
    /// A group for a path no folder has (e.g. "Work" for a lone "Work/Servers").
    Implicit(String),
}

struct GroupNode {
    el: Element,
    order: (usize, String),
    entries: Vec<((usize, String), Element)>,
}

/// Builds the KDBX tree for a document. Returns the root (`<KeePassFile>`) and the attachment
/// pool.
pub fn from_document(doc: &VaultDocument) -> Result<(Element, Vec<Binary>)> {
    let now = crate::session::now_seconds();
    let mut meta = ext_element(&doc.extensions, EXT_META, "Meta")
        .unwrap_or_else(|| new_meta(&doc.name, doc.created));
    remove_named(&mut meta, &["HeaderHash", "Binaries"]);
    meta.set_child_text("Generator", "Passw0rd");
    if meta.child_text("DatabaseName") != doc.name {
        meta.set_child_text("DatabaseName", &doc.name);
        meta.set_child_text("DatabaseNameChanged", &time::encode(now));
    }
    let prot = Protection::of(&meta);

    let mut root_group = ext_element(&doc.extensions, EXT_ROOT, "Group").unwrap_or_else(|| {
        let u = uuid_of(&format!("root:{}", doc.created));
        new_group(&b64::encode(&u), &doc.name, 49, doc.created)
    });
    remove_named(&mut root_group, &["Entry", "Group"]);
    let root_uuid = root_group.child_text("UUID");

    let mut pool = Vec::new();
    let mut pool_index = HashMap::new();
    let mut bins = BinOut::Pool {
        list: &mut pool,
        index: &mut pool_index,
    };

    // Folders and the groups their paths need.
    let mut nodes: HashMap<Parent, GroupNode> = HashMap::new();
    let mut children: HashMap<Parent, Vec<Parent>> = HashMap::new();
    let by_name: HashMap<String, Vec<&Folder>> =
        doc.folders.iter().fold(HashMap::new(), |mut m, f| {
            m.entry(f.name.to_lowercase()).or_default().push(f);
            m
        });
    let resolve = |path: &str, stored: Option<&str>| -> Parent {
        if path.is_empty() {
            return Parent::Root;
        }
        match by_name.get(&path.to_lowercase()) {
            Some(list) => {
                let chosen = stored
                    .and_then(|s| list.iter().find(|f| f.id == s))
                    .unwrap_or(&list[0]);
                Parent::Folder(chosen.id.clone())
            }
            None => Parent::Implicit(path.to_lowercase()),
        }
    };
    let mut pending: Vec<(Parent, String)> = Vec::new();
    for f in &doc.folders {
        let mut t = ext_element(&doc.extensions, &format!("{EXT_GROUP}{}", f.id), "Group")
            .unwrap_or_else(|| new_group(&b64_id(&f.id), "", 48, f.revision_date));
        let index = t
            .attr(ATTR_INDEX)
            .and_then(|v| v.parse().ok())
            .unwrap_or(usize::MAX);
        let stored_parent = t.attr(ATTR_PARENT).map(str::to_owned);
        t.remove_attr(ATTR_INDEX);
        t.remove_attr(ATTR_PARENT);
        remove_named(&mut t, &["Entry", "Group"]);
        let (parent_path, leaf) = match f.name.rsplit_once('/') {
            Some((p, l)) => (p.to_owned(), l.to_owned()),
            None => (String::new(), f.name.clone()),
        };
        t.set_child_text("UUID", &b64_id(&f.id));
        t.set_child_text("Name", &leaf);
        if f.revision_date != 0 {
            t.child_or_insert("Times")
                .set_child_text("LastModificationTime", &time::encode(f.revision_date));
        }
        let me = Parent::Folder(f.id.clone());
        let parent = resolve(&parent_path, stored_parent.as_deref());
        nodes.insert(
            me.clone(),
            GroupNode {
                el: t,
                order: (index, leaf.to_lowercase()),
                entries: Vec::new(),
            },
        );
        pending.push((parent.clone(), parent_path));
        children.entry(parent).or_default().push(me);
    }
    // Implicit groups, created up the path as needed.
    while let Some((parent, path)) = pending.pop() {
        if let Parent::Implicit(key) = &parent
            && !nodes.contains_key(&parent)
        {
            let (up, leaf) = match path.rsplit_once('/') {
                Some((p, l)) => (p.to_owned(), l.to_owned()),
                None => (String::new(), path.clone()),
            };
            let u = uuid_of(&format!("folder:{key}"));
            nodes.insert(
                parent.clone(),
                GroupNode {
                    el: new_group(&b64::encode(&u), &leaf, 48, doc.created),
                    order: (usize::MAX, leaf.to_lowercase()),
                    entries: Vec::new(),
                },
            );
            let grand = resolve(&up, None);
            children
                .entry(grand.clone())
                .or_default()
                .push(parent.clone());
            pending.push((grand, up));
        }
    }

    // Entries.
    let mut root_entries = Vec::new();
    let mut trashed = Vec::new();
    for item in &doc.items {
        let e = write_entry(item, prot, &mut bins, &root_uuid, true)?;
        let order = (index_of(&item.extensions), item.name.to_lowercase());
        if item.deleted_date != 0 {
            trashed.push((item.extensions.get(EXT_PARENT).cloned(), order, e));
            continue;
        }
        match nodes.get_mut(&Parent::Folder(item.folder_id.clone())) {
            Some(n) if !item.folder_id.is_empty() => n.entries.push((order, e)),
            _ => root_entries.push((order, e)),
        }
    }

    fn assemble(
        key: &Parent,
        nodes: &mut HashMap<Parent, GroupNode>,
        children: &HashMap<Parent, Vec<Parent>>,
        depth: usize,
    ) -> Option<((usize, String), Element)> {
        let mut node = nodes.remove(key)?;
        node.entries.sort_by(|a, b| a.0.cmp(&b.0));
        node.el
            .children
            .extend(node.entries.into_iter().map(|(_, e)| Node::Element(e)));
        let mut subs: Vec<((usize, String), Element)> = children
            .get(key)
            .map(|c| {
                c.iter()
                    .filter_map(|k| {
                        if depth > 200 {
                            return None;
                        }
                        assemble(k, nodes, children, depth + 1)
                    })
                    .collect()
            })
            .unwrap_or_default();
        subs.sort_by(|a, b| a.0.cmp(&b.0));
        node.el
            .children
            .extend(subs.into_iter().map(|(_, e)| Node::Element(e)));
        Some((node.order, node.el))
    }

    root_entries.sort_by(|a, b| a.0.cmp(&b.0));
    root_group
        .children
        .extend(root_entries.into_iter().map(|(_, e)| Node::Element(e)));
    let mut top: Vec<((usize, String), Element)> = children
        .get(&Parent::Root)
        .map(|c| {
            c.iter()
                .filter_map(|k| assemble(k, &mut nodes, &children, 0))
                .collect()
        })
        .unwrap_or_default();

    // The recycle bin.
    let stored_bin = ext_element(&doc.extensions, EXT_BIN, "Group");
    if stored_bin.is_some() || !trashed.is_empty() {
        let created_bin = stored_bin.is_none();
        let mut bin = stored_bin.unwrap_or_else(|| new_bin(doc, now));
        let index = bin
            .attr(ATTR_INDEX)
            .and_then(|v| v.parse().ok())
            .unwrap_or(usize::MAX);
        bin.remove_attr(ATTR_INDEX);
        let bin_uuid = bin.child_text("UUID");
        trashed.sort_by(|a, b| a.1.cmp(&b.1));
        for (parent, _, e) in trashed {
            let target = parent
                .map(|p| b64_id(&p))
                .filter(|p| find_group(&mut bin, p).is_some())
                .unwrap_or_else(|| bin_uuid.clone());
            if let Some(g) = find_group(&mut bin, &target) {
                let at = g
                    .children
                    .iter()
                    .position(|n| matches!(n, Node::Element(c) if c.name == "Group"))
                    .unwrap_or(g.children.len());
                g.children.insert(at, Node::Element(e));
            }
        }
        meta.set_child_text("RecycleBinUUID", &bin_uuid);
        // A bin the file turns off stays off (KeePass apps then delete for good).
        let enabled = meta
            .child("RecycleBinEnabled")
            .is_none_or(|e| bin_enabled(&e.text()));
        if created_bin && enabled {
            meta.set_child_text("RecycleBinEnabled", "True");
            meta.set_child_text("RecycleBinChanged", &time::encode(now));
        }
        top.push(((index, "\u{10FFFF}".into()), bin));
    }
    top.sort_by(|a, b| a.0.cmp(&b.0));
    root_group
        .children
        .extend(top.into_iter().map(|(_, e)| Node::Element(e)));

    let mut deleted = Element::new("DeletedObjects");
    for t in &doc.tombstones {
        deleted.push(
            Element::new("DeletedObject")
                .with(Element::text_el("UUID", &b64_id(&t.id)))
                .with(Element::text_el(
                    "DeletionTime",
                    &time::encode(t.deleted_at),
                )),
        );
    }
    let root = Element::new("KeePassFile")
        .with(meta)
        .with(Element::new("Root").with(root_group).with(deleted));
    Ok((root, pool))
}

fn find_group<'a>(g: &'a mut Element, uuid: &str) -> Option<&'a mut Element> {
    if g.child_text("UUID") == uuid {
        return Some(g);
    }
    g.elements_mut()
        .filter(|c| c.name == "Group")
        .find_map(|c| find_group(c, uuid))
}

/// The document as it reads back after a save (times in whole seconds, derived fields
/// recomputed, templates normalized). Equal canonical forms write equal databases.
pub fn canonical(doc: &VaultDocument) -> Result<VaultDocument> {
    let (root, pool) = from_document(doc)?;
    let mut d = to_document(&root, &pool)?;
    sort(&mut d);
    Ok(d)
}

/// Sorted by id, so documents compare equal regardless of order.
pub fn sort(doc: &mut VaultDocument) {
    doc.items.sort_by(|a, b| a.id.cmp(&b.id));
    doc.folders.sort_by(|a, b| a.id.cmp(&b.id));
    doc.tombstones.sort_by(|a, b| a.id.cmp(&b.id));
}

/// KeePass's history limits from Meta (`HistoryMaxItems`, `HistoryMaxSize`; negative = none).
#[must_use]
pub fn history_limits(doc: &VaultDocument) -> (i64, i64) {
    let meta = ext_element(&doc.extensions, EXT_META, "Meta");
    let get = |name: &str, default: i64| {
        meta.as_ref()
            .and_then(|m| m.child(name))
            .and_then(|e| e.text().trim().parse().ok())
            .unwrap_or(default)
    };
    (
        get("HistoryMaxItems", 10),
        get("HistoryMaxSize", 6 * 1024 * 1024),
    )
}

/// Whether two versions of an item differ in what KeePass keeps history for (not the folder,
/// trash state, favorite or archive).
#[must_use]
pub fn content_differs(a: &Item, b: &Item) -> bool {
    let strip = |i: &Item| {
        let mut c = i.clone();
        c.revision_date = 0;
        c.deleted_date = 0;
        c.archived_date = 0;
        c.favorite = false;
        c.folder_id.clear();
        c.password_history.clear();
        c.extensions.clear();
        if let Some(Data::Login(l)) = &mut c.data {
            l.password_revision_date = 0;
        }
        c
    };
    strip(a) != strip(b)
}

/// Adds `old` (the version before an edit) to `item`'s KeePass history, trimmed to the limits.
pub fn push_history(item: &mut Item, old: &Item, doc: &VaultDocument) -> Result<()> {
    let meta = ext_element(&doc.extensions, EXT_META, "Meta")
        .unwrap_or_else(|| new_meta(&doc.name, doc.created));
    let (max_items, max_size) = history_limits(doc);
    if max_items == 0 {
        return Ok(());
    }
    let mut snapshot = write_entry(old, Protection::of(&meta), &mut BinOut::Inline, "", false)?;
    snapshot.remove_children("PreviousParentGroup");
    // Oldest first, as KeePass keeps them.
    let mut list: Vec<Element> = ext_element(&item.extensions, EXT_HISTORY, "History")
        .map(|h| h.elements().cloned().collect())
        .unwrap_or_default();
    list.push(snapshot);
    if let Ok(max) = usize::try_from(max_items) {
        let excess = list.len().saturating_sub(max);
        list.drain(..excess);
    }
    let size = |list: &[Element]| list.iter().map(|e| xml::to_store(e).len()).sum::<usize>();
    if let Ok(max) = usize::try_from(max_size) {
        while list.len() > 1 && size(&list) > max {
            list.remove(0);
        }
    }
    let mut h = Element::new("History");
    h.children = list.into_iter().map(Node::Element).collect();
    item.extensions
        .insert(EXT_HISTORY.into(), xml::to_store(&h));
    Ok(())
}

/// Builds KeePass `<History>` entries from `item.password_history` when no KeePass history is
/// stored yet, so previous passwords survive conversion into a `.kdbx` file.
pub fn seed_password_history(item: &mut Item, doc: &VaultDocument) -> Result<()> {
    if item.password_history.is_empty() || item.extensions.contains_key(EXT_HISTORY) {
        return Ok(());
    }
    if !matches!(item.data, Some(Data::Login(_))) {
        return Ok(());
    }
    // `password_history` is newest-first; KeePass keeps `<History>` oldest-first.
    let entries: Vec<PasswordHistoryEntry> = item.password_history.iter().rev().cloned().collect();
    for entry in entries {
        if entry.password.is_empty() {
            continue;
        }
        let mut old = item.clone();
        old.attachments.clear();
        old.password_history.clear();
        old.extensions.clear();
        old.deleted_date = 0;
        if entry.last_used_date > 0 {
            old.revision_date = entry.last_used_date;
        }
        if let Some(Data::Login(l)) = &mut old.data {
            l.password = entry.password;
            l.fido2_credentials.clear();
        }
        push_history(item, &old, doc)?;
    }
    Ok(())
}

/// The recycle bin group KeePass creates the first time something is deleted.
fn new_bin(doc: &VaultDocument, now: i64) -> Element {
    let u = uuid_of(&format!("recycle-bin:{}", doc.created));
    let mut g = new_group(&b64::encode(&u), "Recycle Bin", 43, now);
    g.set_child_text("IsExpanded", "False");
    g.set_child_text("EnableAutoType", "false");
    g.set_child_text("EnableSearching", "false");
    g
}

fn push_tombstone(doc: &mut VaultDocument, id: &str, kind: TombstoneKind, now: i64) {
    doc.tombstones.retain(|t| t.id != id);
    doc.tombstones.push(Tombstone {
        id: id.to_owned(),
        deleted_at: now,
        kind: kind as i32,
    });
}

/// Ids of the groups inside the recycle bin (not the bin itself).
fn bin_group_ids(bin: &Element) -> Vec<String> {
    let mut out = Vec::new();
    for g in bin.children_named("Group") {
        if let Some(id) = id_from_b64(&g.child_text("UUID")) {
            out.push(id);
        }
        out.extend(bin_group_ids(g));
    }
    out
}

/// Deletes a folder as KeePass deletes a group: into the recycle bin with its subgroups and their
/// entries, kept there as groups so KeePass apps can restore the whole group; or for good when
/// the file has the bin turned off. Entries already in the bin stay there.
pub fn delete_group(doc: &mut VaultDocument, folder_id: &str, now: i64) -> Result<()> {
    let folder = doc
        .folders
        .iter()
        .find(|f| f.id == folder_id)
        .cloned()
        .ok_or(VaultError::NotFound)?;
    let below = format!("{}/", folder.name.to_lowercase());
    let gone: Vec<Folder> = doc
        .folders
        .iter()
        .filter(|f| f.id == folder_id || f.name.to_lowercase().starts_with(&below))
        .cloned()
        .collect();
    let ids: HashSet<String> = gone.iter().map(|f| f.id.clone()).collect();
    // Where the group sat, for KeePass's restore (`PreviousParentGroup`).
    let previous_parent = {
        let mut path = folder.name.to_lowercase();
        let mut found = None;
        while let Some((up, _)) = path.rsplit_once('/') {
            found = doc
                .folders
                .iter()
                .find(|f| !ids.contains(&f.id) && f.name.to_lowercase() == up)
                .map(|f| b64_id(&f.id));
            if found.is_some() {
                break;
            }
            path = up.to_owned();
        }
        found.unwrap_or_else(|| {
            group_element(doc, "")
                .map(|g| g.child_text("UUID"))
                .filter(|u| !u.trim().is_empty())
                .unwrap_or_else(|| b64::encode(&uuid_of(&format!("root:{}", doc.created))))
        })
    };
    doc.folders.retain(|f| !ids.contains(&f.id));
    let mut templates: HashMap<String, Element> = HashMap::new();
    for id in &ids {
        let key = format!("{EXT_GROUP}{id}");
        if let Some(t) = ext_element(&doc.extensions, &key, "Group") {
            templates.insert(id.clone(), t);
        }
        doc.extensions.remove(&key);
    }
    let bin_on = recycle_bin_enabled(doc);
    let mut dead = Vec::new();
    for i in &mut doc.items {
        if !ids.contains(&i.folder_id) {
            continue;
        }
        if i.deleted_date != 0 {
            // Deleted from this folder before: no folder to go back to now.
            i.folder_id.clear();
        } else if bin_on {
            i.extensions.insert(EXT_PARENT.into(), i.folder_id.clone());
            i.folder_id.clear();
            i.deleted_date = now;
            i.revision_date = now;
        } else {
            dead.push(i.id.clone());
        }
    }
    if !bin_on {
        doc.items.retain(|i| !dead.contains(&i.id));
        for id in &dead {
            push_tombstone(doc, id, TombstoneKind::Item, now);
        }
        for id in &ids {
            push_tombstone(doc, id, TombstoneKind::Folder, now);
        }
        return Ok(());
    }

    // The group tree, each folder under its nearest folder above it.
    let by_path: HashMap<String, &Folder> =
        gone.iter().map(|f| (f.name.to_lowercase(), f)).collect();
    let mut kids: HashMap<&str, Vec<&Folder>> = HashMap::new();
    for f in gone.iter().filter(|f| f.id != folder_id) {
        let mut path = f.name.to_lowercase();
        while let Some((up, _)) = path.rsplit_once('/') {
            if let Some(p) = by_path.get(up) {
                kids.entry(p.id.as_str()).or_default().push(f);
                break;
            }
            path = up.to_owned();
        }
    }
    fn build(
        f: &Folder,
        kids: &HashMap<&str, Vec<&Folder>>,
        templates: &mut HashMap<String, Element>,
    ) -> Element {
        let leaf = f.name.rsplit('/').next().unwrap_or("");
        let mut g = templates
            .remove(&f.id)
            .unwrap_or_else(|| new_group(&b64_id(&f.id), leaf, 48, f.revision_date));
        g.remove_attr(ATTR_INDEX);
        g.remove_attr(ATTR_PARENT);
        remove_named(&mut g, &["Entry", "Group"]);
        g.set_child_text("UUID", &b64_id(&f.id));
        g.set_child_text("Name", leaf);
        let mut children: Vec<&&Folder> = kids.get(f.id.as_str()).into_iter().flatten().collect();
        children.sort_by_key(|c| c.name.to_lowercase());
        for c in children {
            g.push(build(c, kids, templates));
        }
        g
    }
    let mut moved = build(&folder, &kids, &mut templates);
    moved
        .child_or_insert("Times")
        .set_child_text("LocationChanged", &time::encode(now));
    moved.set_child_text("PreviousParentGroup", &previous_parent);

    let bin = match ext_element(&doc.extensions, EXT_BIN, "Group") {
        Some(b) => Some(b),
        None => {
            let b = new_bin(doc, now);
            let mut meta = ext_element(&doc.extensions, EXT_META, "Meta")
                .unwrap_or_else(|| new_meta(&doc.name, doc.created));
            meta.set_child_text("RecycleBinUUID", &b.child_text("UUID"));
            meta.set_child_text("RecycleBinChanged", &time::encode(now));
            if meta.child("RecycleBinEnabled").is_none() {
                meta.set_child_text("RecycleBinEnabled", "True");
            }
            doc.extensions.insert(EXT_META.into(), xml::to_store(&meta));
            Some(b)
        }
    };
    if let Some(mut bin) = bin {
        bin.push(moved);
        doc.extensions.insert(EXT_BIN.into(), xml::to_store(&bin));
    }
    Ok(())
}

/// After "Empty trash" (its entries gone): the groups in the recycle bin go too, as in KeePass.
pub fn empty_bin(doc: &mut VaultDocument, now: i64) {
    let Some(mut bin) = ext_element(&doc.extensions, EXT_BIN, "Group") else {
        return;
    };
    let ids = bin_group_ids(&bin);
    if ids.is_empty() {
        return;
    }
    bin.remove_children("Group");
    doc.extensions.insert(EXT_BIN.into(), xml::to_store(&bin));
    for id in &ids {
        push_tombstone(doc, id, TombstoneKind::Folder, now);
    }
}

/// After merging another copy of the file: a group this side moved to the recycle bin is not
/// also a folder because the other copy still had it in place. Entries the other side added to
/// it since go to the top level, where they stay visible. Returns whether anything changed.
pub fn settle_bin(doc: &mut VaultDocument) -> bool {
    let Some(bin) = ext_element(&doc.extensions, EXT_BIN, "Group") else {
        return false;
    };
    let ids: HashSet<String> = bin_group_ids(&bin).into_iter().collect();
    let before = doc.folders.len();
    doc.folders.retain(|f| !ids.contains(&f.id));
    if doc.folders.len() == before {
        return false;
    }
    for id in &ids {
        doc.extensions.remove(&format!("{EXT_GROUP}{id}"));
    }
    for i in doc
        .items
        .iter_mut()
        .filter(|i| i.deleted_date == 0 && ids.contains(&i.folder_id))
    {
        i.folder_id.clear();
    }
    true
}

/// Whether deleting moves entries to the recycle bin (`Meta/RecycleBinEnabled`, on unless the
/// file turns it off; documents that aren't KeePass databases have it on).
#[must_use]
pub fn recycle_bin_enabled(doc: &VaultDocument) -> bool {
    ext_element(&doc.extensions, EXT_META, "Meta")
        .and_then(|m| m.child("RecycleBinEnabled").map(|e| bin_enabled(&e.text())))
        .unwrap_or(true)
}

/// KeePass reads an empty setting as its default, on.
fn bin_enabled(text: &str) -> bool {
    text.trim().is_empty() || is_true(text)
}

/// A database-wide custom data value (`Meta/CustomData`), where KeePassXC keeps its settings.
#[must_use]
pub fn meta_custom_data(doc: &VaultDocument, key: &str) -> Option<String> {
    let meta = ext_element(&doc.extensions, EXT_META, "Meta")?;
    meta.child("CustomData")?
        .children_named("Item")
        .find(|i| i.child_text("Key") == key)
        .map(|i| i.child_text("Value"))
}

/// Sets (`Some`) or removes a database-wide custom data value; `now` stamps the change and the
/// database settings (`SettingsChanged`).
pub fn set_meta_custom_data(doc: &mut VaultDocument, key: &str, value: Option<&str>, now: i64) {
    let mut meta = ext_element(&doc.extensions, EXT_META, "Meta")
        .unwrap_or_else(|| new_meta(&doc.name, doc.created));
    let t = time::encode(now);
    let cd = meta.child_or_insert("CustomData");
    cd.children.retain(
        |n| !matches!(n, Node::Element(i) if i.name == "Item" && i.child_text("Key") == key),
    );
    if let Some(v) = value {
        cd.push(
            Element::new("Item")
                .with(Element::text_el("Key", key))
                .with(Element::text_el("Value", v))
                .with(Element::text_el("LastModificationTime", &t)),
        );
    }
    if cd.elements().next().is_none() {
        meta.remove_children("CustomData");
    }
    meta.set_child_text("SettingsChanged", &t);
    doc.extensions.insert(EXT_META.into(), xml::to_store(&meta));
}

/// KeePassXC's "hide this entry from the browser extension" (`BrowserHideEntry` custom data):
/// the ids of the items it hides. An entry hides itself; a group hides everything in it and its
/// subgroups unless one says otherwise, and a group set to show shows its entries even when they
/// say hide (as KeePassXC's browser service decides).
#[must_use]
pub fn browser_hidden(doc: &VaultDocument) -> HashSet<String> {
    const KEY: &str = "BrowserHideEntry";
    let mentioned = |t: Option<&String>| t.is_some_and(|t| t.contains(KEY));
    let in_groups = doc
        .extensions
        .iter()
        .any(|(k, v)| (k == EXT_ROOT || k.starts_with(EXT_GROUP)) && v.contains(KEY));
    if !in_groups
        && !doc
            .items
            .iter()
            .any(|i| mentioned(i.extensions.get(EXT_ENTRY)))
    {
        return HashSet::new();
    }
    let setting = |e: &Element| {
        custom_data(e)
            .into_iter()
            .find(|(k, _)| k == KEY)
            .map(|(_, v)| v.trim().eq_ignore_ascii_case("true"))
    };
    let mut by_path: HashMap<String, Vec<&Folder>> = HashMap::new();
    for f in &doc.folders {
        by_path.entry(f.name.to_lowercase()).or_default().push(f);
    }
    // The folder a group sits in, as `from_document` places it.
    let parent = |f: &Folder| -> Option<&Folder> {
        let stored = group_element(doc, &f.id).and_then(|g| g.attr(ATTR_PARENT).map(str::to_owned));
        let mut path = f.name.rsplit_once('/').map(|(p, _)| p);
        while let Some(p) = path {
            if let Some(list) = by_path.get(&p.to_lowercase()) {
                return list
                    .iter()
                    .find(|c| Some(&c.id) == stored.as_ref())
                    .or_else(|| list.first())
                    .copied();
            }
            path = p.rsplit_once('/').map(|(p, _)| p);
        }
        None
    };
    let mut groups: HashMap<&str, Option<bool>> = HashMap::new();
    let mut group_says = |folder_id: &str| -> Option<bool> {
        if let Some(v) = groups.get(folder_id) {
            return *v;
        }
        let mut current = doc.folders.iter().find(|f| f.id == folder_id);
        let v = loop {
            let id = current.map_or("", |f| f.id.as_str());
            if let Some(v) = group_element(doc, id).as_ref().and_then(setting) {
                break Some(v);
            }
            match current {
                Some(f) => current = parent(f),
                None => break None,
            }
        };
        if let Some(f) = doc.folders.iter().find(|f| f.id == folder_id) {
            groups.insert(f.id.as_str(), v);
        }
        v
    };
    doc.items
        .iter()
        .filter(|i| match group_says(&i.folder_id) {
            Some(hide) => hide,
            None => {
                mentioned(i.extensions.get(EXT_ENTRY))
                    && ext_element(&i.extensions, EXT_ENTRY, "Entry")
                        .as_ref()
                        .and_then(setting)
                        .unwrap_or(false)
            }
        })
        .map(|i| i.id.clone())
        .collect()
}

/// Records a master key change in Meta (`MasterKeyChanged`).
pub fn touch_master_key(doc: &mut VaultDocument, now: i64) {
    let mut meta = ext_element(&doc.extensions, EXT_META, "Meta")
        .unwrap_or_else(|| new_meta(&doc.name, doc.created));
    meta.set_child_text("MasterKeyChanged", &time::encode(now));
    doc.extensions.insert(EXT_META.into(), xml::to_store(&meta));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn passkey_key_algorithm_and_credential_id_parsing() {
        // Real PKCS#8 PrivateKeyInfo structures:
        // SEQUENCE { INTEGER 0, SEQUENCE { OID alg, [OID curve] }, OCTET STRING privateKey }
        let pkcs8 = |alg_tlv: &[u8], body: &[u8]| -> Vec<u8> {
            let mut inner = vec![0x02, 0x01, 0x00]; // version = 0
            inner.push(0x30);
            inner.push(u8::try_from(alg_tlv.len()).unwrap());
            inner.extend_from_slice(alg_tlv);
            inner.push(0x04);
            inner.push(u8::try_from(body.len()).unwrap());
            inner.extend_from_slice(body);
            let mut out = vec![0x30, u8::try_from(inner.len()).unwrap()];
            out.extend_from_slice(&inner);
            out
        };
        const EC: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
        const P384: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
        const P521: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];
        const RSA: &[u8] = &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ];
        const ED25519_BYTES: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
        assert_eq!(
            key_algorithm(&pkcs8(&[EC, P384].concat(), &[1, 2, 3])),
            ("ECDSA", "P-384")
        );
        assert_eq!(
            key_algorithm(&pkcs8(&[EC, P521].concat(), &[1, 2, 3])),
            ("ECDSA", "P-521")
        );
        // Ed25519 OID bytes inside an RSA private key body must not misclassify it as Ed25519.
        assert_eq!(key_algorithm(&pkcs8(RSA, ED25519_BYTES)), ("RSA", ""));
        assert_eq!(key_algorithm(b"garbage"), ("", ""));

        assert_eq!(credential_id_raw(" b64.+/8 "), Some(vec![0xfb, 0xff]));
        assert_eq!(
            credential_id_raw("1234567--9012-3456-7890-123456789012"),
            None
        );
        assert_eq!(
            credential_id_raw("------------------------------------"),
            None
        );
    }
}
