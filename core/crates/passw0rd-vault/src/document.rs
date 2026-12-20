//! Operations on a decrypted [`VaultDocument`].
//!
//! Secret handling rules implemented here:
//! * [`redacted`] blanks every secret field for display; passkey private keys and attachment
//!   contents are *always* stripped (they never cross the FFI, even for editing).
//! * [`upsert_item`] restores those stripped values from the stored item, records replaced
//!   passwords / hidden fields in the password history, and stamps revision dates.

use std::collections::{BTreeMap, HashMap, HashSet};

use passw0rd_crypto::{Zeroizing, uuid_v4};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::item_filter::Kind;
use passw0rd_proto::v1::{
    BankAccount, CustomFieldType, DriversLicense, FieldKind, FieldRef, Folder, Item, ItemCounts,
    ItemFilter, ItemList, ItemPermissions, ItemSummary, ItemType, Passport, PasswordHistoryEntry,
    Tombstone, TombstoneKind, UriMatch, VaultDocument,
};

use crate::{Result, VaultError, now_ms};

/// Everything allowed (local vaults, the user's own Bitwarden items).
#[must_use]
pub fn full_permissions() -> ItemPermissions {
    ItemPermissions {
        edit: true,
        view_password: true,
        delete: true,
        restore: true,
        organize: true,
    }
}

/// Secret fields of the bank account / driver's license / passport types, by field number.
const BANK_SECRETS: &[u32] = &[4, 7, 9];
const LICENSE_SECRETS: &[u32] = &[5];
const PASSPORT_SECRETS: &[u32] = &[7, 13];

fn bank_field(b: &mut BankAccount, n: u32) -> Option<&mut String> {
    Some(match n {
        1 => &mut b.bank_name,
        2 => &mut b.name_on_account,
        3 => &mut b.account_type,
        4 => &mut b.account_number,
        5 => &mut b.routing_number,
        6 => &mut b.branch_number,
        7 => &mut b.pin,
        8 => &mut b.swift_code,
        9 => &mut b.iban,
        10 => &mut b.bank_contact_phone,
        _ => return None,
    })
}

fn license_field(d: &mut DriversLicense, n: u32) -> Option<&mut String> {
    Some(match n {
        1 => &mut d.first_name,
        2 => &mut d.middle_name,
        3 => &mut d.last_name,
        4 => &mut d.date_of_birth,
        5 => &mut d.license_number,
        6 => &mut d.issuing_country,
        7 => &mut d.issuing_state,
        8 => &mut d.issue_date,
        9 => &mut d.issuing_authority,
        10 => &mut d.expiration_date,
        11 => &mut d.license_class,
        _ => return None,
    })
}

fn passport_field(p: &mut Passport, n: u32) -> Option<&mut String> {
    Some(match n {
        1 => &mut p.surname,
        2 => &mut p.given_name,
        3 => &mut p.date_of_birth,
        4 => &mut p.sex,
        5 => &mut p.birth_place,
        6 => &mut p.nationality,
        7 => &mut p.passport_number,
        8 => &mut p.passport_type,
        9 => &mut p.issuing_country,
        10 => &mut p.issuing_authority,
        11 => &mut p.issue_date,
        12 => &mut p.expiration_date,
        13 => &mut p.national_identification_number,
        _ => return None,
    })
}

/// A field of a bank account / driver's license / passport item, by field number.
fn type_field(data: &mut Data, n: u32) -> Option<&mut String> {
    match data {
        Data::BankAccount(b) => bank_field(b, n),
        Data::DriversLicense(d) => license_field(d, n),
        Data::Passport(p) => passport_field(p, n),
        _ => None,
    }
}

/// Field numbers holding secrets for the item's type (empty for other types).
fn type_secrets(data: &Data) -> &'static [u32] {
    match data {
        Data::BankAccount(_) => BANK_SECRETS,
        Data::DriversLicense(_) => LICENSE_SECRETS,
        Data::Passport(_) => PASSPORT_SECRETS,
        _ => &[],
    }
}

/// Field numbers of the secret type fields (bank account, license, passport) that have a value.
#[must_use]
pub fn secret_type_fields(item: &Item) -> Vec<u32> {
    let Some(data) = &item.data else {
        return Vec::new();
    };
    let mut data = data.clone();
    type_secrets(&data)
        .iter()
        .copied()
        .filter(|&n| type_field(&mut data, n).is_some_and(|s| !s.is_empty()))
        .collect()
}

/// Whether revealing / copying this field requires the "view password" permission.
#[must_use]
pub fn is_password_like(item: &Item, field: &FieldRef) -> bool {
    let Ok(kind) = FieldKind::try_from(field.kind) else {
        return true;
    };
    match kind {
        FieldKind::Password
        | FieldKind::TotpSecret
        | FieldKind::PasswordHistory
        | FieldKind::CardCode
        | FieldKind::SshPrivateKey => true,
        FieldKind::CustomField => item
            .fields
            .get(field.index as usize)
            .is_none_or(|f| f.r#type == CustomFieldType::Hidden as i32),
        _ => false,
    }
}

/// Items stay in the trash this long before they are purged.
pub const TRASH_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// Bitwarden keeps the five most recent previous passwords.
pub const PASSWORD_HISTORY_MAX: usize = 5;
const NAME_MAX: usize = 1_000;
const NOTES_MAX: usize = 100_000;
const ATTACHMENT_MAX: u64 = 100 * 1024 * 1024;

#[must_use]
pub fn item_type(item: &Item) -> ItemType {
    match item.data {
        Some(Data::Login(_)) => ItemType::Login,
        Some(Data::SecureNote(_)) => ItemType::SecureNote,
        Some(Data::Card(_)) => ItemType::Card,
        Some(Data::Identity(_)) => ItemType::Identity,
        Some(Data::SshKey(_)) => ItemType::SshKey,
        Some(Data::BankAccount(_)) => ItemType::BankAccount,
        Some(Data::DriversLicense(_)) => ItemType::DriversLicense,
        Some(Data::Passport(_)) => ItemType::Passport,
        None => ItemType::Unspecified,
    }
}

fn join_names(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

fn last4(number: &str) -> String {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    digits[digits.len().saturating_sub(4)..].iter().collect()
}

fn subtitle(item: &Item) -> String {
    match &item.data {
        Some(Data::Login(l)) => l.username.clone(),
        Some(Data::Card(c)) => {
            let tail = last4(&c.number);
            match (c.brand.is_empty(), tail.is_empty()) {
                (false, false) => format!("{}, *{tail}", c.brand),
                (true, false) => format!("*{tail}"),
                _ => c.brand.clone(),
            }
        }
        Some(Data::Identity(i)) => join_names(&[&i.first_name, &i.last_name]),
        Some(Data::SshKey(k)) => k.fingerprint.clone(),
        Some(Data::BankAccount(b)) => {
            let tail = last4(&b.account_number);
            match (b.bank_name.is_empty(), tail.is_empty()) {
                (false, false) => format!("{}, *{tail}", b.bank_name),
                (true, false) => format!("*{tail}"),
                _ => b.bank_name.clone(),
            }
        }
        Some(Data::DriversLicense(d)) => join_names(&[&d.first_name, &d.last_name]),
        Some(Data::Passport(p)) => join_names(&[&p.given_name, &p.surname]),
        Some(Data::SecureNote(_)) | None => String::new(),
    }
}

#[must_use]
pub fn summary(item: &Item) -> ItemSummary {
    let login = match &item.data {
        Some(Data::Login(l)) => Some(l),
        _ => None,
    };
    ItemSummary {
        id: item.id.clone(),
        r#type: item_type(item) as i32,
        name: item.name.clone(),
        subtitle: subtitle(item),
        favorite: item.favorite,
        folder_id: item.folder_id.clone(),
        deleted: item.deleted_date != 0,
        revision_date: item.revision_date,
        has_totp: login.is_some_and(|l| !l.totp.is_empty()),
        has_passkey: login.is_some_and(|l| !l.fido2_credentials.is_empty()),
        reprompt: item.reprompt,
        first_uri: login
            .and_then(|l| {
                l.uris
                    .iter()
                    .find(|u| u.r#match() != UriMatch::Regex && !u.uri.trim().is_empty())
            })
            .map(|u| u.uri.clone())
            .unwrap_or_default(),
        has_password: login.is_some_and(|l| !l.password.is_empty()),
        attachment_count: u32::try_from(item.attachments.len()).unwrap_or(u32::MAX),
        organization_id: item.organization_id.clone(),
        permissions: Some(full_permissions()),
        archived: item.archived_date != 0,
        expiry_date: item.expiry_date,
    }
}

/// A search: text to find, plus KeePassXC's `is:expired`, `is:expired-<days>` (expires within
/// that many days) and `has:totp`.
struct Query {
    text: String,
    expires_before: Option<i64>,
    totp: bool,
}

impl Query {
    fn parse(query: &str, now: i64) -> Self {
        let mut words = Vec::new();
        let mut expires_before = None;
        let mut totp = false;
        for word in query.split_whitespace() {
            let lower = word.to_lowercase();
            if let Some(rest) = lower.strip_prefix("is:expired") {
                let days = if rest.is_empty() {
                    Some(0)
                } else {
                    rest.strip_prefix('-').and_then(|d| d.parse::<i64>().ok())
                };
                if let Some(days) = days {
                    expires_before = Some(now.saturating_add(days.saturating_mul(86_400_000)));
                    continue;
                }
            } else if lower == "has:totp" {
                totp = true;
                continue;
            }
            words.push(lower);
        }
        Self {
            text: words.join(" "),
            expires_before,
            totp,
        }
    }

    fn is_empty(&self) -> bool {
        self.text.is_empty() && self.expires_before.is_none() && !self.totp
    }

    fn matches(&self, item: &Item, sub: &str) -> bool {
        if let Some(before) = self.expires_before
            && (item.expiry_date == 0 || item.expiry_date >= before)
        {
            return false;
        }
        if self.totp && !matches!(&item.data, Some(Data::Login(l)) if !l.totp.is_empty()) {
            return false;
        }
        self.text.is_empty() || matches_query(item, sub, &self.text)
    }
}

fn matches_query(item: &Item, sub: &str, q: &str) -> bool {
    let has = |s: &str| s.to_lowercase().contains(q);
    if has(&item.name) || has(sub) || has(&item.notes) {
        return true;
    }
    if let Some(Data::Login(l)) = &item.data {
        return l.uris.iter().any(|u| has(&u.uri));
    }
    false
}

fn matches_filter(item: &Item, filter: Option<&Kind>) -> bool {
    let deleted = item.deleted_date != 0;
    let archived = item.archived_date != 0;
    match filter {
        Some(Kind::Trash(true)) => deleted,
        _ if deleted => false,
        Some(Kind::Archive(true)) => archived,
        _ if archived => false,
        None | Some(Kind::All(_) | Kind::Trash(false) | Kind::Archive(false)) => true,
        Some(Kind::Favorites(_)) => item.favorite,
        Some(Kind::Type(t)) => item_type(item) as i32 == *t,
        Some(Kind::FolderId(f)) => &item.folder_id == f,
        Some(Kind::NoFolder(_)) => item.folder_id.is_empty(),
        Some(Kind::CollectionId(c)) => item.collection_ids.iter().any(|i| i == c),
        Some(Kind::OrganizationId(o)) => &item.organization_id == o,
        Some(Kind::Personal(_)) => item.organization_id.is_empty(),
    }
}

/// Filtered, searched, sorted summaries plus folder list and counts.
#[must_use]
pub fn list(doc: &VaultDocument, filter: Option<&ItemFilter>, query: &str) -> ItemList {
    list_with(doc, filter, query, |_| full_permissions())
}

/// [`list`] with per-item permissions (Bitwarden organization items).
pub fn list_with(
    doc: &VaultDocument,
    filter: Option<&ItemFilter>,
    query: &str,
    permissions: impl Fn(&Item) -> ItemPermissions,
) -> ItemList {
    list_viewed(doc, filter, query, permissions, |_| None)
}

/// [`list_with`], summarizing and searching each item as `view` shows it (KeePass field
/// references resolved); `view` returns `None` for an item shown as stored.
pub fn list_viewed(
    doc: &VaultDocument,
    filter: Option<&ItemFilter>,
    query: &str,
    permissions: impl Fn(&Item) -> ItemPermissions,
    view: impl Fn(&Item) -> Option<Item>,
) -> ItemList {
    let q = Query::parse(query, now_ms());
    let kind = filter.and_then(|f| f.kind.as_ref());
    let mut items: Vec<ItemSummary> = doc
        .items
        .iter()
        .filter(|i| matches_filter(i, kind))
        .filter_map(|stored| {
            let shown = view(stored);
            let i = shown.as_ref().unwrap_or(stored);
            let mut s = summary(i);
            s.permissions = Some(permissions(i));
            (q.is_empty() || q.matches(i, &s.subtitle)).then_some(s)
        })
        .collect();
    items.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut folders = doc.folders.clone();
    folders.sort_by_key(|f| f.name.to_lowercase());
    ItemList {
        items,
        folders,
        counts: Some(counts(doc)),
        organizations: Vec::new(),
        collections: Vec::new(),
    }
}

#[must_use]
pub fn counts(doc: &VaultDocument) -> ItemCounts {
    let mut c = ItemCounts::default();
    let mut by_type: BTreeMap<i32, u32> = BTreeMap::new();
    let mut by_folder: BTreeMap<String, u32> = BTreeMap::new();
    let mut by_collection: BTreeMap<String, u32> = BTreeMap::new();
    for i in &doc.items {
        if i.deleted_date != 0 {
            c.trash += 1;
            continue;
        }
        if i.archived_date != 0 {
            c.archive += 1;
            continue;
        }
        c.all += 1;
        for col in &i.collection_ids {
            *by_collection.entry(col.clone()).or_default() += 1;
        }
        if i.favorite {
            c.favorites += 1;
        }
        *by_type.entry(item_type(i) as i32).or_default() += 1;
        if i.folder_id.is_empty() {
            c.no_folder += 1;
        } else {
            *by_folder.entry(i.folder_id.clone()).or_default() += 1;
        }
    }
    c.by_type = by_type.into_iter().collect();
    c.by_folder = by_folder.into_iter().collect();
    c.by_collection = by_collection.into_iter().collect();
    c
}

pub fn find<'a>(doc: &'a VaultDocument, id: &str) -> Result<&'a Item> {
    doc.items
        .iter()
        .find(|i| i.id == id)
        .ok_or(VaultError::NotFound)
}

fn find_mut<'a>(doc: &'a mut VaultDocument, id: &str) -> Result<&'a mut Item> {
    doc.items
        .iter_mut()
        .find(|i| i.id == id)
        .ok_or(VaultError::NotFound)
}

/// Values that never leave the core, even for editing.
fn strip_internal(item: &mut Item) {
    if let Some(Data::Login(l)) = &mut item.data {
        for c in &mut l.fido2_credentials {
            c.key_value.clear();
        }
    }
    for a in &mut item.attachments {
        a.data.clear();
    }
    // KeePass data Passw0rd has no field for (entry history holds old passwords).
    item.extensions.clear();
}

/// A copy safe to hand to the shell for editing (secrets included, internal values stripped).
#[must_use]
pub fn for_edit(item: &Item) -> Item {
    let mut copy = item.clone();
    strip_internal(&mut copy);
    copy
}

/// A copy with every secret blanked, and the list of secret fields that had a value.
#[must_use]
pub fn redacted(item: &Item) -> (Item, Vec<FieldKind>) {
    let mut copy = for_edit(item);
    let mut present = Vec::new();
    let blank = |s: &mut String, kind: FieldKind, present: &mut Vec<FieldKind>| {
        if !s.is_empty() {
            present.push(kind);
            s.clear();
        }
    };
    match &mut copy.data {
        Some(Data::Login(l)) => {
            blank(&mut l.password, FieldKind::Password, &mut present);
            blank(&mut l.totp, FieldKind::TotpSecret, &mut present);
        }
        Some(Data::Card(c)) => {
            blank(&mut c.number, FieldKind::CardNumber, &mut present);
            blank(&mut c.code, FieldKind::CardCode, &mut present);
        }
        Some(Data::Identity(i)) => {
            blank(&mut i.ssn, FieldKind::IdentitySsn, &mut present);
            blank(
                &mut i.passport_number,
                FieldKind::IdentityPassport,
                &mut present,
            );
            blank(
                &mut i.license_number,
                FieldKind::IdentityLicense,
                &mut present,
            );
        }
        Some(Data::SshKey(k)) => blank(&mut k.private_key, FieldKind::SshPrivateKey, &mut present),
        Some(data @ (Data::BankAccount(_) | Data::DriversLicense(_) | Data::Passport(_))) => {
            let mut any = false;
            for &n in type_secrets(data) {
                if let Some(s) = type_field(data, n)
                    && !s.is_empty()
                {
                    s.clear();
                    any = true;
                }
            }
            if any {
                present.push(FieldKind::TypeField);
            }
        }
        Some(Data::SecureNote(_)) | None => {}
    }
    let mut hidden = false;
    for f in &mut copy.fields {
        if f.r#type == CustomFieldType::Hidden as i32 && !f.value.is_empty() {
            f.value.clear();
            hidden = true;
        }
    }
    if hidden {
        present.push(FieldKind::CustomField);
    }
    if !copy.password_history.is_empty() {
        present.push(FieldKind::PasswordHistory);
        for h in &mut copy.password_history {
            h.password.clear();
        }
    }
    (copy, present)
}

fn validate(item: &Item, doc: &VaultDocument) -> Result<()> {
    let name = item.name.trim();
    if name.is_empty() {
        return Err(VaultError::Invalid("a name is required".into()));
    }
    if name.chars().count() > NAME_MAX {
        return Err(VaultError::Invalid("the name is too long".into()));
    }
    if item.notes.chars().count() > NOTES_MAX {
        return Err(VaultError::Invalid("the notes are too long".into()));
    }
    if item.data.is_none() {
        return Err(VaultError::Invalid("the item has no type".into()));
    }
    if !item.folder_id.is_empty() && !doc.folders.iter().any(|f| f.id == item.folder_id) {
        return Err(VaultError::Invalid("the folder does not exist".into()));
    }
    if item
        .attachments
        .iter()
        .any(|a| a.data.len() as u64 > ATTACHMENT_MAX)
    {
        return Err(VaultError::Invalid(
            "attachments are limited to 100 MiB".into(),
        ));
    }
    Ok(())
}

fn keep_if_blank(new: &mut String, old: &str) {
    if new.is_empty() {
        old.clone_into(new);
    }
}

/// Creates (empty id) or replaces an item. Returns the stored item's id.
pub fn upsert_item(
    doc: &mut VaultDocument,
    incoming: Item,
    keep_blank_secrets: bool,
) -> Result<String> {
    let prepared = prepare_item(doc, incoming, keep_blank_secrets, true)?;
    let id = prepared.item.id.clone();
    if prepared.is_new {
        doc.items.push(prepared.item);
    } else {
        *find_mut(doc, &id)? = prepared.item;
    }
    Ok(id)
}

/// An edited item merged with its stored version, ready to be stored or sent to a server.
#[derive(Debug)]
pub struct PreparedItem {
    pub item: Item,
    pub is_new: bool,
    /// Attachments the edit removed (servers delete these separately).
    pub removed_attachments: Vec<String>,
}

/// Validates an edit and merges it with the stored item: restores values that never leave the
/// core (and blank secrets, if asked), records replaced passwords in the history and stamps
/// dates. `inline_attachments=false` (Bitwarden) keeps the stored attachment list, minus the ones
/// the edit removed, because attachment contents live on the server.
pub fn prepare_item(
    doc: &VaultDocument,
    mut incoming: Item,
    keep_blank_secrets: bool,
    inline_attachments: bool,
) -> Result<PreparedItem> {
    validate(&incoming, doc)?;
    let now = now_ms();
    incoming.name = incoming.name.trim().to_owned();
    incoming.revision_date = now;

    if incoming.id.is_empty() {
        incoming.id = uuid_v4()?;
        incoming.creation_date = now;
        incoming.deleted_date = 0;
        incoming.extensions.clear();
        if let Some(Data::Login(l)) = &mut incoming.data
            && !l.password.is_empty()
        {
            l.password_revision_date = now;
        }
        if inline_attachments {
            for a in &mut incoming.attachments {
                if a.id.is_empty() {
                    a.id = uuid_v4()?;
                }
                a.size = a.data.len() as u64;
            }
        } else {
            incoming.attachments.clear();
        }
        return Ok(PreparedItem {
            item: incoming,
            is_new: true,
            removed_attachments: Vec::new(),
        });
    }

    let existing = find(doc, &incoming.id)?.clone();
    incoming.creation_date = existing.creation_date;
    incoming.deleted_date = existing.deleted_date;
    incoming.archived_date = existing.archived_date;
    incoming
        .organization_id
        .clone_from(&existing.organization_id);
    incoming.collection_ids.clone_from(&existing.collection_ids);
    incoming.password_history = existing.password_history.clone();
    // Format data (KeePass history, icons, ...) never leaves the core.
    incoming.extensions.clone_from(&existing.extensions);

    // Restore values that never leave the core (and, if asked, secrets left blank).
    match (&mut incoming.data, &existing.data) {
        (Some(Data::Login(new)), Some(Data::Login(old))) => {
            if keep_blank_secrets {
                keep_if_blank(&mut new.password, &old.password);
                keep_if_blank(&mut new.totp, &old.totp);
            }
            for c in &mut new.fido2_credentials {
                if c.key_value.is_empty()
                    && let Some(o) = old
                        .fido2_credentials
                        .iter()
                        .find(|o| o.credential_id == c.credential_id)
                {
                    c.key_value.clone_from(&o.key_value);
                }
            }
            new.password_revision_date = old.password_revision_date;
            if new.password != old.password {
                new.password_revision_date = now;
                if !old.password.is_empty() {
                    record_history(&mut incoming.password_history, &old.password, now);
                }
            }
        }
        (Some(Data::Card(new)), Some(Data::Card(old))) if keep_blank_secrets => {
            keep_if_blank(&mut new.number, &old.number);
            keep_if_blank(&mut new.code, &old.code);
        }
        (Some(Data::Identity(new)), Some(Data::Identity(old))) if keep_blank_secrets => {
            keep_if_blank(&mut new.ssn, &old.ssn);
            keep_if_blank(&mut new.passport_number, &old.passport_number);
            keep_if_blank(&mut new.license_number, &old.license_number);
        }
        (Some(Data::SshKey(new)), Some(Data::SshKey(old))) if keep_blank_secrets => {
            keep_if_blank(&mut new.private_key, &old.private_key);
        }
        (Some(new), Some(old)) if keep_blank_secrets && item_type_of(new) == item_type_of(old) => {
            let mut old = old.clone();
            for &n in type_secrets(new) {
                if let (Some(dst), Some(src)) = (type_field(new, n), type_field(&mut old, n)) {
                    keep_if_blank(dst, src);
                }
            }
        }
        _ => {}
    }

    // Hidden custom fields: restore blanks (redacted edits) and record replaced values.
    let old_hidden: HashMap<&str, &str> = existing
        .fields
        .iter()
        .filter(|f| f.r#type == CustomFieldType::Hidden as i32)
        .map(|f| (f.name.as_str(), f.value.as_str()))
        .collect();
    for f in &mut incoming.fields {
        if f.r#type != CustomFieldType::Hidden as i32 {
            continue;
        }
        if let Some(&old) = old_hidden.get(f.name.as_str()) {
            if keep_blank_secrets && f.value.is_empty() {
                old.clone_into(&mut f.value);
            } else if !old.is_empty() && f.value != old {
                record_history(&mut incoming.password_history, old, now);
            }
        }
    }

    let kept: HashSet<&str> = incoming.attachments.iter().map(|a| a.id.as_str()).collect();
    let removed_attachments: Vec<String> = existing
        .attachments
        .iter()
        .filter(|o| !kept.contains(o.id.as_str()))
        .map(|o| o.id.clone())
        .collect();
    if inline_attachments {
        // Attachments: content is restored by id; new attachments get ids.
        for a in &mut incoming.attachments {
            if a.data.is_empty()
                && let Some(o) = existing.attachments.iter().find(|o| o.id == a.id)
            {
                a.data.clone_from(&o.data);
            }
            if a.id.is_empty() {
                a.id = uuid_v4()?;
            }
            a.size = a.data.len() as u64;
        }
        incoming.attachments.retain(|a| !a.data.is_empty());
    } else {
        incoming.attachments = existing
            .attachments
            .iter()
            .filter(|o| kept.contains(o.id.as_str()))
            .cloned()
            .collect();
    }

    Ok(PreparedItem {
        item: incoming,
        is_new: false,
        removed_attachments,
    })
}

fn item_type_of(data: &Data) -> std::mem::Discriminant<Data> {
    std::mem::discriminant(data)
}

fn record_history(history: &mut Vec<PasswordHistoryEntry>, old: &str, now: i64) {
    history.insert(
        0,
        PasswordHistoryEntry {
            password: old.to_owned(),
            last_used_date: now,
        },
    );
    history.truncate(PASSWORD_HISTORY_MAX);
}

/// Adds a file to an item. Returns the attachment id.
pub fn add_attachment(
    doc: &mut VaultDocument,
    item_id: &str,
    file_name: &str,
    data: Vec<u8>,
) -> Result<String> {
    if data.len() as u64 > ATTACHMENT_MAX {
        return Err(VaultError::Invalid(
            "attachments are limited to 100 MiB".into(),
        ));
    }
    let file_name = file_name.trim();
    if file_name.is_empty() {
        return Err(VaultError::Invalid("the file has no name".into()));
    }
    let id = uuid_v4()?;
    let item = find_mut(doc, item_id)?;
    item.attachments.push(passw0rd_proto::v1::Attachment {
        id: id.clone(),
        file_name: file_name.to_owned(),
        size: data.len() as u64,
        data,
    });
    item.revision_date = now_ms();
    Ok(id)
}

pub fn attachment_data<'a>(item: &'a Item, attachment_id: &str) -> Result<&'a [u8]> {
    item.attachments
        .iter()
        .find(|a| a.id == attachment_id)
        .map(|a| a.data.as_slice())
        .ok_or(VaultError::NotFound)
}

pub fn trash_item(doc: &mut VaultDocument, id: &str) -> Result<()> {
    let now = now_ms();
    let item = find_mut(doc, id)?;
    item.deleted_date = now;
    item.revision_date = now;
    Ok(())
}

pub fn restore_item(doc: &mut VaultDocument, id: &str) -> Result<()> {
    let item = find_mut(doc, id)?;
    item.deleted_date = 0;
    item.revision_date = now_ms();
    Ok(())
}

pub fn delete_permanently(doc: &mut VaultDocument, id: &str) -> Result<()> {
    let before = doc.items.len();
    doc.items.retain(|i| i.id != id);
    if doc.items.len() == before {
        return Err(VaultError::NotFound);
    }
    tombstone(doc, id, TombstoneKind::Item);
    Ok(())
}

fn tombstone(doc: &mut VaultDocument, id: &str, kind: TombstoneKind) {
    doc.tombstones.retain(|t| t.id != id);
    doc.tombstones.push(Tombstone {
        id: id.to_owned(),
        deleted_at: now_ms(),
        kind: kind as i32,
    });
}

/// Permanently deletes trashed items (all of them, or only those older than the retention period).
pub fn purge_trash(doc: &mut VaultDocument, only_expired: bool) -> usize {
    let cutoff = now_ms() - TRASH_RETENTION_MS;
    let ids: Vec<String> = doc
        .items
        .iter()
        .filter(|i| i.deleted_date != 0 && (!only_expired || i.deleted_date < cutoff))
        .map(|i| i.id.clone())
        .collect();
    for id in &ids {
        doc.items.retain(|i| &i.id != id);
        tombstone(doc, id, TombstoneKind::Item);
    }
    ids.len()
}

pub fn set_favorite(doc: &mut VaultDocument, id: &str, favorite: bool) -> Result<()> {
    let item = find_mut(doc, id)?;
    if item.favorite != favorite {
        item.favorite = favorite;
        item.revision_date = now_ms();
    }
    Ok(())
}

pub fn upsert_folder(doc: &mut VaultDocument, mut folder: Folder) -> Result<Folder> {
    let name = folder.name.trim().trim_matches('/').to_owned();
    if name.is_empty() || name.split('/').any(|p| p.trim().is_empty()) {
        return Err(VaultError::Invalid("enter a folder name".into()));
    }
    if doc
        .folders
        .iter()
        .any(|f| f.id != folder.id && f.name.eq_ignore_ascii_case(&name))
    {
        return Err(VaultError::Invalid("a folder with that name exists".into()));
    }
    folder.name = name;
    folder.revision_date = now_ms();
    if folder.id.is_empty() {
        folder.id = uuid_v4()?;
        doc.folders.push(folder.clone());
    } else {
        let slot = doc
            .folders
            .iter_mut()
            .find(|f| f.id == folder.id)
            .ok_or(VaultError::NotFound)?;
        *slot = folder.clone();
    }
    Ok(folder)
}

pub fn delete_folder(doc: &mut VaultDocument, id: &str) -> Result<()> {
    let before = doc.folders.len();
    doc.folders.retain(|f| f.id != id);
    if doc.folders.len() == before {
        return Err(VaultError::NotFound);
    }
    let now = now_ms();
    for i in doc.items.iter_mut().filter(|i| i.folder_id == id) {
        i.folder_id.clear();
        i.revision_date = now;
    }
    tombstone(doc, id, TombstoneKind::Folder);
    Ok(())
}

fn non_empty(s: &str) -> Result<Zeroizing<String>> {
    if s.is_empty() {
        Err(VaultError::NotFound)
    } else {
        Ok(Zeroizing::new(s.to_owned()))
    }
}

/// The plaintext of one field (for reveal / copy). TOTP yields the *current code*, not the seed.
pub fn field_value(item: &Item, field: &FieldRef) -> Result<Zeroizing<String>> {
    let kind = FieldKind::try_from(field.kind).map_err(|_| VaultError::NotFound)?;
    let index = field.index as usize;
    match (kind, &item.data) {
        (FieldKind::Notes, _) => non_empty(&item.notes),
        (FieldKind::CustomField, _) => {
            non_empty(&item.fields.get(index).ok_or(VaultError::NotFound)?.value)
        }
        (FieldKind::PasswordHistory, _) => non_empty(
            &item
                .password_history
                .get(index)
                .ok_or(VaultError::NotFound)?
                .password,
        ),
        (FieldKind::Username, Some(Data::Login(l))) => non_empty(&l.username),
        (FieldKind::Password, Some(Data::Login(l))) => non_empty(&l.password),
        (FieldKind::TotpSecret, Some(Data::Login(l))) => non_empty(&l.totp),
        (FieldKind::Totp, Some(Data::Login(l))) => {
            let totp = passw0rd_tools::totp::Totp::parse(&l.totp)
                .map_err(|e| VaultError::Invalid(e.to_string()))?;
            let (code, _) = totp
                .code_at(unix_seconds())
                .map_err(|e| VaultError::Invalid(e.to_string()))?;
            Ok(code)
        }
        (FieldKind::Uri, Some(Data::Login(l))) => {
            non_empty(&l.uris.get(index).ok_or(VaultError::NotFound)?.uri)
        }
        (FieldKind::CardNumber, Some(Data::Card(c))) => non_empty(&c.number),
        (FieldKind::CardCode, Some(Data::Card(c))) => non_empty(&c.code),
        (FieldKind::CardholderName, Some(Data::Card(c))) => non_empty(&c.cardholder_name),
        (FieldKind::CardExpiration, Some(Data::Card(c))) => {
            non_empty(format!("{}/{}", c.exp_month, c.exp_year).trim_matches('/'))
        }
        (FieldKind::TypeField, Some(data)) => {
            // The clone is wiped on drop by the core's zeroizing global allocator.
            let mut data = data.clone();
            type_field(&mut data, field.index).map_or(Err(VaultError::NotFound), |s| non_empty(s))
        }
        (FieldKind::SshPrivateKey, Some(Data::SshKey(k))) => non_empty(&k.private_key),
        (FieldKind::SshPublicKey, Some(Data::SshKey(k))) => non_empty(&k.public_key),
        (FieldKind::SshFingerprint, Some(Data::SshKey(k))) => non_empty(&k.fingerprint),
        (FieldKind::IdentityEmail, Some(Data::Identity(i))) => non_empty(&i.email),
        (FieldKind::IdentityPhone, Some(Data::Identity(i))) => non_empty(&i.phone),
        (FieldKind::IdentitySsn, Some(Data::Identity(i))) => non_empty(&i.ssn),
        (FieldKind::IdentityPassport, Some(Data::Identity(i))) => non_empty(&i.passport_number),
        (FieldKind::IdentityLicense, Some(Data::Identity(i))) => non_empty(&i.license_number),
        (FieldKind::IdentityUsername, Some(Data::Identity(i))) => non_empty(&i.username),
        (FieldKind::IdentityFullName, Some(Data::Identity(i))) => non_empty(
            &[&i.title, &i.first_name, &i.middle_name, &i.last_name]
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        ),
        (FieldKind::IdentityAddress, Some(Data::Identity(i))) => {
            let city_line = [&i.city, &i.state, &i.postal_code]
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            non_empty(
                &[
                    &i.address1,
                    &i.address2,
                    &i.address3,
                    &city_line,
                    &i.country,
                ]
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            )
        }
        _ => Err(VaultError::NotFound),
    }
}

#[must_use]
pub fn unix_seconds() -> u64 {
    u64::try_from(now_ms() / 1000).unwrap_or(0)
}

/// Merges `theirs` (e.g. the file as another device saved it) into `ours`.
///
/// Rules: newest `revision_date` wins per item / folder; a tombstone deletes any copy not revised
/// after the deletion; a password lost by the losing side is kept in the winner's history.
/// Returns whether `ours` changed.
pub fn merge(ours: &mut VaultDocument, theirs: &VaultDocument) -> bool {
    let mut changed = false;

    // Tombstones: union, newest deletion wins.
    for t in &theirs.tombstones {
        match ours.tombstones.iter_mut().find(|o| o.id == t.id) {
            Some(o) if o.deleted_at >= t.deleted_at => {}
            Some(o) => {
                *o = t.clone();
                changed = true;
            }
            None => {
                ours.tombstones.push(t.clone());
                changed = true;
            }
        }
    }
    let dead: HashMap<&str, i64> = ours
        .tombstones
        .iter()
        .map(|t| (t.id.as_str(), t.deleted_at))
        .collect();
    let is_dead = |id: &str, revised: i64| dead.get(id).is_some_and(|&at| at >= revised);

    // Items.
    for theirs_item in &theirs.items {
        if is_dead(&theirs_item.id, theirs_item.revision_date) {
            continue;
        }
        match ours.items.iter_mut().find(|i| i.id == theirs_item.id) {
            Some(mine) if theirs_item.revision_date > mine.revision_date => {
                let mut winner = theirs_item.clone();
                keep_lost_password(&mut winner, mine);
                *mine = winner;
                changed = true;
            }
            Some(mine) if theirs_item.revision_date < mine.revision_date => {
                let loser = theirs_item.clone();
                changed |= keep_lost_password(mine, &loser);
            }
            Some(_) => {}
            None => {
                ours.items.push(theirs_item.clone());
                changed = true;
            }
        }
    }
    let before = ours.items.len();
    ours.items.retain(|i| !is_dead(&i.id, i.revision_date));
    changed |= ours.items.len() != before;

    // Folders.
    for f in &theirs.folders {
        if is_dead(&f.id, f.revision_date) {
            continue;
        }
        match ours.folders.iter_mut().find(|o| o.id == f.id) {
            Some(o) if f.revision_date > o.revision_date => {
                *o = f.clone();
                changed = true;
            }
            Some(_) => {}
            None => {
                ours.folders.push(f.clone());
                changed = true;
            }
        }
    }
    let before = ours.folders.len();
    ours.folders.retain(|f| !is_dead(&f.id, f.revision_date));
    changed |= ours.folders.len() != before;

    // Items must not point at folders that no longer exist.
    let folders: HashSet<&str> = ours.folders.iter().map(|f| f.id.as_str()).collect();
    let orphans: Vec<usize> = ours
        .items
        .iter()
        .enumerate()
        .filter(|(_, i)| !i.folder_id.is_empty() && !folders.contains(i.folder_id.as_str()))
        .map(|(n, _)| n)
        .collect();
    for n in orphans {
        ours.items[n].folder_id.clear();
        changed = true;
    }
    changed
}

/// If `loser` had a different login password than `winner`, keep it in the winner's history.
fn keep_lost_password(winner: &mut Item, loser: &Item) -> bool {
    let (Some(Data::Login(w)), Some(Data::Login(l))) = (&winner.data, &loser.data) else {
        return false;
    };
    if l.password.is_empty()
        || l.password == w.password
        || winner
            .password_history
            .iter()
            .any(|h| h.password == l.password)
    {
        return false;
    }
    let lost = l.password.clone();
    record_history(&mut winner.password_history, &lost, loser.revision_date);
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use passw0rd_proto::v1::{Login, LoginUri};

    #[test]
    fn summary_first_uri_skips_regex() {
        let login = |uris: Vec<LoginUri>| Item {
            id: "1".into(),
            name: "Preview".into(),
            data: Some(Data::Login(Login {
                uris,
                ..Login::default()
            })),
            ..Item::default()
        };
        let mixed = login(vec![
            LoginUri {
                uri: r"preview\.example\.com".into(),
                r#match: UriMatch::Regex as i32,
            },
            LoginUri {
                uri: "https://preview.example.com".into(),
                r#match: UriMatch::Host as i32,
            },
        ]);
        assert_eq!(summary(&mixed).first_uri, "https://preview.example.com");

        let regex_only = login(vec![LoginUri {
            uri: "https://example.com/(login|signin)".into(),
            r#match: UriMatch::Regex as i32,
        }]);
        assert_eq!(summary(&regex_only).first_uri, "");
    }

    #[test]
    fn search_terms() {
        const DAY: i64 = 86_400_000;
        let now = now_ms();
        let item = |name: &str, expiry: i64, totp: &str| Item {
            id: name.into(),
            name: name.into(),
            expiry_date: expiry,
            data: Some(Data::Login(Login {
                totp: totp.into(),
                ..Login::default()
            })),
            ..Item::default()
        };
        let doc = VaultDocument {
            items: vec![
                item("Old router", now - DAY, ""),
                item("Mail", now + 3 * DAY, "JBSWY3DPEHPK3PXP"),
                item("Bank", 0, "JBSWY3DPEHPK3PXP"),
            ],
            ..VaultDocument::default()
        };
        let names = |q: &str| {
            list(&doc, None, q)
                .items
                .into_iter()
                .map(|s| s.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(names("is:expired"), ["Old router"]);
        assert_eq!(names("IS:EXPIRED-7"), ["Mail", "Old router"]);
        assert_eq!(names("has:totp"), ["Bank", "Mail"]);
        assert_eq!(names("has:totp is:expired-7"), ["Mail"]);
        assert_eq!(names("is:expired router"), ["Old router"]);
        assert_eq!(names("is:expired mail"), [] as [String; 0]);
        // Not a search term: plain text.
        assert_eq!(names("is:expiredx"), [] as [String; 0]);
    }
}
