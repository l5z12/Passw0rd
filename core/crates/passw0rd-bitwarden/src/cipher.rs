//! Bitwarden ciphers ↔ the unified item model.
//!
//! Decryption keeps the server's JSON next to the decrypted item ([`CipherMeta::raw`]) so an
//! update can carry fields this client does not model (they stay encrypted with the same key).

use passw0rd_crypto::symmetric::SymmetricKey;
use passw0rd_crypto::{b64, sha256};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{
    Attachment, BankAccount, Card, CustomField, DriversLicense, Fido2Credential, Identity, Item,
    ItemPermissions, Login, LoginUri, Passport, PasswordHistoryEntry, SecureNote, SshKey,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::keys::{AccountKeys, enc, unwrap_symmetric};
use crate::{BwError, Result, time};

pub const TYPE_LOGIN: u8 = 1;
pub const TYPE_SECURE_NOTE: u8 = 2;
pub const TYPE_CARD: u8 = 3;
pub const TYPE_IDENTITY: u8 = 4;
pub const TYPE_SSH_KEY: u8 = 5;
pub const TYPE_BANK_ACCOUNT: u8 = 6;
pub const TYPE_DRIVERS_LICENSE: u8 = 7;
pub const TYPE_PASSPORT: u8 = 8;

type S = Option<String>;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct UriJson {
    uri: S,
    #[serde(rename = "match")]
    match_type: Option<u8>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Fido2Json {
    credential_id: S,
    key_type: S,
    key_algorithm: S,
    key_curve: S,
    key_value: S,
    rp_id: S,
    rp_name: S,
    user_handle: S,
    user_name: S,
    user_display_name: S,
    counter: S,
    discoverable: S,
    creation_date: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct LoginJson {
    username: S,
    password: S,
    password_revision_date: S,
    totp: S,
    uris: Option<Vec<UriJson>>,
    fido2_credentials: Option<Vec<Fido2Json>>,
    autofill_on_page_load: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct CardJson {
    cardholder_name: S,
    brand: S,
    number: S,
    exp_month: S,
    exp_year: S,
    code: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct IdentityJson {
    title: S,
    first_name: S,
    middle_name: S,
    last_name: S,
    address1: S,
    address2: S,
    address3: S,
    city: S,
    state: S,
    postal_code: S,
    country: S,
    company: S,
    email: S,
    phone: S,
    ssn: S,
    username: S,
    passport_number: S,
    license_number: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SshKeyJson {
    private_key: S,
    public_key: S,
    key_fingerprint: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct BankAccountJson {
    bank_name: S,
    name_on_account: S,
    account_type: S,
    account_number: S,
    routing_number: S,
    branch_number: S,
    pin: S,
    swift_code: S,
    iban: S,
    bank_contact_phone: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct DriversLicenseJson {
    first_name: S,
    middle_name: S,
    last_name: S,
    date_of_birth: S,
    license_number: S,
    issuing_country: S,
    issuing_state: S,
    issue_date: S,
    issuing_authority: S,
    expiration_date: S,
    license_class: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PassportJson {
    surname: S,
    given_name: S,
    date_of_birth: S,
    sex: S,
    birth_place: S,
    nationality: S,
    passport_number: S,
    passport_type: S,
    issuing_country: S,
    issuing_authority: S,
    issue_date: S,
    expiration_date: S,
    national_identification_number: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct FieldJson {
    #[serde(rename = "type")]
    kind: Option<i32>,
    name: S,
    value: S,
    linked_id: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct HistoryJson {
    password: S,
    last_used_date: S,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AttachmentJson {
    id: S,
    url: S,
    file_name: S,
    key: S,
    size: Option<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PermissionsJson {
    delete: Option<bool>,
    restore: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct CipherJson {
    id: String,
    organization_id: S,
    folder_id: S,
    #[serde(rename = "type")]
    kind: u8,
    name: S,
    notes: S,
    favorite: bool,
    reprompt: Option<i32>,
    key: S,
    login: Option<LoginJson>,
    card: Option<CardJson>,
    identity: Option<IdentityJson>,
    ssh_key: Option<SshKeyJson>,
    bank_account: Option<BankAccountJson>,
    drivers_license: Option<DriversLicenseJson>,
    passport: Option<PassportJson>,
    fields: Option<Vec<FieldJson>>,
    password_history: Option<Vec<HistoryJson>>,
    attachments: Option<Vec<AttachmentJson>>,
    collection_ids: Option<Vec<String>>,
    edit: Option<bool>,
    view_password: Option<bool>,
    permissions: Option<PermissionsJson>,
    revision_date: S,
    creation_date: S,
    deleted_date: S,
    archived_date: S,
    data: S,
}

/// Server-side details of an attachment (the file itself stays on the server).
#[derive(Debug, Clone)]
pub struct AttachmentMeta {
    pub id: String,
    pub url: String,
    /// The attachment key, encrypted with the cipher key (absent for very old attachments,
    /// which are encrypted with the cipher key directly).
    pub protected_key: Option<String>,
    pub protected_file_name: String,
}

/// What the account keeps about a cipher besides the decrypted item.
#[derive(Debug, Clone)]
pub struct CipherMeta {
    /// The cipher as the server sent it (normalized JSON).
    pub raw: Value,
    /// `revisionDate` exactly as sent; returned as `lastKnownRevisionDate` on update.
    pub revision: String,
    pub permissions: ItemPermissions,
    pub attachments: Vec<AttachmentMeta>,
    /// Set when the cipher could not be decrypted (wrong key, unsupported format); the item is a
    /// read-only placeholder and is never written back.
    pub broken: Option<String>,
}

fn utf8(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| BwError::Protocol("decrypted text is not UTF-8".into()))
}

fn dec(key: &SymmetricKey, value: Option<&String>) -> Result<String> {
    match value.map(String::as_str) {
        None | Some("") => Ok(String::new()),
        Some(s) => {
            let plain = key
                .decrypt(&enc(s)?)
                .map_err(|_| BwError::Protocol("a field could not be decrypted".into()))?;
            utf8(&plain)
        }
    }
}

fn date(s: Option<&String>) -> i64 {
    time::parse_or_zero(s.map(String::as_str))
}

fn non_empty(s: Option<&String>) -> String {
    s.cloned().unwrap_or_default()
}

/// The effective key of a cipher: its own key if it has one, else the owner's key.
pub fn cipher_key(base: &SymmetricKey, protected_cipher_key: Option<&str>) -> Result<SymmetricKey> {
    match protected_cipher_key.filter(|k| !k.is_empty()) {
        Some(k) => unwrap_symmetric(base, k),
        None => Ok(base.duplicate()),
    }
}

/// Decrypts a cipher. Undecryptable ciphers become read-only placeholders instead of failing the
/// whole sync.
#[must_use]
pub fn decrypt(raw: Value, keys: &AccountKeys) -> (Item, CipherMeta) {
    let c: CipherJson = serde_json::from_value(raw.clone()).unwrap_or_default();
    let permissions = permissions_of(&c);
    let base_meta = CipherMeta {
        revision: non_empty(c.revision_date.as_ref()),
        raw,
        permissions,
        attachments: Vec::new(),
        broken: None,
    };
    match decrypt_inner(&c, keys) {
        Ok((item, attachments)) => (
            item,
            CipherMeta {
                attachments,
                ..base_meta
            },
        ),
        Err(e) => {
            let item = Item {
                id: c.id.clone(),
                name: "[cannot decrypt this item]".into(),
                notes: format!("Passw0rd could not decrypt this item: {e}"),
                organization_id: non_empty(c.organization_id.as_ref()),
                folder_id: non_empty(c.folder_id.as_ref()),
                collection_ids: c.collection_ids.clone().unwrap_or_default(),
                revision_date: date(c.revision_date.as_ref()),
                creation_date: date(c.creation_date.as_ref()),
                deleted_date: date(c.deleted_date.as_ref()),
                data: Some(Data::SecureNote(SecureNote {})),
                ..Item::default()
            };
            let meta = CipherMeta {
                broken: Some(e.to_string()),
                permissions: ItemPermissions {
                    edit: false,
                    organize: false,
                    ..base_meta.permissions
                },
                ..base_meta
            };
            (item, meta)
        }
    }
}

fn permissions_of(c: &CipherJson) -> ItemPermissions {
    let edit = c.edit.unwrap_or(true);
    let p = c.permissions.as_ref();
    ItemPermissions {
        edit,
        view_password: c.view_password.unwrap_or(true),
        delete: p.and_then(|p| p.delete).unwrap_or(edit),
        restore: p.and_then(|p| p.restore).unwrap_or(edit),
        organize: true,
    }
}

/// The per-type object: the typed field, or (newer servers) parsed out of `data`.
fn typed<T: for<'de> Deserialize<'de> + Default>(field: Option<T>, data: Option<&String>) -> T {
    field
        .or_else(|| {
            data.and_then(|d| serde_json::from_str::<Value>(d).ok())
                .map(crate::json::normalize)
                .and_then(|v| serde_json::from_value(v).ok())
        })
        .unwrap_or_default()
}

#[allow(clippy::too_many_lines)] // One block per Bitwarden item type.
fn decrypt_inner(c: &CipherJson, keys: &AccountKeys) -> Result<(Item, Vec<AttachmentMeta>)> {
    if c.data
        .as_deref()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .is_some_and(|v| v.get("format_version").is_some())
    {
        return Err(BwError::Unsupported(
            "the item uses a newer Bitwarden storage format".into(),
        ));
    }
    let org = non_empty(c.organization_id.as_ref());
    let key = cipher_key(keys.owner_key(&org)?, c.key.as_deref())?;
    let d = |v: &Option<String>| dec(&key, v.as_ref());

    let data = match c.kind {
        TYPE_LOGIN => {
            let l: LoginJson = typed(c.login.clone(), c.data.as_ref());
            let mut uris = Vec::new();
            for u in l.uris.as_deref().unwrap_or_default() {
                uris.push(LoginUri {
                    uri: d(&u.uri)?,
                    r#match: u.match_type.map_or(0, |m| i32::from(m) + 1),
                });
            }
            let mut fido2 = Vec::new();
            for f in l.fido2_credentials.as_deref().unwrap_or_default() {
                fido2.push(Fido2Credential {
                    credential_id: d(&f.credential_id)?,
                    key_type: d(&f.key_type)?,
                    key_algorithm: d(&f.key_algorithm)?,
                    key_curve: d(&f.key_curve)?,
                    key_value: d(&f.key_value)?,
                    rp_id: d(&f.rp_id)?,
                    rp_name: d(&f.rp_name)?,
                    user_handle: d(&f.user_handle)?,
                    user_name: d(&f.user_name)?,
                    user_display_name: d(&f.user_display_name)?,
                    counter: d(&f.counter)?.trim().parse().unwrap_or(0),
                    discoverable: d(&f.discoverable)?.trim().eq_ignore_ascii_case("true"),
                    creation_date: date(f.creation_date.as_ref()),
                });
            }
            Data::Login(Login {
                username: d(&l.username)?,
                password: d(&l.password)?,
                password_revision_date: date(l.password_revision_date.as_ref()),
                totp: d(&l.totp)?,
                uris,
                fido2_credentials: fido2,
                autofill_on_page_load: l.autofill_on_page_load.unwrap_or(false),
            })
        }
        TYPE_SECURE_NOTE => Data::SecureNote(SecureNote {}),
        TYPE_CARD => {
            let x: CardJson = typed(c.card.clone(), c.data.as_ref());
            Data::Card(Card {
                cardholder_name: d(&x.cardholder_name)?,
                brand: d(&x.brand)?,
                number: d(&x.number)?,
                exp_month: d(&x.exp_month)?,
                exp_year: d(&x.exp_year)?,
                code: d(&x.code)?,
            })
        }
        TYPE_IDENTITY => {
            let x: IdentityJson = typed(c.identity.clone(), c.data.as_ref());
            Data::Identity(Identity {
                title: d(&x.title)?,
                first_name: d(&x.first_name)?,
                middle_name: d(&x.middle_name)?,
                last_name: d(&x.last_name)?,
                address1: d(&x.address1)?,
                address2: d(&x.address2)?,
                address3: d(&x.address3)?,
                city: d(&x.city)?,
                state: d(&x.state)?,
                postal_code: d(&x.postal_code)?,
                country: d(&x.country)?,
                company: d(&x.company)?,
                email: d(&x.email)?,
                phone: d(&x.phone)?,
                ssn: d(&x.ssn)?,
                username: d(&x.username)?,
                passport_number: d(&x.passport_number)?,
                license_number: d(&x.license_number)?,
            })
        }
        TYPE_SSH_KEY => {
            let x: SshKeyJson = typed(c.ssh_key.clone(), c.data.as_ref());
            Data::SshKey(SshKey {
                private_key: d(&x.private_key)?,
                public_key: d(&x.public_key)?,
                fingerprint: d(&x.key_fingerprint)?,
            })
        }
        TYPE_BANK_ACCOUNT => {
            let x: BankAccountJson = typed(c.bank_account.clone(), c.data.as_ref());
            Data::BankAccount(BankAccount {
                bank_name: d(&x.bank_name)?,
                name_on_account: d(&x.name_on_account)?,
                account_type: d(&x.account_type)?,
                account_number: d(&x.account_number)?,
                routing_number: d(&x.routing_number)?,
                branch_number: d(&x.branch_number)?,
                pin: d(&x.pin)?,
                swift_code: d(&x.swift_code)?,
                iban: d(&x.iban)?,
                bank_contact_phone: d(&x.bank_contact_phone)?,
            })
        }
        TYPE_DRIVERS_LICENSE => {
            let x: DriversLicenseJson = typed(c.drivers_license.clone(), c.data.as_ref());
            Data::DriversLicense(DriversLicense {
                first_name: d(&x.first_name)?,
                middle_name: d(&x.middle_name)?,
                last_name: d(&x.last_name)?,
                date_of_birth: d(&x.date_of_birth)?,
                license_number: d(&x.license_number)?,
                issuing_country: d(&x.issuing_country)?,
                issuing_state: d(&x.issuing_state)?,
                issue_date: d(&x.issue_date)?,
                issuing_authority: d(&x.issuing_authority)?,
                expiration_date: d(&x.expiration_date)?,
                license_class: d(&x.license_class)?,
            })
        }
        TYPE_PASSPORT => {
            let x: PassportJson = typed(c.passport.clone(), c.data.as_ref());
            Data::Passport(Passport {
                surname: d(&x.surname)?,
                given_name: d(&x.given_name)?,
                date_of_birth: d(&x.date_of_birth)?,
                sex: d(&x.sex)?,
                birth_place: d(&x.birth_place)?,
                nationality: d(&x.nationality)?,
                passport_number: d(&x.passport_number)?,
                passport_type: d(&x.passport_type)?,
                issuing_country: d(&x.issuing_country)?,
                issuing_authority: d(&x.issuing_authority)?,
                issue_date: d(&x.issue_date)?,
                expiration_date: d(&x.expiration_date)?,
                national_identification_number: d(&x.national_identification_number)?,
            })
        }
        other => {
            return Err(BwError::Unsupported(format!(
                "item type {other} is not supported yet"
            )));
        }
    };

    let mut fields = Vec::new();
    for f in c.fields.as_deref().unwrap_or_default() {
        fields.push(CustomField {
            name: d(&f.name)?,
            value: d(&f.value)?,
            r#type: f.kind.unwrap_or(0),
            linked_id: f.linked_id.unwrap_or(0),
        });
    }
    let mut history = Vec::new();
    for h in c.password_history.as_deref().unwrap_or_default() {
        history.push(PasswordHistoryEntry {
            password: d(&h.password)?,
            last_used_date: date(h.last_used_date.as_ref()),
        });
    }
    let mut attachments = Vec::new();
    let mut metas = Vec::new();
    for a in c.attachments.as_deref().unwrap_or_default() {
        let Some(id) = a.id.clone() else { continue };
        let size = match &a.size {
            Some(Value::String(s)) => s.parse().unwrap_or(0),
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
            _ => 0,
        };
        attachments.push(Attachment {
            id: id.clone(),
            file_name: d(&a.file_name)?,
            size,
            data: Vec::new(),
        });
        metas.push(AttachmentMeta {
            id,
            url: non_empty(a.url.as_ref()),
            protected_key: a.key.clone().filter(|k| !k.is_empty()),
            protected_file_name: non_empty(a.file_name.as_ref()),
        });
    }

    let item = Item {
        id: c.id.clone(),
        name: d(&c.name)?,
        notes: d(&c.notes)?,
        favorite: c.favorite,
        folder_id: non_empty(c.folder_id.as_ref()),
        reprompt: c.reprompt.unwrap_or(0),
        creation_date: date(c.creation_date.as_ref()),
        revision_date: date(c.revision_date.as_ref()),
        deleted_date: date(c.deleted_date.as_ref()),
        data: Some(data),
        fields,
        password_history: history,
        attachments,
        extensions: std::collections::HashMap::new(),
        organization_id: org,
        collection_ids: c.collection_ids.clone().unwrap_or_default(),
        archived_date: date(c.archived_date.as_ref()),
        // Bitwarden items don't expire.
        expiry_date: 0,
    };
    Ok((item, metas))
}

// ---- encryption ---------------------------------------------------------------------------------

fn enc_opt(key: &SymmetricKey, s: &str) -> Result<Value> {
    if s.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(Value::String(key.encrypt(s.as_bytes())?.to_string()))
    }
}

fn id_or_null(s: &str) -> Value {
    if s.is_empty() {
        Value::Null
    } else {
        Value::String(s.to_owned())
    }
}

fn date_or_null(ms: i64) -> Value {
    if ms == 0 {
        Value::Null
    } else {
        Value::String(time::format(ms))
    }
}

/// Starts from the raw sub-object (unknown fields survive) and sets the known ones.
fn merge_object(raw: Option<&Value>, known: Vec<(&str, Value)>) -> Value {
    let mut map = raw
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(Map::new);
    for (k, v) in known {
        map.insert(k.to_owned(), v);
    }
    Value::Object(map)
}

/// Builds a cipher request (create, update or share) for `item`.
///
/// * `key`: the cipher's effective key (its own key, or the owner's key).
/// * `protected_cipher_key`: the cipher key as stored on the server, if the cipher has one.
/// * `meta`: the stored server state (preserved fields, attachments, conflict detection).
#[allow(clippy::too_many_lines)] // One block per Bitwarden item type.
pub fn to_request(
    item: &Item,
    key: &SymmetricKey,
    protected_cipher_key: Option<&str>,
    meta: Option<&CipherMeta>,
    attachment_keys: Option<&Value>,
) -> Result<Value> {
    let raw = meta.map(|m| &m.raw);
    let sub = |name: &str| raw.and_then(|r| r.get(name));
    let e = |s: &str| enc_opt(key, s);

    let (kind, type_key, type_value) = match &item.data {
        Some(Data::Login(l)) => {
            let mut uris = Vec::new();
            for u in &l.uris {
                let checksum = b64::encode(&sha256(u.uri.as_bytes()));
                uris.push(json!({
                    "uri": e(&u.uri)?,
                    "uriChecksum": e(&checksum)?,
                    "match": if u.r#match == 0 { Value::Null } else { json!(u.r#match - 1) },
                }));
            }
            let mut fido2 = Vec::new();
            for f in &l.fido2_credentials {
                fido2.push(json!({
                    "credentialId": e(&f.credential_id)?,
                    "keyType": e(&f.key_type)?,
                    "keyAlgorithm": e(&f.key_algorithm)?,
                    "keyCurve": e(&f.key_curve)?,
                    "keyValue": e(&f.key_value)?,
                    "rpId": e(&f.rp_id)?,
                    "rpName": e(&f.rp_name)?,
                    "userHandle": e(&f.user_handle)?,
                    "userName": e(&f.user_name)?,
                    "userDisplayName": e(&f.user_display_name)?,
                    "counter": e(&f.counter.to_string())?,
                    "discoverable": e(if f.discoverable { "true" } else { "false" })?,
                    "creationDate": date_or_null(f.creation_date),
                }));
            }
            let v = merge_object(
                sub("login"),
                vec![
                    ("username", e(&l.username)?),
                    ("password", e(&l.password)?),
                    (
                        "passwordRevisionDate",
                        date_or_null(l.password_revision_date),
                    ),
                    ("totp", e(&l.totp)?),
                    ("uris", Value::Array(uris)),
                    ("fido2Credentials", Value::Array(fido2)),
                    ("autofillOnPageLoad", json!(l.autofill_on_page_load)),
                    ("uri", Value::Null),
                ],
            );
            (TYPE_LOGIN, "login", v)
        }
        Some(Data::SecureNote(_)) => (
            TYPE_SECURE_NOTE,
            "secureNote",
            merge_object(sub("secureNote"), vec![("type", json!(0))]),
        ),
        Some(Data::Card(c)) => (
            TYPE_CARD,
            "card",
            merge_object(
                sub("card"),
                vec![
                    ("cardholderName", e(&c.cardholder_name)?),
                    ("brand", e(&c.brand)?),
                    ("number", e(&c.number)?),
                    ("expMonth", e(&c.exp_month)?),
                    ("expYear", e(&c.exp_year)?),
                    ("code", e(&c.code)?),
                ],
            ),
        ),
        Some(Data::Identity(i)) => (
            TYPE_IDENTITY,
            "identity",
            merge_object(
                sub("identity"),
                vec![
                    ("title", e(&i.title)?),
                    ("firstName", e(&i.first_name)?),
                    ("middleName", e(&i.middle_name)?),
                    ("lastName", e(&i.last_name)?),
                    ("address1", e(&i.address1)?),
                    ("address2", e(&i.address2)?),
                    ("address3", e(&i.address3)?),
                    ("city", e(&i.city)?),
                    ("state", e(&i.state)?),
                    ("postalCode", e(&i.postal_code)?),
                    ("country", e(&i.country)?),
                    ("company", e(&i.company)?),
                    ("email", e(&i.email)?),
                    ("phone", e(&i.phone)?),
                    ("ssn", e(&i.ssn)?),
                    ("username", e(&i.username)?),
                    ("passportNumber", e(&i.passport_number)?),
                    ("licenseNumber", e(&i.license_number)?),
                ],
            ),
        ),
        Some(Data::SshKey(k)) => (
            TYPE_SSH_KEY,
            "sshKey",
            merge_object(
                sub("sshKey"),
                vec![
                    ("privateKey", e(&k.private_key)?),
                    ("publicKey", e(&k.public_key)?),
                    ("keyFingerprint", e(&k.fingerprint)?),
                ],
            ),
        ),
        Some(Data::BankAccount(b)) => (
            TYPE_BANK_ACCOUNT,
            "bankAccount",
            merge_object(
                sub("bankAccount"),
                vec![
                    ("bankName", e(&b.bank_name)?),
                    ("nameOnAccount", e(&b.name_on_account)?),
                    ("accountType", e(&b.account_type)?),
                    ("accountNumber", e(&b.account_number)?),
                    ("routingNumber", e(&b.routing_number)?),
                    ("branchNumber", e(&b.branch_number)?),
                    ("pin", e(&b.pin)?),
                    ("swiftCode", e(&b.swift_code)?),
                    ("iban", e(&b.iban)?),
                    ("bankContactPhone", e(&b.bank_contact_phone)?),
                ],
            ),
        ),
        Some(Data::DriversLicense(x)) => (
            TYPE_DRIVERS_LICENSE,
            "driversLicense",
            merge_object(
                sub("driversLicense"),
                vec![
                    ("firstName", e(&x.first_name)?),
                    ("middleName", e(&x.middle_name)?),
                    ("lastName", e(&x.last_name)?),
                    ("dateOfBirth", e(&x.date_of_birth)?),
                    ("licenseNumber", e(&x.license_number)?),
                    ("issuingCountry", e(&x.issuing_country)?),
                    ("issuingState", e(&x.issuing_state)?),
                    ("issueDate", e(&x.issue_date)?),
                    ("issuingAuthority", e(&x.issuing_authority)?),
                    ("expirationDate", e(&x.expiration_date)?),
                    ("licenseClass", e(&x.license_class)?),
                ],
            ),
        ),
        Some(Data::Passport(p)) => (
            TYPE_PASSPORT,
            "passport",
            merge_object(
                sub("passport"),
                vec![
                    ("surname", e(&p.surname)?),
                    ("givenName", e(&p.given_name)?),
                    ("dateOfBirth", e(&p.date_of_birth)?),
                    ("sex", e(&p.sex)?),
                    ("birthPlace", e(&p.birth_place)?),
                    ("nationality", e(&p.nationality)?),
                    ("passportNumber", e(&p.passport_number)?),
                    ("passportType", e(&p.passport_type)?),
                    ("issuingCountry", e(&p.issuing_country)?),
                    ("issuingAuthority", e(&p.issuing_authority)?),
                    ("issueDate", e(&p.issue_date)?),
                    ("expirationDate", e(&p.expiration_date)?),
                    (
                        "nationalIdentificationNumber",
                        e(&p.national_identification_number)?,
                    ),
                ],
            ),
        ),
        None => return Err(BwError::Invalid("the item has no type".into())),
    };

    let mut fields = Vec::new();
    for f in &item.fields {
        fields.push(json!({
            "type": f.r#type,
            "name": e(&f.name)?,
            "value": e(&f.value)?,
            "linkedId": if f.linked_id == 0 { Value::Null } else { json!(f.linked_id) },
        }));
    }
    let mut history = Vec::new();
    for h in &item.password_history {
        history.push(json!({
            "password": e(&h.password)?,
            "lastUsedDate": date_or_null(h.last_used_date),
        }));
    }

    let mut body = Map::new();
    body.insert("type".into(), json!(kind));
    body.insert("organizationId".into(), id_or_null(&item.organization_id));
    body.insert("folderId".into(), id_or_null(&item.folder_id));
    body.insert("favorite".into(), json!(item.favorite));
    body.insert("reprompt".into(), json!(item.reprompt));
    body.insert(
        "key".into(),
        protected_cipher_key.map_or(Value::Null, |k| Value::String(k.to_owned())),
    );
    body.insert(
        "name".into(),
        Value::String(key.encrypt(item.name.as_bytes())?.to_string()),
    );
    body.insert("notes".into(), e(&item.notes)?);
    body.insert("fields".into(), Value::Array(fields));
    body.insert(
        "passwordHistory".into(),
        if history.is_empty() {
            Value::Null
        } else {
            Value::Array(history)
        },
    );
    body.insert(type_key.into(), type_value);
    if item.archived_date != 0 {
        body.insert("archivedDate".into(), date_or_null(item.archived_date));
    }
    if let Some(m) = meta {
        if !m.revision.is_empty() {
            body.insert(
                "lastKnownRevisionDate".into(),
                Value::String(m.revision.clone()),
            );
        }
        // Existing attachments: file names and keys exactly as stored, unless re-keyed.
        let mut attachments2 = Map::new();
        for a in &m.attachments {
            if !item.attachments.iter().any(|x| x.id == a.id) {
                continue;
            }
            let entry = attachment_keys
                .and_then(|k| k.get(&a.id))
                .cloned()
                .unwrap_or_else(|| {
                    json!({
                        "fileName": a.protected_file_name,
                        "key": a.protected_key,
                    })
                });
            attachments2.insert(a.id.clone(), entry);
        }
        if !attachments2.is_empty() {
            body.insert("attachments2".into(), Value::Object(attachments2));
        }
    }
    Ok(Value::Object(body))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn keys() -> AccountKeys {
        AccountKeys {
            user_key: SymmetricKey::generate().unwrap(),
            private_key: None,
            org_keys: HashMap::new(),
        }
    }

    fn sample() -> Item {
        Item {
            id: "c1".into(),
            name: "GitHub".into(),
            notes: "work account".into(),
            favorite: true,
            reprompt: 1,
            data: Some(Data::Login(Login {
                username: "octo".into(),
                password: "hunter2".into(),
                password_revision_date: 1_700_000_000_000,
                totp: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
                uris: vec![
                    LoginUri {
                        uri: "https://github.com".into(),
                        r#match: 0,
                    },
                    LoginUri {
                        uri: "https://gist.github.com".into(),
                        r#match: 5,
                    },
                ],
                fido2_credentials: vec![Fido2Credential {
                    credential_id: "abc".into(),
                    key_type: "public-key".into(),
                    key_algorithm: "ECDSA".into(),
                    key_curve: "P-256".into(),
                    key_value: "pkcs8".into(),
                    rp_id: "github.com".into(),
                    counter: 7,
                    discoverable: true,
                    creation_date: 1_700_000_000_000,
                    ..Default::default()
                }],
                autofill_on_page_load: false,
            })),
            fields: vec![CustomField {
                name: "pin".into(),
                value: "1234".into(),
                r#type: 1,
                linked_id: 0,
            }],
            password_history: vec![PasswordHistoryEntry {
                password: "old".into(),
                last_used_date: 1_600_000_000_000,
            }],
            ..Item::default()
        }
    }

    /// Simulates a server: request → stored cipher JSON → response.
    fn as_response(mut request: Value, id: &str) -> Value {
        let m = request.as_object_mut().unwrap();
        m.insert("id".into(), json!(id));
        m.insert("revisionDate".into(), json!("2024-05-01T12:00:00.000Z"));
        m.insert("creationDate".into(), json!("2024-04-01T12:00:00.000Z"));
        m.insert("edit".into(), json!(true));
        m.insert("viewPassword".into(), json!(true));
        crate::json::normalize(request)
    }

    #[test]
    fn login_round_trip() {
        let k = keys();
        let item = sample();
        let req = to_request(&item, &k.user_key, None, None, None).unwrap();
        // Nothing sensitive in clear.
        let text = req.to_string();
        for secret in ["hunter2", "octo", "GitHub", "1234", "pkcs8", "work account"] {
            assert!(!text.contains(secret), "{secret} leaked");
        }
        let (back, meta) = decrypt(as_response(req, "c1"), &k);
        assert!(meta.broken.is_none(), "{:?}", meta.broken);
        assert_eq!(back.name, item.name);
        assert_eq!(back.notes, item.notes);
        assert_eq!(back.reprompt, 1);
        assert!(back.favorite);
        assert_eq!(back.data, item.data);
        assert_eq!(back.fields, item.fields);
        assert_eq!(back.password_history, item.password_history);
        assert_eq!(back.revision_date, 1_714_564_800_000);
    }

    #[test]
    fn every_type_round_trips() {
        let k = keys();
        let datas = vec![
            Data::SecureNote(SecureNote {}),
            Data::Card(Card {
                cardholder_name: "A B".into(),
                number: "4111111111111111".into(),
                code: "123".into(),
                ..Default::default()
            }),
            Data::Identity(Identity {
                first_name: "Ada".into(),
                ssn: "000-00-0000".into(),
                ..Default::default()
            }),
            Data::SshKey(SshKey {
                private_key: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                fingerprint: "SHA256:x".into(),
            }),
            Data::BankAccount(BankAccount {
                bank_name: "Bank".into(),
                iban: "DE00".into(),
                ..Default::default()
            }),
            Data::DriversLicense(DriversLicense {
                license_number: "D123".into(),
                ..Default::default()
            }),
            Data::Passport(Passport {
                passport_number: "P123".into(),
                ..Default::default()
            }),
        ];
        for data in datas {
            let item = Item {
                name: "x".into(),
                data: Some(data),
                ..Item::default()
            };
            let req = to_request(&item, &k.user_key, None, None, None).unwrap();
            let (back, meta) = decrypt(as_response(req, "id"), &k);
            assert!(meta.broken.is_none(), "{:?}", meta.broken);
            assert_eq!(back.data, item.data);
        }
    }

    #[test]
    fn cipher_key_and_unknown_fields_survive() {
        let k = keys();
        let ck = SymmetricKey::generate().unwrap();
        let protected = crate::keys::wrap_symmetric(&k.user_key, &ck).unwrap();
        let item = sample();
        let mut req = to_request(&item, &ck, Some(&protected), None, None).unwrap();
        // A field from a newer client, inside the login object.
        req["login"]["futureField"] = json!("2.opaque");
        let response = as_response(req, "c1");
        let (back, meta) = decrypt(response, &k);
        assert!(meta.broken.is_none());
        assert_eq!(back.data, item.data);
        let again = to_request(&back, &ck, Some(&protected), Some(&meta), None).unwrap();
        assert_eq!(again["login"]["futureField"], json!("2.opaque"));
        assert_eq!(again["key"], json!(protected));
        assert_eq!(
            again["lastKnownRevisionDate"],
            json!("2024-05-01T12:00:00.000Z")
        );
        assert!(again.get("data").is_none());
    }

    #[test]
    fn wrong_key_gives_placeholder() {
        let k = keys();
        let other = keys();
        let req = to_request(&sample(), &other.user_key, None, None, None).unwrap();
        let (item, meta) = decrypt(as_response(req, "c1"), &k);
        assert!(meta.broken.is_some());
        assert!(!meta.permissions.edit);
        assert_eq!(item.id, "c1");
    }
}
