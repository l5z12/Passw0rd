//! Bitwarden's export formats.
//!
//! * JSON: `{"encrypted": false, "folders": [...], "items": [...]}` (organization exports have
//!   `collections` instead of `folders`), item fields as in the Bitwarden API, decrypted.
//! * Password-protected JSON: `{"encrypted": true, "passwordProtected": true, "salt", "kdfType",
//!   "kdfIterations", "kdfMemory", "kdfParallelism", "encKeyValidation_DO_NOT_EDIT", "data"}`.
//!   The key is Bitwarden's PIN-key construction: KDF(password, salt string) stretched with
//!   HKDF into an AES-CBC-HMAC key; `data` is the plain JSON as a type-2 EncString.
//! * CSV: `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,
//!   login_password,login_totp` (logins and notes only).

use std::collections::HashMap;

use passw0rd_crypto::bitwarden::{Kdf, derive_key_with_salt, stretch_master_key};
use passw0rd_crypto::encstring::EncString;
use passw0rd_crypto::{b64, random_array, uuid_v4};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{
    BankAccount, Card, CustomField, DriversLicense, Fido2Credential, Folder, Identity, Item, Login,
    LoginUri, Passport, PasswordHistoryEntry, Reprompt, SecureNote, SshKey,
};
use serde_json::{Map, Value, json};

use crate::{Builder, Error, Imported, Result, csv, json, s, time};

const TYPE_LOGIN: i64 = 1;
const TYPE_NOTE: i64 = 2;
const TYPE_CARD: i64 = 3;
const TYPE_IDENTITY: i64 = 4;
const TYPE_SSH_KEY: i64 = 5;
const TYPE_BANK: i64 = 6;
const TYPE_LICENSE: i64 = 7;
const TYPE_PASSPORT: i64 = 8;

/// Password-protected exports Passw0rd writes: PBKDF2-SHA256 with Bitwarden's default count.
const EXPORT_KDF: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};

fn date(v: &Value, key: &str) -> i64 {
    v.get(key)
        .and_then(Value::as_str)
        .and_then(time::parse)
        .unwrap_or(0)
}

fn opt_date(ms: i64) -> Value {
    if ms > 0 {
        Value::String(time::format(ms))
    } else {
        Value::Null
    }
}

fn opt_str(x: &str) -> Value {
    if x.is_empty() {
        Value::Null
    } else {
        Value::String(x.to_owned())
    }
}

// ---------------------------------------------------------------------------------------------
// Import

fn sub<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or(&Value::Null)
}

fn read_login(l: &Value) -> Login {
    let uris = sub(l, "uris")
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|u| {
                    let uri = s(u, "uri").trim().to_owned();
                    (!uri.is_empty()).then(|| LoginUri {
                        uri,
                        r#match: u.get("match").and_then(Value::as_i64).map_or(0, |m| {
                            // Bitwarden: 0 domain ... 5 never; Passw0rd: 0 default, 1 domain ...
                            i32::try_from(m + 1).unwrap_or(0)
                        }),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let fido2_credentials = sub(l, "fido2Credentials")
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| Fido2Credential {
                    credential_id: s(c, "credentialId").into_owned(),
                    key_type: s(c, "keyType").into_owned(),
                    key_algorithm: s(c, "keyAlgorithm").into_owned(),
                    key_curve: s(c, "keyCurve").into_owned(),
                    key_value: s(c, "keyValue").into_owned(),
                    rp_id: s(c, "rpId").into_owned(),
                    user_handle: s(c, "userHandle").into_owned(),
                    user_name: s(c, "userName").into_owned(),
                    counter: c
                        .get("counter")
                        .and_then(|v| {
                            v.as_u64()
                                .and_then(|n| u32::try_from(n).ok())
                                .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()))
                        })
                        .unwrap_or(0),
                    rp_name: s(c, "rpName").into_owned(),
                    user_display_name: s(c, "userDisplayName").into_owned(),
                    discoverable: c
                        .get("discoverable")
                        .and_then(|v| {
                            v.as_bool().or_else(|| {
                                v.as_str().map(|t| t.trim().eq_ignore_ascii_case("true"))
                            })
                        })
                        .unwrap_or(false),
                    creation_date: date(c, "creationDate"),
                })
                .collect()
        })
        .unwrap_or_default();
    Login {
        username: s(l, "username").into_owned(),
        password: s(l, "password").into_owned(),
        password_revision_date: date(l, "passwordRevisionDate"),
        totp: s(l, "totp").into_owned(),
        uris,
        fido2_credentials,
        autofill_on_page_load: l
            .get("autofillOnPageLoad")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }
}

/// Copies string fields named in camelCase from a JSON object into a typed message.
macro_rules! read_fields {
    ($v:expr, $t:ty { $($field:ident : $key:literal),* $(,)? }) => {{
        let v = $v;
        <$t>::default().with(|x: &mut $t| { $( x.$field = s(v, $key).into_owned(); )* })
    }};
}

trait With: Sized {
    fn with(mut self, f: impl FnOnce(&mut Self)) -> Self {
        f(&mut self);
        self
    }
}
impl<T> With for T {}

fn item_from_json(v: &Value, folder_ids: &HashMap<String, String>) -> Item {
    let kind = v.get("type").and_then(Value::as_i64).unwrap_or(TYPE_LOGIN);
    let data = match kind {
        TYPE_NOTE => Data::SecureNote(SecureNote {}),
        TYPE_CARD => Data::Card(read_fields!(
            sub(v, "card"),
            Card {
                cardholder_name: "cardholderName",
                brand: "brand",
                number: "number",
                exp_month: "expMonth",
                exp_year: "expYear",
                code: "code",
            }
        )),
        TYPE_IDENTITY => Data::Identity(read_fields!(
            sub(v, "identity"),
            Identity {
                title: "title",
                first_name: "firstName",
                middle_name: "middleName",
                last_name: "lastName",
                address1: "address1",
                address2: "address2",
                address3: "address3",
                city: "city",
                state: "state",
                postal_code: "postalCode",
                country: "country",
                company: "company",
                email: "email",
                phone: "phone",
                ssn: "ssn",
                username: "username",
                passport_number: "passportNumber",
                license_number: "licenseNumber",
            }
        )),
        TYPE_SSH_KEY => Data::SshKey(read_fields!(
            sub(v, "sshKey"),
            SshKey {
                private_key: "privateKey",
                public_key: "publicKey",
                fingerprint: "keyFingerprint",
            }
        )),
        TYPE_BANK => Data::BankAccount(read_fields!(
            sub(v, "bankAccount"),
            BankAccount {
                bank_name: "bankName",
                name_on_account: "nameOnAccount",
                account_type: "accountType",
                account_number: "accountNumber",
                routing_number: "routingNumber",
                branch_number: "branchNumber",
                pin: "pin",
                swift_code: "swiftCode",
                iban: "iban",
                bank_contact_phone: "bankContactPhone",
            }
        )),
        TYPE_LICENSE => Data::DriversLicense(read_fields!(
            sub(v, "driversLicense"),
            DriversLicense {
                first_name: "firstName",
                middle_name: "middleName",
                last_name: "lastName",
                date_of_birth: "dateOfBirth",
                license_number: "licenseNumber",
                issuing_country: "issuingCountry",
                issuing_state: "issuingState",
                issue_date: "issueDate",
                issuing_authority: "issuingAuthority",
                expiration_date: "expirationDate",
                license_class: "licenseClass",
            }
        )),
        TYPE_PASSPORT => Data::Passport(read_fields!(
            sub(v, "passport"),
            Passport {
                surname: "surname",
                given_name: "givenName",
                date_of_birth: "dateOfBirth",
                sex: "sex",
                birth_place: "birthPlace",
                nationality: "nationality",
                passport_number: "passportNumber",
                passport_type: "passportType",
                issuing_country: "issuingCountry",
                issuing_authority: "issuingAuthority",
                issue_date: "issueDate",
                expiration_date: "expirationDate",
                national_identification_number: "nationalIdentificationNumber",
            }
        )),
        _ => Data::Login(read_login(sub(v, "login"))),
    };
    let fields = sub(v, "fields")
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| CustomField {
                    name: s(f, "name").into_owned(),
                    value: s(f, "value").into_owned(),
                    r#type: f
                        .get("type")
                        .and_then(Value::as_i64)
                        .and_then(|t| i32::try_from(t).ok())
                        .filter(|t| (0..=3).contains(t))
                        .unwrap_or(0),
                    linked_id: f
                        .get("linkedId")
                        .and_then(Value::as_u64)
                        .and_then(|l| u32::try_from(l).ok())
                        .unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();
    let password_history = sub(v, "passwordHistory")
        .as_array()
        .map(|a| {
            a.iter()
                .map(|h| PasswordHistoryEntry {
                    password: s(h, "password").into_owned(),
                    last_used_date: date(h, "lastUsedDate"),
                })
                .collect()
        })
        .unwrap_or_default();
    let mut folder_id = folder_ids
        .get(s(v, "folderId").as_ref())
        .cloned()
        .unwrap_or_default();
    if folder_id.is_empty()
        && let Some(c) = sub(v, "collectionIds").as_array().and_then(|a| a.first())
        && let Some(id) = c.as_str().and_then(|c| folder_ids.get(c))
    {
        folder_id.clone_from(id);
    }
    Item {
        name: s(v, "name").into_owned(),
        notes: s(v, "notes").into_owned(),
        favorite: v.get("favorite").and_then(Value::as_bool).unwrap_or(false),
        folder_id,
        reprompt: if v.get("reprompt").and_then(Value::as_i64) == Some(1) {
            Reprompt::Password as i32
        } else {
            Reprompt::None as i32
        },
        creation_date: date(v, "creationDate"),
        revision_date: date(v, "revisionDate"),
        deleted_date: date(v, "deletedDate"),
        archived_date: date(v, "archivedDate"),
        data: Some(data),
        fields,
        password_history,
        ..Item::default()
    }
}

fn import_plain(v: &Value) -> Result<Imported> {
    let mut b = Builder::default();
    let mut folder_ids = HashMap::new();
    for key in ["folders", "collections"] {
        for f in sub(v, key).as_array().into_iter().flatten() {
            let id = b.folder(&s(f, "name"));
            folder_ids.insert(s(f, "id").into_owned(), id);
        }
    }
    let items = sub(v, "items")
        .as_array()
        .ok_or_else(|| Error::Invalid("not a Bitwarden export (no items)".into()))?;
    let mut skipped_attachments = 0;
    for it in items {
        if sub(it, "attachments")
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            skipped_attachments += 1;
        }
        b.push(item_from_json(it, &folder_ids));
    }
    if skipped_attachments > 0 {
        b.warn(format!(
            "{skipped_attachments} items had attachments; Bitwarden JSON exports do not contain the files."
        ));
    }
    Ok(b.finish())
}

fn kdf_of(v: &Value) -> Result<Kdf> {
    let n = |k: &str| {
        v.get(k)
            .and_then(Value::as_u64)
            .and_then(|x| u32::try_from(x).ok())
    };
    match v.get("kdfType").and_then(Value::as_i64).unwrap_or(0) {
        0 => Ok(Kdf::Pbkdf2 {
            iterations: n("kdfIterations")
                .ok_or_else(|| Error::Invalid("missing kdfIterations".into()))?,
        }),
        1 => Ok(Kdf::Argon2id {
            iterations: n("kdfIterations")
                .ok_or_else(|| Error::Invalid("missing kdfIterations".into()))?,
            memory_mib: n("kdfMemory").ok_or_else(|| Error::Invalid("missing kdfMemory".into()))?,
            parallelism: n("kdfParallelism")
                .ok_or_else(|| Error::Invalid("missing kdfParallelism".into()))?,
        }),
        _ => Err(Error::Unsupported(
            "this key derivation in a Bitwarden export",
        )),
    }
}

/// Bitwarden JSON, plain or password-protected.
pub fn import_json(data: &[u8], password: Option<&[u8]>) -> Result<Imported> {
    let v = json(data)?;
    if !v.get("encrypted").and_then(Value::as_bool).unwrap_or(false) {
        return import_plain(&v);
    }
    if !v
        .get("passwordProtected")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(Error::Unsupported(
            "account-restricted Bitwarden exports (they open only in the same account); export with a password instead",
        ));
    }
    let password = password
        .filter(|p| !p.is_empty())
        .ok_or_else(|| Error::Invalid("this export is protected by a password: enter it".into()))?;
    let kdf = kdf_of(&v)?;
    let key = derive_key_with_salt(password, &s(&v, "salt"), &kdf)
        .map_err(|_| Error::Invalid("the export's key derivation settings are not valid".into()))?;
    let key = stretch_master_key(&key).map_err(|_| Error::Authentication)?;
    let check: EncString = s(&v, "encKeyValidation_DO_NOT_EDIT")
        .parse()
        .map_err(|_| Error::Invalid("the export is damaged".into()))?;
    key.decrypt(&check).map_err(|_| Error::Authentication)?;
    let body: EncString = s(&v, "data")
        .parse()
        .map_err(|_| Error::Invalid("the export is damaged".into()))?;
    let plain = key.decrypt(&body).map_err(|_| Error::Authentication)?;
    let inner = json(&plain)?;
    import_plain(&inner)
}

/// Bitwarden CSV (personal or organization).
pub fn import_csv(data: &[u8]) -> Result<Imported> {
    let table = csv::Table::parse(data)?;
    let mut b = Builder::default();
    for r in table.records() {
        let folder = b.folder(
            r.any(&["folder", "collections"])
                .split(',')
                .next()
                .unwrap_or(""),
        );
        let mut item = if r.get("type") == "note" {
            crate::note_item(r.get("name"), r.get("notes"))
        } else {
            crate::login_item(
                r.get("name"),
                r.get("login_username"),
                r.get("login_password"),
                crate::uris(r.get("login_uri").split(',')),
                r.get("login_totp"),
                r.get("notes"),
            )
        };
        item.folder_id = folder;
        item.favorite = r.get("favorite") == "1";
        if r.get("reprompt") == "1" {
            item.reprompt = Reprompt::Password as i32;
        }
        for line in r.get("fields").lines() {
            if let Some((name, value)) = line.split_once(": ") {
                item.fields.push(crate::field(name, value, false));
            } else if !line.trim().is_empty() {
                item.fields.push(crate::field(line.trim(), "", false));
            }
        }
        b.push(item);
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// Export

fn fields_of(item: &Item) -> Value {
    if item.fields.is_empty() {
        return Value::Null;
    }
    Value::Array(
        item.fields
            .iter()
            .map(|f| {
                json!({
                    "name": opt_str(&f.name),
                    "value": opt_str(&f.value),
                    "type": f.r#type,
                    "linkedId": if f.linked_id == 0 { Value::Null } else { json!(f.linked_id) },
                })
            })
            .collect(),
    )
}

fn obj(pairs: &[(&str, &str)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert((*k).to_owned(), opt_str(v));
    }
    Value::Object(m)
}

/// One item as Bitwarden exports it.
#[must_use]
pub fn item_to_json(item: &Item) -> Value {
    let mut m = Map::new();
    m.insert(
        "passwordHistory".into(),
        if item.password_history.is_empty() {
            Value::Null
        } else {
            Value::Array(
                item.password_history
                    .iter()
                    .map(|h| json!({ "lastUsedDate": opt_date(h.last_used_date), "password": h.password }))
                    .collect(),
            )
        },
    );
    m.insert("revisionDate".into(), opt_date(item.revision_date));
    m.insert("creationDate".into(), opt_date(item.creation_date));
    m.insert("deletedDate".into(), opt_date(item.deleted_date));
    m.insert("archivedDate".into(), opt_date(item.archived_date));
    m.insert("id".into(), opt_str(&item.id));
    m.insert("organizationId".into(), Value::Null);
    m.insert("folderId".into(), opt_str(&item.folder_id));
    let kind = match &item.data {
        Some(Data::SecureNote(_)) => TYPE_NOTE,
        Some(Data::Card(_)) => TYPE_CARD,
        Some(Data::Identity(_)) => TYPE_IDENTITY,
        Some(Data::SshKey(_)) => TYPE_SSH_KEY,
        Some(Data::BankAccount(_)) => TYPE_BANK,
        Some(Data::DriversLicense(_)) => TYPE_LICENSE,
        Some(Data::Passport(_)) => TYPE_PASSPORT,
        Some(Data::Login(_)) | None => TYPE_LOGIN,
    };
    m.insert("type".into(), json!(kind));
    m.insert("reprompt".into(), json!(item.reprompt));
    m.insert("name".into(), Value::String(item.name.clone()));
    m.insert("notes".into(), opt_str(&item.notes));
    m.insert("favorite".into(), Value::Bool(item.favorite));
    if !item.fields.is_empty() {
        m.insert("fields".into(), fields_of(item));
    }
    match &item.data {
        Some(Data::Login(l)) => {
            let uris: Vec<Value> = l
                .uris
                .iter()
                .map(|u| {
                    json!({
                        "match": if u.r#match == 0 { Value::Null } else { json!(u.r#match - 1) },
                        "uri": u.uri,
                    })
                })
                .collect();
            let passkeys: Vec<Value> = l
                .fido2_credentials
                .iter()
                .map(|c| {
                    json!({
                        "credentialId": c.credential_id,
                        "keyType": c.key_type,
                        "keyAlgorithm": c.key_algorithm,
                        "keyCurve": c.key_curve,
                        "keyValue": c.key_value,
                        "rpId": c.rp_id,
                        "userHandle": opt_str(&c.user_handle),
                        "userName": opt_str(&c.user_name),
                        "counter": c.counter.to_string(),
                        "rpName": opt_str(&c.rp_name),
                        "userDisplayName": opt_str(&c.user_display_name),
                        "discoverable": c.discoverable.to_string(),
                        "creationDate": opt_date(c.creation_date),
                    })
                })
                .collect();
            m.insert(
                "login".into(),
                json!({
                    "fido2Credentials": passkeys,
                    "uris": uris,
                    "username": opt_str(&l.username),
                    "password": opt_str(&l.password),
                    "totp": opt_str(&l.totp),
                    "passwordRevisionDate": opt_date(l.password_revision_date),
                }),
            );
        }
        Some(Data::SecureNote(_)) => {
            m.insert("secureNote".into(), json!({ "type": 0 }));
        }
        Some(Data::Card(c)) => {
            m.insert(
                "card".into(),
                obj(&[
                    ("cardholderName", &c.cardholder_name),
                    ("brand", &c.brand),
                    ("number", &c.number),
                    ("expMonth", &c.exp_month),
                    ("expYear", &c.exp_year),
                    ("code", &c.code),
                ]),
            );
        }
        Some(Data::Identity(i)) => {
            m.insert(
                "identity".into(),
                obj(&[
                    ("title", &i.title),
                    ("firstName", &i.first_name),
                    ("middleName", &i.middle_name),
                    ("lastName", &i.last_name),
                    ("address1", &i.address1),
                    ("address2", &i.address2),
                    ("address3", &i.address3),
                    ("city", &i.city),
                    ("state", &i.state),
                    ("postalCode", &i.postal_code),
                    ("country", &i.country),
                    ("company", &i.company),
                    ("email", &i.email),
                    ("phone", &i.phone),
                    ("ssn", &i.ssn),
                    ("username", &i.username),
                    ("passportNumber", &i.passport_number),
                    ("licenseNumber", &i.license_number),
                ]),
            );
        }
        Some(Data::SshKey(k)) => {
            m.insert(
                "sshKey".into(),
                obj(&[
                    ("privateKey", &k.private_key),
                    ("publicKey", &k.public_key),
                    ("keyFingerprint", &k.fingerprint),
                ]),
            );
        }
        Some(Data::BankAccount(x)) => {
            m.insert(
                "bankAccount".into(),
                obj(&[
                    ("bankName", &x.bank_name),
                    ("nameOnAccount", &x.name_on_account),
                    ("accountType", &x.account_type),
                    ("accountNumber", &x.account_number),
                    ("routingNumber", &x.routing_number),
                    ("branchNumber", &x.branch_number),
                    ("pin", &x.pin),
                    ("swiftCode", &x.swift_code),
                    ("iban", &x.iban),
                    ("bankContactPhone", &x.bank_contact_phone),
                ]),
            );
        }
        Some(Data::DriversLicense(x)) => {
            m.insert(
                "driversLicense".into(),
                obj(&[
                    ("firstName", &x.first_name),
                    ("middleName", &x.middle_name),
                    ("lastName", &x.last_name),
                    ("dateOfBirth", &x.date_of_birth),
                    ("licenseNumber", &x.license_number),
                    ("issuingCountry", &x.issuing_country),
                    ("issuingState", &x.issuing_state),
                    ("issueDate", &x.issue_date),
                    ("issuingAuthority", &x.issuing_authority),
                    ("expirationDate", &x.expiration_date),
                    ("licenseClass", &x.license_class),
                ]),
            );
        }
        Some(Data::Passport(x)) => {
            m.insert(
                "passport".into(),
                obj(&[
                    ("surname", &x.surname),
                    ("givenName", &x.given_name),
                    ("dateOfBirth", &x.date_of_birth),
                    ("sex", &x.sex),
                    ("birthPlace", &x.birth_place),
                    ("nationality", &x.nationality),
                    ("passportNumber", &x.passport_number),
                    ("passportType", &x.passport_type),
                    ("issuingCountry", &x.issuing_country),
                    ("issuingAuthority", &x.issuing_authority),
                    ("issueDate", &x.issue_date),
                    ("expirationDate", &x.expiration_date),
                    (
                        "nationalIdentificationNumber",
                        &x.national_identification_number,
                    ),
                ]),
            );
        }
        None => {}
    }
    m.insert("collectionIds".into(), Value::Null);
    Value::Object(m)
}

fn pretty(v: &Value) -> Result<String> {
    serde_json::to_string_pretty(v).map_err(|e| Error::Invalid(e.to_string()))
}

/// A plain Bitwarden JSON export of `items` (and the folders they use).
pub fn export_json(folders: &[Folder], items: &[Item]) -> Result<String> {
    let used: std::collections::HashSet<&str> =
        items.iter().map(|i| i.folder_id.as_str()).collect();
    let folders: Vec<Value> = folders
        .iter()
        .filter(|f| used.contains(f.id.as_str()))
        .map(|f| json!({ "id": f.id, "name": f.name }))
        .collect();
    let items: Vec<Value> = items.iter().map(item_to_json).collect();
    pretty(&json!({ "encrypted": false, "folders": folders, "items": items }))
}

/// One item as Bitwarden JSON (for "Copy as Bitwarden JSON").
pub fn export_item(item: &Item) -> Result<String> {
    pretty(&item_to_json(item))
}

/// Wraps a plain export with a password, the way Bitwarden's password-protected export does.
pub fn protect(plain_json: &str, password: &[u8]) -> Result<String> {
    if password.is_empty() {
        return Err(Error::Invalid("enter a password for the export".into()));
    }
    let salt =
        b64::encode(&random_array::<16>().map_err(|_| Error::Invalid("no randomness".into()))?);
    let key = derive_key_with_salt(password, &salt, &EXPORT_KDF)
        .and_then(|k| stretch_master_key(&k))
        .map_err(|e| Error::Invalid(e.to_string()))?;
    let guid = uuid_v4().map_err(|e| Error::Invalid(e.to_string()))?;
    let check = key
        .encrypt(guid.as_bytes())
        .map_err(|e| Error::Invalid(e.to_string()))?;
    let data = key
        .encrypt(plain_json.as_bytes())
        .map_err(|e| Error::Invalid(e.to_string()))?;
    let Kdf::Pbkdf2 { iterations } = EXPORT_KDF else {
        return Err(Error::Unsupported("this export KDF"));
    };
    pretty(&json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfType": 0,
        "kdfIterations": iterations,
        "kdfMemory": Value::Null,
        "kdfParallelism": Value::Null,
        "encKeyValidation_DO_NOT_EDIT": check.to_string(),
        "data": data.to_string(),
    }))
}

/// Bitwarden CSV of the logins and notes among `items`. Returns the text and how many items of
/// other types were left out.
pub fn export_csv(folders: &[Folder], items: &[Item]) -> (String, usize) {
    let folder_name: HashMap<&str, &str> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();
    let mut out = csv::line(&[
        "folder",
        "favorite",
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ]);
    let mut skipped = 0;
    for item in items {
        let (kind, login) = match &item.data {
            Some(Data::Login(l)) => ("login", Some(l)),
            Some(Data::SecureNote(_)) => ("note", None),
            _ => {
                skipped += 1;
                continue;
            }
        };
        let fields: Vec<String> = item
            .fields
            .iter()
            .map(|f| format!("{}: {}", f.name, f.value))
            .collect();
        let uris: Vec<&str> = login
            .map(|l| l.uris.iter().map(|u| u.uri.as_str()).collect())
            .unwrap_or_default();
        let reprompt = item.reprompt.to_string();
        out.push_str(&csv::line(&[
            folder_name
                .get(item.folder_id.as_str())
                .copied()
                .unwrap_or(""),
            if item.favorite { "1" } else { "" },
            kind,
            &item.name,
            &item.notes,
            &fields.join("\n"),
            &reprompt,
            &uris.join(","),
            login.map_or("", |l| l.username.as_str()),
            login.map_or("", |l| l.password.as_str()),
            login.map_or("", |l| l.totp.as_str()),
        ]));
    }
    (out, skipped)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample() -> (Vec<Folder>, Vec<Item>) {
        let folders = vec![Folder {
            id: "f1".into(),
            name: "Work".into(),
            revision_date: 0,
        }];
        let mut login = crate::login_item(
            "GitHub",
            "octocat",
            "pw, with \"quotes\"",
            crate::uris(["https://github.com"]),
            "JBSWY3DPEHPK3PXP",
            "multi\nline",
        );
        login.folder_id = "f1".into();
        login.fields.push(crate::field("PIN", "1234", true));
        let card = Item {
            name: "Visa".into(),
            data: Some(Data::Card(Card {
                number: "4111".into(),
                ..Card::default()
            })),
            ..Item::default()
        };
        (folders, vec![login, card])
    }

    #[test]
    fn json_round_trip_keeps_items_and_folders() {
        let (folders, items) = sample();
        let text = export_json(&folders, &items).unwrap();
        let back = import_json(text.as_bytes(), None).unwrap();
        assert_eq!(back.items.len(), 2);
        assert_eq!(back.folders[0].name, "Work");
        let l = &back.items[0];
        assert_eq!(l.folder_id, back.folders[0].id);
        match &l.data {
            Some(Data::Login(x)) => {
                assert_eq!(x.password, "pw, with \"quotes\"");
                assert_eq!(x.uris[0].uri, "https://github.com");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(l.fields[0].r#type, 1);
    }

    #[test]
    fn password_protected_round_trip() {
        let (folders, items) = sample();
        let plain = export_json(&folders, &items).unwrap();
        let locked = protect(&plain, b"export pw").unwrap();
        assert!(!locked.contains("octocat"));
        assert!(matches!(
            import_json(locked.as_bytes(), Some(b"wrong")),
            Err(Error::Authentication)
        ));
        let back = import_json(locked.as_bytes(), Some(b"export pw")).unwrap();
        assert_eq!(back.items.len(), 2);
    }

    #[test]
    fn csv_round_trip_skips_other_types() {
        let (folders, items) = sample();
        let (text, skipped) = export_csv(&folders, &items);
        assert_eq!(skipped, 1);
        let back = import_csv(text.as_bytes()).unwrap();
        assert_eq!(back.items.len(), 1);
        assert_eq!(back.items[0].notes, "multi\nline");
        assert_eq!(back.items[0].fields[0].name, "PIN");
    }

    #[test]
    fn passkey_import_accepts_bool_and_numeric_variants() {
        let json = r#"{
            "items": [{
                "type": 1,
                "name": "npm",
                "login": {
                    "fido2Credentials": [
                        {
                            "credentialId": "a9f182ca-e9aa-4c06-bbf4-c1ffb656e6fa",
                            "rpId": "www.npmjs.com",
                            "counter": 7,
                            "discoverable": true
                        },
                        {
                            "credentialId": "0f7dc5d9-69ce-4652-8572-6877fd695062",
                            "rpId": "github.com",
                            "counter": " 42 ",
                            "discoverable": " True "
                        },
                        {
                            "credentialId": "11111111-2222-4333-8444-555555555555",
                            "rpId": "example.com",
                            "counter": "0",
                            "discoverable": false
                        }
                    ]
                }
            }]
        }"#;
        let imported = import_json(json.as_bytes(), None).unwrap();
        let Some(Data::Login(login)) = &imported.items[0].data else {
            panic!("expected login")
        };
        assert_eq!(login.fido2_credentials.len(), 3);
        assert_eq!(login.fido2_credentials[0].counter, 7);
        assert!(login.fido2_credentials[0].discoverable);
        assert_eq!(login.fido2_credentials[1].counter, 42);
        assert!(login.fido2_credentials[1].discoverable);
        assert_eq!(login.fido2_credentials[2].counter, 0);
        assert!(!login.fido2_credentials[2].discoverable);
    }
}
