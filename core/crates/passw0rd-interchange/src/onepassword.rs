//! 1Password: the `.1pux` export (a zip with `export.data`, JSON) and 1Password's CSV.
//!
//! 1PUX items have a category (001 login, 002 credit card, 003 secure note, 004 identity,
//! 005 password, 101 bank account, 103 driver's license, 106 passport, 114 SSH key, ...),
//! `overview` (title, URLs, tags) and `details` (login fields, notes, sections of labelled
//! values, password history). Section values are tagged by kind (`concealed`, `string`, `totp`,
//! `monthYear`, `address`, `sshKey`, ...).

use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{
    BankAccount, Card, DriversLicense, Identity, Item, Login, Passport, PasswordHistoryEntry,
    SecureNote, SshKey,
};
use serde_json::Value;

use crate::{Builder, Error, Imported, Result, csv, field, json, s, uris, zip};

/// A section value as text, and whether 1Password hides it.
fn value_text(v: &Value) -> (String, bool, &'static str) {
    let Some(obj) = v.as_object() else {
        return (String::new(), false, "");
    };
    let Some((kind, x)) = obj.iter().next() else {
        return (String::new(), false, "");
    };
    let text = match x {
        Value::String(t) => t.clone(),
        Value::Number(n) => match kind.as_str() {
            "date" => n
                .as_i64()
                .map(|secs| crate::time::format(secs * 1000)[..10].to_owned())
                .unwrap_or_default(),
            _ => n.to_string(),
        },
        Value::Object(o) if kind == "email" => o
            .get("email_address")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        Value::Object(o) if kind == "address" => ["street", "city", "state", "zip", "country"]
            .iter()
            .filter_map(|k| o.get(*k).and_then(Value::as_str))
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(o) if kind == "sshKey" => o
            .get("privateKey")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        _ => String::new(),
    };
    let tag = match kind.as_str() {
        "concealed" | "creditCardNumber" => "hidden",
        "totp" => "totp",
        "url" => "url",
        "monthYear" => "monthYear",
        _ => "text",
    };
    (text, tag == "hidden", tag)
}

struct SectionField {
    id: String,
    title: String,
    text: String,
    hidden: bool,
    tag: &'static str,
    raw: Value,
}

fn section_fields(details: &Value) -> Vec<SectionField> {
    let mut out = Vec::new();
    for sec in details
        .get("sections")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for f in sec
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let raw = f.get("value").cloned().unwrap_or(Value::Null);
            let (text, hidden, tag) = value_text(&raw);
            out.push(SectionField {
                id: s(f, "id").into_owned(),
                title: s(f, "title").into_owned(),
                text,
                hidden,
                tag,
                raw,
            });
        }
    }
    out
}

/// Takes the section field with one of `ids` (removing it from `fields`).
fn take(fields: &mut Vec<SectionField>, ids: &[&str]) -> String {
    match fields.iter().position(|f| ids.contains(&f.id.as_str())) {
        Some(i) => fields.remove(i).text,
        None => String::new(),
    }
}

fn item_1pux(it: &Value) -> Item {
    let overview = it.get("overview").unwrap_or(&Value::Null);
    let details = it.get("details").unwrap_or(&Value::Null);
    let category = s(it, "categoryUuid").into_owned();
    let mut fields = section_fields(details);
    let mut urls: Vec<String> = Vec::new();
    let main_url = s(overview, "url").into_owned();
    if !main_url.is_empty() {
        urls.push(main_url);
    }
    for u in overview
        .get("urls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        urls.push(s(u, "url").into_owned());
    }

    let data = match category.as_str() {
        "001" | "005" => {
            let mut username = String::new();
            let mut password = s(details, "password").into_owned();
            for f in details
                .get("loginFields")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                match s(f, "designation").as_ref() {
                    "username" if username.is_empty() => username = s(f, "value").into_owned(),
                    "password" if password.is_empty() => password = s(f, "value").into_owned(),
                    _ => {}
                }
            }
            let totp = match fields.iter().position(|f| f.tag == "totp") {
                Some(i) => fields.remove(i).text,
                None => String::new(),
            };
            Data::Login(Login {
                username,
                password,
                totp,
                ..Login::default()
            })
        }
        "002" => {
            let mut card = Card {
                cardholder_name: take(&mut fields, &["cardholder"]),
                brand: take(&mut fields, &["type"]),
                number: take(&mut fields, &["ccnum"]),
                code: take(&mut fields, &["cvv"]),
                ..Card::default()
            };
            if let Some(i) = fields.iter().position(|f| f.id == "expiry") {
                let f = fields.remove(i);
                if let Some(ym) = f.raw.get("monthYear").and_then(Value::as_i64) {
                    card.exp_year = (ym / 100).to_string();
                    card.exp_month = (ym % 100).to_string();
                }
            }
            Data::Card(card)
        }
        "004" => Data::Identity(Identity {
            first_name: take(&mut fields, &["firstname"]),
            middle_name: take(&mut fields, &["initial"]),
            last_name: take(&mut fields, &["lastname"]),
            company: take(&mut fields, &["company"]),
            email: take(&mut fields, &["email"]),
            phone: take(&mut fields, &["defphone", "cellphone", "homephone"]),
            username: take(&mut fields, &["username"]),
            address1: take(&mut fields, &["address"]),
            ..Identity::default()
        }),
        "101" => Data::BankAccount(BankAccount {
            bank_name: take(&mut fields, &["bankName"]),
            name_on_account: take(&mut fields, &["owner"]),
            account_type: take(&mut fields, &["accountType"]),
            routing_number: take(&mut fields, &["routingNo"]),
            account_number: take(&mut fields, &["accountNo"]),
            swift_code: take(&mut fields, &["swift"]),
            iban: take(&mut fields, &["iban"]),
            pin: take(&mut fields, &["telephonePin"]),
            bank_contact_phone: take(&mut fields, &["branchPhone"]),
            ..BankAccount::default()
        }),
        "103" => Data::DriversLicense(DriversLicense {
            first_name: take(&mut fields, &["fullname"]),
            date_of_birth: take(&mut fields, &["birthdate"]),
            license_number: take(&mut fields, &["number"]),
            license_class: take(&mut fields, &["class"]),
            issuing_state: take(&mut fields, &["state"]),
            issuing_country: take(&mut fields, &["country"]),
            expiration_date: take(&mut fields, &["expiry_date"]),
            ..DriversLicense::default()
        }),
        "106" => Data::Passport(Passport {
            passport_type: take(&mut fields, &["type"]),
            issuing_country: take(&mut fields, &["issuing_country"]),
            passport_number: take(&mut fields, &["number"]),
            given_name: take(&mut fields, &["fullname"]),
            sex: take(&mut fields, &["sex"]),
            nationality: take(&mut fields, &["nationality"]),
            issuing_authority: take(&mut fields, &["issuing_authority"]),
            date_of_birth: take(&mut fields, &["birthdate"]),
            birth_place: take(&mut fields, &["birthplace"]),
            issue_date: take(&mut fields, &["issue_date"]),
            expiration_date: take(&mut fields, &["expiry_date"]),
            ..Passport::default()
        }),
        "114" => {
            let mut key = SshKey::default();
            if let Some(i) = fields.iter().position(|f| f.raw.get("sshKey").is_some()) {
                let f = fields.remove(i);
                let k = &f.raw["sshKey"];
                key.private_key = s(k, "privateKey").into_owned();
                let meta = k.get("metadata").unwrap_or(&Value::Null);
                key.public_key = s(meta, "publicKey").into_owned();
                key.fingerprint = s(meta, "fingerprint").into_owned();
            }
            Data::SshKey(key)
        }
        _ => Data::SecureNote(SecureNote {}),
    };
    let is_login = matches!(data, Data::Login(_));
    let mut item = Item {
        name: s(overview, "title").into_owned(),
        notes: s(details, "notesPlain").into_owned(),
        favorite: it.get("favIndex").and_then(Value::as_i64).unwrap_or(0) > 0,
        creation_date: it.get("createdAt").and_then(Value::as_i64).unwrap_or(0) * 1000,
        revision_date: it.get("updatedAt").and_then(Value::as_i64).unwrap_or(0) * 1000,
        data: Some(data),
        ..Item::default()
    };
    if s(it, "state") == "archived" {
        item.archived_date = item.revision_date.max(1);
    }
    for f in fields {
        if f.text.is_empty() {
            continue;
        }
        if f.tag == "url" && is_login {
            urls.push(f.text);
            continue;
        }
        let name = if f.title.is_empty() { f.id } else { f.title };
        item.fields.push(field(&name, &f.text, f.hidden));
    }
    if let Some(Data::Login(l)) = &mut item.data {
        l.uris = uris(&urls);
    } else if !urls.is_empty() {
        for u in uris(&urls) {
            item.fields.push(field("URL", &u.uri, false));
        }
    }
    item.password_history = details
        .get("passwordHistory")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|h| PasswordHistoryEntry {
                    password: s(h, "value").into_owned(),
                    last_used_date: h.get("time").and_then(Value::as_i64).unwrap_or(0) * 1000,
                })
                .collect()
        })
        .unwrap_or_default();
    item
}

/// A `.1pux` archive (or its bare `export.data`).
pub fn import_1pux(data: &[u8]) -> Result<Imported> {
    let content = if zip::is_zip(data) {
        zip::find(data, |n| n.ends_with("export.data"))?
            .ok_or_else(|| Error::Invalid("not a 1Password export (no export.data)".into()))?
            .1
    } else {
        data.to_vec()
    };
    let v = json(&content)?;
    let vaults: Vec<&Value> = v
        .get("accounts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|a| {
            a.get("vaults")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .collect();
    let many = vaults.len() > 1;
    let mut b = Builder::default();
    let mut documents = 0;
    for vault in vaults {
        let vault_name = vault
            .get("attrs")
            .map(|a| s(a, "name").into_owned())
            .unwrap_or_default();
        for it in vault
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if s(it, "state") == "trashed" {
                continue;
            }
            if s(it, "categoryUuid") == "006" {
                documents += 1;
            }
            let mut item = item_1pux(it);
            let tag = it
                .get("overview")
                .and_then(|o| o.get("tags"))
                .and_then(Value::as_array)
                .and_then(|t| t.first())
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            item.folder_id = if many {
                b.folder(&vault_name)
            } else {
                b.folder(&tag)
            };
            b.push(item);
        }
    }
    if documents > 0 {
        b.warn(format!(
            "{documents} documents were imported as notes; 1Password exports do not include their files."
        ));
    }
    Ok(b.finish())
}

/// 1Password's CSV (columns vary by version: title, url/website, username, password, otpauth,
/// notes, tags, ...).
pub fn import_csv(data: &[u8]) -> Result<Imported> {
    let table = csv::Table::parse(data)?;
    let known = [
        "title",
        "url",
        "urls",
        "website",
        "username",
        "password",
        "otpauth",
        "one-time password",
        "notes",
        "notesplain",
        "tags",
        "favorite",
        "archived",
        "type",
    ];
    let mut b = Builder::default();
    for r in table.records() {
        let urls = r.any(&["url", "urls", "website"]);
        let mut item = crate::login_item(
            r.get("title"),
            r.get("username"),
            r.get("password"),
            uris(urls.split(['\n', ','])),
            r.any(&["otpauth", "one-time password"]),
            r.any(&["notes", "notesplain"]),
        );
        item.favorite = matches!(r.get("favorite").to_lowercase().as_str(), "true" | "1");
        item.folder_id = b.folder(r.get("tags").split([',', ';']).next().unwrap_or(""));
        for (name, value) in r.others(&known) {
            item.fields.push(field(name, value, false));
        }
        b.push(item);
    }
    Ok(b.finish())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pux_login_card_and_fields() {
        let export = r#"{"accounts":[{"attrs":{"name":"me"},"vaults":[{"attrs":{"name":"Personal"},"items":[
          {"uuid":"a","favIndex":1,"createdAt":1600000000,"updatedAt":1600000100,"state":"active","categoryUuid":"001",
           "details":{"loginFields":[{"value":"alice","designation":"username"},{"value":"pw","designation":"password"}],
             "notesPlain":"note","sections":[{"title":"","fields":[{"title":"one-time password","id":"x","value":{"totp":"otpauth://totp/x?secret=AAAA"}},
             {"title":"PIN","id":"pin","value":{"concealed":"1234"}}]}],
             "passwordHistory":[{"value":"old","time":1590000000}]},
           "overview":{"title":"Site","url":"https://site.example","urls":[{"url":"https://alt.example"}],"tags":["Work"]}},
          {"uuid":"b","categoryUuid":"002","state":"active","details":{"sections":[{"fields":[
             {"id":"cardholder","title":"name","value":{"string":"Alice"}},{"id":"ccnum","value":{"creditCardNumber":"4111"}},
             {"id":"cvv","value":{"concealed":"123"}},{"id":"expiry","value":{"monthYear":202712}}]}]},
           "overview":{"title":"Visa"}}
        ]}]}]}"#;
        let zip = crate::zip::tests::build(&[("export.data", export.as_bytes())]);
        let out = import_1pux(&zip).unwrap();
        assert_eq!(out.items.len(), 2);
        let l = &out.items[0];
        assert!(l.favorite);
        assert_eq!(out.folders[0].name, "Work");
        match &l.data {
            Some(Data::Login(x)) => {
                assert_eq!(x.username, "alice");
                assert_eq!(x.totp, "otpauth://totp/x?secret=AAAA");
                assert_eq!(x.uris.len(), 2);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(l.fields[0].r#type, 1);
        assert_eq!(l.password_history[0].password, "old");
        match &out.items[1].data {
            Some(Data::Card(c)) => {
                assert_eq!(c.number, "4111");
                assert_eq!((c.exp_month.as_str(), c.exp_year.as_str()), ("12", "2027"));
            }
            other => panic!("{other:?}"),
        }
    }
}
