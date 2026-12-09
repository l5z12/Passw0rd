//! Importers for the remaining managers. Each maps what the format clearly says; anything else
//! becomes a custom field or note text rather than being dropped.

use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{Card, Identity, Item};
use serde_json::Value;

use crate::csv::{Record, Table};
use crate::{
    Builder, Error, Imported, Result, append_note, field, json, login_item, note_item, s, time,
    uris, zip,
};

// ---------------------------------------------------------------------------------------------
// Browsers

/// Chrome / Edge (`name,url,username,password,note`), Firefox (`url,username,password,httpRealm,
/// formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged`), Safari / Apple
/// Passwords (`Title,URL,Username,Password,Notes,OTPAuth`).
pub fn browser_csv(data: &[u8]) -> Result<Imported> {
    let table = Table::parse(data)?;
    let mut b = Builder::default();
    for r in table.records() {
        let url = r.get("url");
        if url.starts_with("chrome://") || url.starts_with("about:") {
            continue;
        }
        let mut item = login_item(
            r.any(&["name", "title"]),
            r.get("username"),
            r.get("password"),
            uris([url]),
            r.any(&["otpauth", "totp"]),
            r.any(&["note", "notes"]),
        );
        let created = r.get("timecreated");
        if let Ok(ms) = created.parse::<i64>() {
            item.creation_date = ms;
        }
        if let (Some(Data::Login(l)), Ok(ms)) =
            (&mut item.data, r.get("timepasswordchanged").parse::<i64>())
        {
            l.password_revision_date = ms;
        }
        b.push(item);
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// LastPass

/// A LastPass structured note: its type, its key:value lines and its free-text notes.
type Structured = (String, Vec<(String, String)>, String);

/// LastPass "NoteType:" structured notes: key:value lines.
fn structured(extra: &str) -> Option<Structured> {
    let mut lines = extra.lines();
    let kind = lines.next()?.strip_prefix("NoteType:")?.trim().to_owned();
    let mut pairs = Vec::new();
    let mut notes = String::new();
    let mut in_notes = false;
    for line in lines {
        if in_notes {
            notes.push('\n');
            notes.push_str(line);
            continue;
        }
        if let Some(n) = line.strip_prefix("Notes:") {
            notes.push_str(n);
            in_notes = true;
            continue;
        }
        if let Some((k, v)) = line.split_once(':')
            && k != "Language"
            && !v.trim().is_empty()
            && v.trim() != ","
        {
            pairs.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    Some((kind, pairs, notes))
}

fn month_number(m: &str) -> String {
    const MONTHS: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let m = m.trim().to_lowercase();
    MONTHS
        .iter()
        .position(|x| *x == m)
        .map_or(m, |i| (i + 1).to_string())
}

/// LastPass: `url,username,password,totp,extra,name,grouping,fav`.
pub fn lastpass_csv(data: &[u8]) -> Result<Imported> {
    let table = Table::parse(data)?;
    let mut b = Builder::default();
    for r in table.records() {
        let folder = b.folder(r.get("grouping"));
        let extra = r.get("extra");
        let mut item = if r.get("url") == "http://sn" {
            match structured(extra) {
                Some((kind, pairs, notes)) if kind == "Credit Card" => {
                    let get = |k: &str| {
                        pairs
                            .iter()
                            .find(|(n, _)| n == k)
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default()
                    };
                    let (month, year) = get("Expiration Date")
                        .split_once(',')
                        .map(|(m, y)| (month_number(m), y.trim().to_owned()))
                        .unwrap_or_default();
                    Item {
                        name: r.get("name").to_owned(),
                        notes,
                        data: Some(Data::Card(Card {
                            cardholder_name: get("Name on Card"),
                            brand: get("Type"),
                            number: get("Number"),
                            code: get("Security Code"),
                            exp_month: month,
                            exp_year: year,
                        })),
                        ..Item::default()
                    }
                }
                Some((kind, pairs, notes)) => {
                    let mut n = note_item(r.get("name"), &notes);
                    n.fields.push(field("Type", &kind, false));
                    for (k, v) in pairs {
                        let hidden = [
                            "Password",
                            "PIN",
                            "Security Code",
                            "Private Key",
                            "Passphrase",
                        ]
                        .iter()
                        .any(|h| k.contains(h));
                        n.fields.push(field(&k, &v, hidden));
                    }
                    n
                }
                None => note_item(r.get("name"), extra),
            }
        } else {
            login_item(
                r.get("name"),
                r.get("username"),
                r.get("password"),
                uris([r.get("url")]),
                r.get("totp"),
                extra,
            )
        };
        item.folder_id = folder;
        item.favorite = r.get("fav") == "1";
        b.push(item);
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// KeePassXC CSV

/// KeePassXC: `Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created`.
pub fn keepassxc_csv(data: &[u8]) -> Result<Imported> {
    let table = Table::parse(data)?;
    let mut b = Builder::default();
    let mut trashed = 0;
    for r in table.records() {
        let group = r.get("group");
        let group = group.split_once('/').map_or("", |(_, rest)| rest);
        // KeePassXC exports its recycle bin too; the CSV only has the group's name to show it.
        if group == "Recycle Bin" || group.starts_with("Recycle Bin/") {
            trashed += 1;
            continue;
        }
        let folder = b.folder(group);
        let mut item = login_item(
            r.get("title"),
            r.get("username"),
            r.get("password"),
            uris([r.get("url")]),
            r.get("totp"),
            r.get("notes"),
        );
        item.folder_id = folder;
        item.revision_date = time::parse(r.get("last modified")).unwrap_or(0);
        item.creation_date = time::parse(r.get("created")).unwrap_or(0);
        b.push(item);
    }
    let mut out = b.finish();
    if trashed > 0 {
        out.warnings.push(format!(
            "{trashed} items in the recycle bin were not imported."
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Dashlane

fn dashlane_credentials(b: &mut Builder, table: &Table) {
    for r in table.records() {
        let username = r.any(&["username", "username2", "username3", "email"]);
        let totp = r.any(&["otpurl", "otpsecret"]);
        let mut item = login_item(
            r.get("title"),
            username,
            r.get("password"),
            uris([r.get("url")]),
            totp,
            r.get("note"),
        );
        for extra in ["username2", "username3"] {
            let v = r.get(extra);
            if !v.is_empty() && v != username {
                item.fields.push(field("Alternative username", v, false));
            }
        }
        item.folder_id = b.folder(r.get("category"));
        b.push(item);
    }
}

fn dashlane_other(b: &mut Builder, name: &str, table: &Table) {
    for r in table.records() {
        if name.contains("securenote") {
            let mut n = note_item(r.get("title"), r.get("note"));
            n.folder_id = b.folder(r.get("category"));
            b.push(n);
        } else if name.contains("payment") && r.get("type") == "payment_card" {
            let item = Item {
                name: r.any(&["account_name", "name"]).to_owned(),
                notes: r.get("note").to_owned(),
                data: Some(Data::Card(Card {
                    cardholder_name: r.get("account_holder").to_owned(),
                    number: r.get("cc_number").to_owned(),
                    code: r.get("code").to_owned(),
                    exp_month: r.get("expiration_month").to_owned(),
                    exp_year: r.get("expiration_year").to_owned(),
                    brand: r.get("issuing_bank").to_owned(),
                })),
                ..Item::default()
            };
            b.push(item);
        } else {
            note_from_record(b, &r, &["title", "item_name", "name"]);
        }
    }
}

/// A secure note holding every column of a record.
fn note_from_record(b: &mut Builder, r: &Record<'_>, name_columns: &[&str]) {
    let mut n = note_item(r.any(name_columns), "");
    for (k, v) in r.others(name_columns) {
        n.fields.push(field(k, v, false));
    }
    b.push(n);
}

/// Dashlane: the zip of CSV files, or `credentials.csv` alone.
pub fn dashlane(data: &[u8]) -> Result<Imported> {
    let mut b = Builder::default();
    if zip::is_zip(data) {
        for e in zip::entries(data)? {
            let name = e.name.to_lowercase();
            if !name.ends_with(".csv") {
                continue;
            }
            let content = zip::read(data, &e)?;
            let Ok(table) = Table::parse(&content) else {
                continue;
            };
            if name.contains("credentials") {
                dashlane_credentials(&mut b, &table);
            } else {
                dashlane_other(&mut b, &name, &table);
            }
        }
    } else {
        let table = Table::parse(data)?;
        if table.has("password") {
            dashlane_credentials(&mut b, &table);
        } else {
            dashlane_other(&mut b, "securenotes", &table);
        }
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// Proton Pass

fn proton_item(b: &mut Builder, it: &Value, folder: &str) {
    let d = it.get("data").unwrap_or(&Value::Null);
    let meta = d.get("metadata").unwrap_or(&Value::Null);
    let content = d.get("content").unwrap_or(&Value::Null);
    let name = s(meta, "name");
    let notes = s(meta, "note");
    let mut item = match s(d, "type").as_ref() {
        "login" => {
            let urls: Vec<String> = content
                .get("urls")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let username = s(content, "itemUsername");
            let email = s(content, "itemEmail");
            let mut l = login_item(
                &name,
                if username.is_empty() {
                    &email
                } else {
                    &username
                },
                &s(content, "password"),
                uris(&urls),
                &s(content, "totpUri"),
                &notes,
            );
            if !username.is_empty() && !email.is_empty() {
                l.fields.push(field("Email", &email, false));
            }
            l
        }
        "creditCard" => {
            let (year, month) = s(content, "expirationDate")
                .split_once('-')
                .map(|(y, m)| (y.to_owned(), m.trim_start_matches('0').to_owned()))
                .unwrap_or_default();
            let mut c = Item {
                name: name.into_owned(),
                notes: notes.into_owned(),
                data: Some(Data::Card(Card {
                    cardholder_name: s(content, "cardholderName").into_owned(),
                    number: s(content, "number").into_owned(),
                    code: s(content, "verificationCode").into_owned(),
                    exp_month: month,
                    exp_year: year,
                    ..Card::default()
                })),
                ..Item::default()
            };
            let pin = s(content, "pin");
            if !pin.is_empty() {
                c.fields.push(field("PIN", &pin, true));
            }
            c
        }
        "identity" => Item {
            name: name.into_owned(),
            notes: notes.into_owned(),
            data: Some(Data::Identity(Identity {
                first_name: s(content, "firstName").into_owned(),
                middle_name: s(content, "middleName").into_owned(),
                last_name: s(content, "lastName").into_owned(),
                email: s(content, "email").into_owned(),
                phone: s(content, "phoneNumber").into_owned(),
                company: s(content, "company").into_owned(),
                address1: s(content, "streetAddress").into_owned(),
                city: s(content, "city").into_owned(),
                state: s(content, "stateOrProvince").into_owned(),
                postal_code: s(content, "zipOrPostalCode").into_owned(),
                country: s(content, "countryOrRegion").into_owned(),
                ..Identity::default()
            })),
            ..Item::default()
        },
        _ => note_item(&name, &notes),
    };
    for f in d
        .get("extraFields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let value = f
            .get("data")
            .map(|x| s(x, "content").into_owned())
            .unwrap_or_default();
        match s(f, "type").as_ref() {
            "totp" => {
                if let Some(Data::Login(l)) = &mut item.data
                    && l.totp.is_empty()
                {
                    l.totp = value;
                } else {
                    item.fields.push(field(&s(f, "fieldName"), &value, true));
                }
            }
            kind => item
                .fields
                .push(field(&s(f, "fieldName"), &value, kind == "hidden")),
        }
    }
    item.favorite = it.get("pinned").and_then(Value::as_bool).unwrap_or(false);
    item.creation_date = it.get("createTime").and_then(Value::as_i64).unwrap_or(0) * 1000;
    item.revision_date = it.get("modifyTime").and_then(Value::as_i64).unwrap_or(0) * 1000;
    item.folder_id = b.folder(folder);
    b.push(item);
}

/// Proton Pass: the zip (`Proton Pass/data.json`), the JSON alone, or the CSV.
pub fn protonpass(data: &[u8]) -> Result<Imported> {
    let content = if zip::is_zip(data) {
        zip::find(data, |n| n.ends_with("data.json"))?
            .ok_or_else(|| Error::Invalid("not a Proton Pass export (no data.json)".into()))?
            .1
    } else {
        data.to_vec()
    };
    let trimmed = content
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&content);
    if !trimmed.trim_ascii_start().starts_with(b"{") {
        return protonpass_csv(&content);
    }
    let v = json(&content)?;
    if v.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(Error::Unsupported(
            "encrypted Proton Pass exports; export without encryption (or with PGP and decrypt it first)",
        ));
    }
    let mut b = Builder::default();
    let vaults = v
        .get("vaults")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::Invalid("not a Proton Pass export".into()))?;
    let many = vaults.len() > 1;
    for vault in vaults.values() {
        let folder = if many {
            s(vault, "name").into_owned()
        } else {
            String::new()
        };
        for it in vault
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            // state 1: active, 2: trashed.
            if it.get("state").and_then(Value::as_i64) == Some(2) {
                continue;
            }
            proton_item(&mut b, it, &folder);
        }
    }
    Ok(b.finish())
}

fn protonpass_csv(data: &[u8]) -> Result<Imported> {
    let table = Table::parse(data)?;
    let mut b = Builder::default();
    for r in table.records() {
        let mut item = if r.get("type") == "note" {
            note_item(r.get("name"), r.get("note"))
        } else {
            login_item(
                r.get("name"),
                r.any(&["username", "email"]),
                r.get("password"),
                uris(r.get("url").split(',')),
                r.get("totp"),
                r.get("note"),
            )
        };
        item.folder_id = b.folder(r.get("vault"));
        b.push(item);
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// Keeper

/// Keeper's CSV has no header: folder, title, login, password, URL, notes, shared folder, then
/// custom field name/value pairs (`TFC:Keeper` holds the TOTP).
pub fn keeper_csv(data: &[u8]) -> Result<Imported> {
    let rows = crate::csv::parse(data, ',')?;
    let mut b = Builder::default();
    for r in rows {
        if r.len() < 6 {
            continue;
        }
        let mut item = login_item(&r[1], &r[2], &r[3], uris([&r[4]]), "", &r[5]);
        item.folder_id = b.folder(&r[0]);
        let mut i = 7;
        while i + 1 < r.len() {
            let (name, value) = (r[i].trim(), r[i + 1].trim());
            if name == "TFC:Keeper" {
                if let Some(Data::Login(l)) = &mut item.data {
                    l.totp = value.to_owned();
                }
            } else if !name.is_empty() || !value.is_empty() {
                item.fields.push(field(name, value, false));
            }
            i += 2;
        }
        b.push(item);
    }
    Ok(b.finish())
}

/// Keeper's JSON: `{"records": [{"title", "login", "password", "login_url", "notes",
/// "custom_fields": {...}, "folders": [{"folder": ...}]}]}`.
pub fn keeper_json(data: &[u8]) -> Result<Imported> {
    let v = json(data)?;
    let mut b = Builder::default();
    for r in v
        .get("records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let mut item = login_item(
            &s(r, "title"),
            &s(r, "login"),
            &s(r, "password"),
            uris([s(r, "login_url").as_ref()]),
            "",
            &s(r, "notes"),
        );
        if let Some(cf) = r.get("custom_fields").and_then(Value::as_object) {
            for (k, val) in cf {
                let text = val.as_str().map_or_else(|| val.to_string(), str::to_owned);
                if k == "TFC:Keeper" {
                    if let Some(Data::Login(l)) = &mut item.data {
                        l.totp = text;
                    }
                } else {
                    item.fields.push(field(k, &text, false));
                }
            }
        }
        let folder = r
            .get("folders")
            .and_then(Value::as_array)
            .and_then(|f| f.first())
            .map(|f| {
                let shared = s(f, "shared_folder");
                let own = s(f, "folder");
                if own.is_empty() {
                    shared.into_owned()
                } else {
                    own.into_owned()
                }
            })
            .unwrap_or_default();
        item.folder_id = b.folder(&folder);
        b.push(item);
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// Enpass

/// Enpass JSON: items with `category` and typed `fields` (`username`, `email`, `password`,
/// `url`, `totp`, `ccName`, `ccNumber`, `ccCvc`, `ccExpiry`, ...), folders by uuid.
pub fn enpass_json(data: &[u8]) -> Result<Imported> {
    let v = json(data)?;
    let mut b = Builder::default();
    let folder_names: std::collections::HashMap<String, String> = v
        .get("folders")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|f| (s(f, "uuid").into_owned(), s(f, "title").into_owned()))
        .collect();
    for it in v
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if it.get("trashed").and_then(Value::as_i64).unwrap_or(0) != 0 {
            continue;
        }
        let fields: Vec<&Value> = it
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .collect();
        let first = |t: &str| {
            fields
                .iter()
                .find(|f| s(f, "type") == t && !s(f, "value").is_empty())
                .map(|f| s(f, "value").into_owned())
                .unwrap_or_default()
        };
        let category = s(it, "category");
        let mut item = match category.as_ref() {
            "creditcard" => {
                let expiry = first("ccExpiry");
                let (month, year) = expiry
                    .split_once('/')
                    .map(|(m, y)| (m.trim().to_owned(), y.trim().to_owned()))
                    .unwrap_or_default();
                Item {
                    name: s(it, "title").into_owned(),
                    notes: s(it, "note").into_owned(),
                    data: Some(Data::Card(Card {
                        cardholder_name: first("ccName"),
                        number: first("ccNumber"),
                        code: first("ccCvc"),
                        brand: first("ccType"),
                        exp_month: month,
                        exp_year: if year.len() == 2 {
                            format!("20{year}")
                        } else {
                            year
                        },
                    })),
                    ..Item::default()
                }
            }
            "note" => note_item(&s(it, "title"), &s(it, "note")),
            _ => {
                let username = first("username");
                let email = first("email");
                login_item(
                    &s(it, "title"),
                    if username.is_empty() {
                        &email
                    } else {
                        &username
                    },
                    &first("password"),
                    uris(
                        fields
                            .iter()
                            .filter(|f| s(f, "type") == "url")
                            .map(|f| s(f, "value").into_owned()),
                    ),
                    &first("totp"),
                    &s(it, "note"),
                )
            }
        };
        let consumed: &[&str] = match category.as_ref() {
            "creditcard" => &["ccName", "ccNumber", "ccCvc", "ccExpiry", "ccType"],
            "note" => &[],
            _ => &["username", "password", "url", "totp"],
        };
        let mut used_first = std::collections::HashSet::new();
        for f in &fields {
            let t = s(f, "type");
            let value = s(f, "value");
            if value.is_empty() || t == "section" {
                continue;
            }
            if consumed.contains(&t.as_ref()) && used_first.insert(t.to_string()) && t != "url" {
                continue;
            }
            if t == "url" {
                continue;
            }
            let sensitive = f.get("sensitive").and_then(Value::as_i64).unwrap_or(0) == 1;
            item.fields.push(field(&s(f, "label"), &value, sensitive));
        }
        item.favorite = it.get("favorite").and_then(Value::as_i64).unwrap_or(0) == 1;
        let folder = it
            .get("folders")
            .and_then(Value::as_array)
            .and_then(|f| f.first())
            .and_then(Value::as_str)
            .and_then(|id| folder_names.get(id))
            .cloned()
            .unwrap_or_default();
        item.folder_id = b.folder(&folder);
        b.push(item);
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// NordPass

/// NordPass: `name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,
/// pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,
/// state,type,custom_fields`.
pub fn nordpass_csv(data: &[u8]) -> Result<Imported> {
    let table = Table::parse(data)?;
    let mut b = Builder::default();
    for r in table.records() {
        let kind = r.get("type");
        if kind == "folder" {
            b.folder(r.get("name"));
            continue;
        }
        let mut item = match kind {
            "credit_card" => {
                let (month, year) = r
                    .get("expirydate")
                    .split_once('/')
                    .map(|(m, y)| {
                        (
                            m.to_owned(),
                            if y.len() == 2 {
                                format!("20{y}")
                            } else {
                                y.to_owned()
                            },
                        )
                    })
                    .unwrap_or_default();
                let mut c = Item {
                    name: r.get("name").to_owned(),
                    notes: r.get("note").to_owned(),
                    data: Some(Data::Card(Card {
                        cardholder_name: r.get("cardholdername").to_owned(),
                        number: r.get("cardnumber").to_owned(),
                        code: r.get("cvc").to_owned(),
                        exp_month: month,
                        exp_year: year,
                        ..Card::default()
                    })),
                    ..Item::default()
                };
                if !r.get("pin").is_empty() {
                    c.fields.push(field("PIN", r.get("pin"), true));
                }
                c
            }
            "identity" => {
                let full = r.get("full_name");
                let (first, last) = full.split_once(' ').unwrap_or((full, ""));
                Item {
                    name: r.get("name").to_owned(),
                    notes: r.get("note").to_owned(),
                    data: Some(Data::Identity(Identity {
                        first_name: first.to_owned(),
                        last_name: last.to_owned(),
                        email: r.get("email").to_owned(),
                        phone: r.get("phone_number").to_owned(),
                        address1: r.get("address1").to_owned(),
                        address2: r.get("address2").to_owned(),
                        city: r.get("city").to_owned(),
                        state: r.get("state").to_owned(),
                        country: r.get("country").to_owned(),
                        postal_code: r.get("zipcode").to_owned(),
                        ..Identity::default()
                    })),
                    ..Item::default()
                }
            }
            "note" => note_item(r.get("name"), r.get("note")),
            _ => {
                let mut urls = vec![r.get("url").to_owned()];
                if let Ok(Value::Array(more)) =
                    serde_json::from_str::<Value>(r.get("additional_urls"))
                {
                    urls.extend(more.iter().filter_map(Value::as_str).map(str::to_owned));
                }
                login_item(
                    r.get("name"),
                    r.get("username"),
                    r.get("password"),
                    uris(&urls),
                    "",
                    r.get("note"),
                )
            }
        };
        if let Ok(Value::Array(custom)) = serde_json::from_str::<Value>(r.get("custom_fields")) {
            for f in custom {
                item.fields.push(field(
                    &s(&f, "label"),
                    &s(&f, "value"),
                    s(&f, "type") == "hidden",
                ));
            }
        }
        item.folder_id = b.folder(r.get("folder"));
        b.push(item);
    }
    Ok(b.finish())
}

// ---------------------------------------------------------------------------------------------
// RoboForm

/// RoboForm: `Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2`.
pub fn roboform_csv(data: &[u8]) -> Result<Imported> {
    let table = Table::parse(data)?;
    let mut b = Builder::default();
    for r in table.records() {
        let folder = b.folder(r.get("folder").trim_start_matches('/'));
        let mut item =
            if r.get("url").is_empty() && r.get("login").is_empty() && r.get("pwd").is_empty() {
                note_item(r.get("name"), r.get("note"))
            } else {
                login_item(
                    r.get("name"),
                    r.get("login"),
                    r.get("pwd"),
                    uris([r.get("url"), r.get("matchurl")]),
                    "",
                    r.get("note"),
                )
            };
        let extra = r.get("rffieldsv2");
        if !extra.is_empty() {
            append_note(&mut item, "RoboForm fields", extra);
        }
        item.folder_id = folder;
        b.push(item);
    }
    Ok(b.finish())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn login(item: &Item) -> &passw0rd_proto::v1::Login {
        match &item.data {
            Some(Data::Login(l)) => l,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn chrome_firefox_safari() {
        let c = browser_csv(
            b"name,url,username,password,note\nGitHub,https://github.com/login,octo,pw,hi\n",
        )
        .unwrap();
        assert_eq!(login(&c.items[0]).uris[0].uri, "https://github.com/login");
        let f = browser_csv(b"url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://www.mozilla.org,me,pw,,,{x},1600000000000,0,1600000000000\n").unwrap();
        assert_eq!(f.items[0].name, "mozilla.org");
        assert_eq!(f.items[0].creation_date, 1_600_000_000_000);
        let s = browser_csv(b"Title,URL,Username,Password,Notes,OTPAuth\nApple,https://apple.com,me,pw,,otpauth://totp/x?secret=AAAA\n").unwrap();
        assert_eq!(login(&s.items[0]).totp, "otpauth://totp/x?secret=AAAA");
    }

    /// KeePassXC 2.8's CSV export (its recycle bin included).
    #[test]
    fn keepassxc_csv_leaves_the_recycle_bin() {
        let data = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
            \"Root\",\"Top\",\"u\",\"p\",\"\",\"\",\"\",\"0\",\"2026-01-01T10:00:00Z\",\"2026-01-01T10:00:00Z\"\n\
            \"Root/Social\",\"Mastodon\",\"alice\",\"pw\",\"https://m.example\",\"\",\"otpauth://totp/x?secret=AAAA\",\"0\",\"2026-01-01T10:00:00Z\",\"2026-01-01T10:00:00Z\"\n\
            \"Root/Recycle Bin\",\"Trashed\",\"gone\",\"z\",\"\",\"\",\"\",\"0\",\"2026-01-01T10:00:00Z\",\"2026-01-01T10:00:00Z\"\n";
        let out = keepassxc_csv(data.as_bytes()).unwrap();
        let names: Vec<&str> = out.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Top", "Mastodon"]);
        assert_eq!(out.folders.len(), 1);
        assert_eq!(out.folders[0].name, "Social");
        assert_eq!(login(&out.items[1]).totp, "otpauth://totp/x?secret=AAAA");
        assert_eq!(
            out.warnings,
            ["1 items in the recycle bin were not imported."]
        );
    }

    #[test]
    fn lastpass_logins_notes_and_cards() {
        let data = "url,username,password,totp,extra,name,grouping,fav\n\
            https://a.example,u,p,,,A,Work\\Mail,1\n\
            http://sn,,,,\"NoteType:Credit Card\nLanguage:en-US\nName on Card:Alice\nType:Visa\nNumber:4111\nSecurity Code:123\nStart Date:,\nExpiration Date:December,2027\nNotes:keep\",Card,,0\n\
            http://sn,,,,plain note,Note,,0\n";
        let out = lastpass_csv(data.as_bytes()).unwrap();
        assert_eq!(out.items.len(), 3);
        assert!(out.items[0].favorite);
        assert_eq!(out.folders[0].name, "Work/Mail");
        match &out.items[1].data {
            Some(Data::Card(c)) => {
                assert_eq!(c.number, "4111");
                assert_eq!((c.exp_month.as_str(), c.exp_year.as_str()), ("12", "2027"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(out.items[1].notes, "keep");
        assert_eq!(out.items[2].notes, "plain note");
    }

    #[test]
    fn keeper_and_nordpass_and_proton() {
        let k = keeper_csv(b"Social,Twitter,me,pw,https://twitter.com,notes,,TFC:Keeper,otpauth://totp/x?secret=AAAA,Recovery,code\n").unwrap();
        assert_eq!(login(&k.items[0]).totp, "otpauth://totp/x?secret=AAAA");
        assert_eq!(k.items[0].fields[0].name, "Recovery");

        let n = nordpass_csv(b"name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\nSite,https://a.example,\"[\"\"https://b.example\"\"]\",u,p,,,,,,,,Work,,,,,,,,,password,\n").unwrap();
        assert_eq!(login(&n.items[0]).uris.len(), 2);

        let proton = r#"{"version":"1.0","encrypted":false,"vaults":{"v1":{"name":"Personal","items":[
          {"state":1,"pinned":true,"createTime":1700000000,"modifyTime":1700000100,"data":{"type":"login","metadata":{"name":"Mail","note":"n"},
           "content":{"itemEmail":"me@example.com","itemUsername":"","password":"pw","urls":["https://mail.example"],"totpUri":""},
           "extraFields":[{"fieldName":"2FA","type":"totp","data":{"content":"otpauth://totp/x?secret=BBBB"}}]}},
          {"state":2,"data":{"type":"note","metadata":{"name":"Trashed","note":""},"content":{}}}]}}}"#;
        let p = protonpass(proton.as_bytes()).unwrap();
        assert_eq!(p.items.len(), 1);
        assert!(p.items[0].favorite);
        assert_eq!(login(&p.items[0]).username, "me@example.com");
        assert_eq!(login(&p.items[0]).totp, "otpauth://totp/x?secret=BBBB");
    }

    #[test]
    fn enpass_and_dashlane() {
        let e = r#"{"folders":[{"uuid":"f","title":"Banking"}],"items":[
          {"title":"Bank","category":"login","note":"","favorite":1,"folders":["f"],"fields":[
            {"label":"Username","type":"username","value":"me"},{"label":"Password","type":"password","value":"pw","sensitive":1},
            {"label":"Website","type":"url","value":"https://bank.example"},{"label":"PIN","type":"pin","value":"4321","sensitive":1}]}]}"#;
        let out = enpass_json(e.as_bytes()).unwrap();
        assert_eq!(out.folders[0].name, "Banking");
        assert_eq!(login(&out.items[0]).password, "pw");
        assert_eq!(out.items[0].fields[0].name, "PIN");
        assert_eq!(out.items[0].fields[0].r#type, 1);

        let d = dashlane(b"username,username2,username3,title,password,note,url,category,otpSecret\nme,,,Shop,pw,,https://shop.example,Shopping,JBSWY3DP\n").unwrap();
        assert_eq!(login(&d.items[0]).totp, "JBSWY3DP");
        assert_eq!(d.folders[0].name, "Shopping");
    }
}
