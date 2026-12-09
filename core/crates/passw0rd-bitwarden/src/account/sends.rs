//! The account's own Sends: listing, create / edit / delete, links, live updates. The format is
//! in [`crate::send`]; this follows the account's plan / send / apply split (slow work such as
//! hashing a password or encrypting a file runs without the account lock).

use passw0rd_crypto::Zeroizing;
use passw0rd_proto::v1::{SendDetail, SendDraft, SendPolicy, SendSummary, SendType};
use reqwest::Method;
use serde_json::Value;

use super::{Account, Handle, Plan, Unlocked, note_failure};
use crate::json::str_field;
use crate::send::{self, KeyMaterial, Sealing};
use crate::{BwError, Result};

pub(super) struct SendEntry {
    detail: SendDetail,
    material: KeyMaterial,
    raw: Value,
}

impl SendEntry {
    fn id(&self) -> &str {
        self.detail.summary.as_ref().map_or("", |s| s.id.as_str())
    }

    fn summary(&self) -> SendSummary {
        self.detail.summary.clone().unwrap_or_default()
    }
}

/// Decrypts the `sends` of a sync response into `u` (undecryptable entries are skipped).
pub(super) fn decrypt_all(u: &mut Unlocked, sync: &Value) {
    u.sends.clear();
    for raw in sync
        .get("sends")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Ok((detail, material)) = send::decrypt(raw, &u.keys.user_key) {
            u.sends.push(SendEntry {
                detail,
                material,
                raw: raw.clone(),
            });
        }
    }
    sort(&mut u.sends);
}

fn sort(sends: &mut [SendEntry]) {
    sends.sort_by_key(|s| s.summary().name.to_lowercase());
}

impl Account {
    fn send_entry(&self, id: &str) -> Result<&SendEntry> {
        self.unlocked()?
            .sends
            .iter()
            .find(|s| s.id() == id)
            .ok_or(BwError::NotFound)
    }

    pub fn sends(&self) -> Result<Vec<SendSummary>> {
        Ok(self
            .unlocked()?
            .sends
            .iter()
            .map(SendEntry::summary)
            .collect())
    }

    /// The Send with its text (SECRET-BEARING).
    pub fn send_detail(&self, id: &str) -> Result<SendDetail> {
        Ok(self.send_entry(id)?.detail.clone())
    }

    /// The link recipients open (it carries the key).
    pub fn send_link(&self, id: &str) -> Result<Zeroizing<String>> {
        let entry = self.send_entry(id)?;
        let access_id = str_field(&entry.raw, "accessId")
            .ok_or_else(|| BwError::Protocol("the Send has no access id".into()))?;
        Ok(send::link(&self.api.env, access_id, &entry.material))
    }

    /// What organization policies allow for Sends.
    #[must_use]
    pub fn send_policy(&self) -> SendPolicy {
        self.policies().send()
    }

    /// Stores a Send from a server response; returns its summary.
    pub fn apply_send(&mut self, raw: Value) -> Result<SendSummary> {
        let u = self.unlocked_mut()?;
        let (detail, material) = send::decrypt(&raw, &u.keys.user_key)?;
        let entry = SendEntry {
            detail,
            material,
            raw: raw.clone(),
        };
        let summary = entry.summary();
        u.sends.retain(|s| s.id() != summary.id);
        u.sends.push(entry);
        sort(&mut u.sends);
        if let Some(list) = self.cache_list("sends") {
            list.retain(|s| str_field(s, "id") != Some(summary.id.as_str()));
            list.push(raw);
        }
        self.persist()?;
        Ok(summary)
    }

    pub fn remove_send(&mut self, id: &str) -> Result<()> {
        if let Some(u) = self.unlocked.as_mut() {
            u.sends.retain(|s| s.id() != id);
        }
        if let Some(list) = self.cache_list("sends") {
            list.retain(|s| str_field(s, "id") != Some(id));
        }
        self.persist()
    }

    /// Step 1 of a save: the checks that need the account, and the key material (the existing
    /// Send's, or a new one).
    fn prepare_send(&self, draft: &SendDraft) -> Result<Prepared> {
        let policy = self.send_policy();
        if policy.disabled {
            return Err(BwError::Forbidden(
                "create or edit Sends (an organization policy turned Sends off)",
            ));
        }
        if draft.hide_email && policy.hide_email_disabled {
            return Err(BwError::Forbidden(
                "hide your e-mail address from recipients (an organization policy requires it)",
            ));
        }
        send::validate(draft, passw0rd_vault::now_ms())?;
        if draft.id.is_empty() {
            return Ok(Prepared {
                material: send::new_material()?,
                existing: None,
            });
        }
        let entry = self.send_entry(&draft.id)?;
        let summary = entry.summary();
        if summary.r#type != draft.r#type {
            return Err(BwError::Invalid(
                "a Send's type cannot change; create a new Send".into(),
            ));
        }
        Ok(Prepared {
            material: entry.material.duplicate(),
            existing: Some(Existing {
                has_password: summary.has_password,
                file_name: entry
                    .raw
                    .get("file")
                    .and_then(|f| str_field(f, "fileName"))
                    .map(str::to_owned),
            }),
        })
    }

    /// Step 3: the request, encrypted with the user key.
    fn plan_send(&self, draft: &SendDraft, p: &Prepared, sealed: &Sealed) -> Result<Plan> {
        let user_key = &self.keys()?.user_key;
        let body = send::request_body(
            draft,
            &Sealing {
                user_key,
                material: &p.material,
                password_hash: sealed.password_hash.clone(),
                keeps_password: p.existing.as_ref().is_some_and(|e| e.has_password),
                file_name: sealed
                    .file
                    .as_ref()
                    .map(|f| f.protected_name.clone())
                    .or_else(|| p.existing.as_ref().and_then(|e| e.file_name.clone())),
                file_length: sealed.file.as_ref().map(|f| f.blob.len() as u64),
            },
        )?;
        Ok(match (&p.existing, &sealed.file) {
            (Some(_), _) => Plan::new(Method::PUT, &format!("/sends/{}", draft.id), body),
            (None, Some(_)) => Plan::new(Method::POST, "/sends/file/v2", body),
            (None, None) => Plan::new(Method::POST, "/sends", body),
        })
    }
}

struct Existing {
    has_password: bool,
    file_name: Option<String>,
}

struct Prepared {
    material: KeyMaterial,
    existing: Option<Existing>,
}

struct SealedFile {
    blob: Vec<u8>,
    protected_name: String,
}

/// Step 2 (no lock): the password hash and the encrypted file.
struct Sealed {
    password_hash: Option<String>,
    file: Option<SealedFile>,
}

/// A file to share in a new file Send.
pub struct SendFile {
    pub name: String,
    pub data: Zeroizing<Vec<u8>>,
}

/// Creates or updates a Send. `password` sets or replaces its password; `file` is required for
/// a new file Send and ignored otherwise.
pub async fn save_send<H: Handle>(
    h: &H,
    draft: SendDraft,
    password: Option<Zeroizing<Vec<u8>>>,
    file: Option<SendFile>,
) -> Result<SendSummary> {
    let prepared = h.with(|a| a.prepare_send(&draft))?;
    let is_file = SendType::try_from(draft.r#type) == Ok(SendType::File);
    let password_hash = match password.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => Some(send::hash_password(p, &prepared.material)?),
        None => None,
    };
    let file = match (&prepared.existing, is_file, file) {
        (None, true, Some(f)) => {
            if f.data.len() as u64 > send::MAX_FILE_SIZE {
                return Err(BwError::Invalid("a file Send is limited to 500 MB".into()));
            }
            if f.name.is_empty() {
                return Err(BwError::Invalid("the file has no name".into()));
            }
            let key = send::derive_key(&prepared.material)?;
            Some(SealedFile {
                blob: key.encrypt_buffer(&f.data)?,
                protected_name: key.encrypt(f.name.as_bytes())?.to_string(),
            })
        }
        (None, true, None) => return Err(BwError::Invalid("choose the file to send".into())),
        _ => None,
    };
    let sealed = Sealed {
        password_hash,
        file,
    };
    let (api, plan) = h.with(|a| Ok((a.api(), a.plan_send(&draft, &prepared, &sealed)?)))?;
    let response = note_failure(h, plan.send(&api).await)?;
    let Some(file) = sealed.file else {
        return h.with(|a| a.apply_send(response));
    };

    // File Sends: upload the encrypted file to where the server says.
    let created = response
        .get("sendResponse")
        .cloned()
        .ok_or_else(|| BwError::Protocol("no Send in the upload response".into()))?;
    let send_id = str_field(&created, "id")
        .ok_or_else(|| BwError::Protocol("the new Send has no id".into()))?
        .to_owned();
    let file_id = created
        .get("file")
        .and_then(|f| str_field(f, "id"))
        .ok_or_else(|| BwError::Protocol("the new Send has no file id".into()))?
        .to_owned();
    let upload = match response.get("fileUploadType").and_then(Value::as_i64) {
        Some(1) => match str_field(&response, "url") {
            Some(url) => api.upload_azure(url, file.blob).await,
            None => Err(BwError::Protocol("no upload URL".into())),
        },
        _ => {
            api.upload_multipart(
                &format!("/sends/{send_id}/file/{file_id}"),
                &file.protected_name,
                file.blob,
            )
            .await
        }
    };
    if let Err(e) = upload {
        // Do not leave a Send without its file behind.
        let _ = api
            .api(Method::DELETE, &format!("/sends/{send_id}"), None)
            .await;
        return note_failure(h, Err(e));
    }
    let current = match api.get(&format!("/sends/{send_id}")).await {
        Ok(v) => v,
        Err(_) => created,
    };
    h.with(|a| a.apply_send(current))
}

pub async fn delete_send<H: Handle>(h: &H, id: &str) -> Result<()> {
    let api = h.with(|a| {
        a.send_entry(id)?;
        Ok(a.api())
    })?;
    match note_failure(
        h,
        api.api(Method::DELETE, &format!("/sends/{id}"), None).await,
    ) {
        // Already gone on the server.
        Ok(_) | Err(BwError::NotFound) => h.with(|a| a.remove_send(id)),
        Err(e) => Err(e),
    }
}

pub async fn remove_send_password<H: Handle>(h: &H, id: &str) -> Result<SendSummary> {
    let api = h.with(|a| {
        if a.send_policy().disabled {
            return Err(BwError::Forbidden(
                "edit Sends (an organization policy turned Sends off)",
            ));
        }
        a.send_entry(id)?;
        Ok(a.api())
    })?;
    let response = note_failure(
        h,
        api.api(Method::PUT, &format!("/sends/{id}/remove-password"), None)
            .await,
    )?;
    h.with(|a| a.apply_send(response))
}

/// Fetches one Send after a live update.
pub async fn refresh_send<H: Handle>(h: &H, id: &str) -> Result<()> {
    let api = h.with(|a| Ok(a.api()))?;
    match api.get(&format!("/sends/{id}")).await {
        Ok(raw) => h.with(|a| a.apply_send(raw).map(|_| ())),
        Err(BwError::NotFound) => h.with(|a| a.remove_send(id)),
        Err(e) => Err(e),
    }
}

pub fn forget_send<H: Handle>(h: &H, id: &str) -> Result<()> {
    h.with(|a| a.remove_send(id))
}
