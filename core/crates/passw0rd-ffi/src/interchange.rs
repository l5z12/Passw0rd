//! Import, export, "copy as Bitwarden JSON" and moving items between vaults.
//!
//! Files are read and written here, in the core: exports and imports carry every secret, and
//! none of it passes through the shell.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use passw0rd_crypto::{Zeroizing, uuid_v4};
use passw0rd_interchange::{self as ix, Format, Imported, bitwarden as bwx, keepass as kpx};
use passw0rd_kdbx::map::is_kdbx_extension;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    CopyItemJsonRequest, ExportFormat, ExportRequest, ExportResult, Folder, ImportFormatInfo,
    ImportFormatList, ImportRequest, ImportResult, Item, TransferItemsRequest, TransferResult,
    VaultKind,
};
use passw0rd_vault::{VaultError, document, now_ms};

use crate::core::State;
use crate::dispatch::{Failure, invalid, modify};
use crate::local;
use crate::vaults::SharedAccount;
use crate::{bw, secure_input};

const MAX_IMPORT: u64 = 256 * 1024 * 1024;

fn ix_err(e: ix::Error) -> Failure {
    VaultError::from(e).into()
}

pub(crate) fn formats() -> R {
    R::ImportFormatList(ImportFormatList {
        formats: Format::ALL
            .iter()
            .map(|f| ImportFormatInfo {
                id: f.id().into(),
                name: f.name().into(),
            })
            .collect(),
    })
}

fn optional_text(
    r: Option<&passw0rd_proto::v1::SecureInputRef>,
) -> Result<Zeroizing<String>, Failure> {
    match r {
        Some(p) => secure_input::text(Some(p)).map_err(invalid),
        None => Ok(Zeroizing::new(String::new())),
    }
}

fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let meta = std::fs::metadata(path).map_err(VaultError::from)?;
    if meta.len() > MAX_IMPORT {
        return Err(invalid("the file is too large to import"));
    }
    Ok(Zeroizing::new(
        std::fs::read(path).map_err(VaultError::from)?,
    ))
}

// ---------------------------------------------------------------------------------------------
// Adding items to a vault

/// Adds folders and items (with temporary folder ids) to a vault. Returns (items, new folders,
/// warnings).
fn add_to_vault(
    state: &State,
    vault_id: &str,
    imported: Imported,
    folder_override: &str,
) -> Result<(u32, u32, Vec<String>), Failure> {
    let Imported {
        folders,
        items,
        mut warnings,
    } = imported;
    let names: HashMap<String, String> = folders.into_iter().map(|f| (f.id, f.name)).collect();
    let now = now_ms();

    // Bound first, so the registry lock isn't held through the uploads.
    let account = state.vaults().account(vault_id);
    if let Some(account) = account {
        return add_to_account(&account, &names, items, folder_override, warnings);
    }

    let keep_kdbx = state.vaults().get(vault_id)?.kind() == VaultKind::Kdbx;
    let (count, created) = modify(state, vault_id, |doc| {
        let mut ids: HashMap<String, String> = HashMap::new();
        let mut created = 0u32;
        let mut folder_id_for = |doc: &mut passw0rd_proto::v1::VaultDocument,
                                 temp: &str|
         -> passw0rd_vault::Result<String> {
            let Some(name) = names.get(temp) else {
                return Ok(String::new());
            };
            if let Some(id) = ids.get(temp) {
                return Ok(id.clone());
            }
            let id = match doc
                .folders
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(name))
            {
                Some(f) => f.id.clone(),
                None => {
                    let f = document::upsert_folder(
                        doc,
                        Folder {
                            id: String::new(),
                            name: name.clone(),
                            revision_date: 0,
                        },
                    )?;
                    created += 1;
                    f.id
                }
            };
            ids.insert(temp.to_owned(), id.clone());
            Ok(id)
        };
        let mut count = 0u32;
        for mut item in items {
            item.id = uuid_v4()?;
            item.folder_id = if folder_override.is_empty() {
                folder_id_for(doc, &item.folder_id)?
            } else {
                folder_override.to_owned()
            };
            if item.name.trim().is_empty() {
                item.name = "--".into();
            }
            item.organization_id.clear();
            item.collection_ids.clear();
            item.deleted_date = 0;
            if item.creation_date <= 0 {
                item.creation_date = now;
            }
            item.revision_date = now;
            if !keep_kdbx {
                item.extensions.retain(|k, _| !is_kdbx_extension(k));
            }
            for a in &mut item.attachments {
                if a.id.is_empty() {
                    a.id = uuid_v4()?;
                }
                a.size = a.data.len() as u64;
            }
            item.attachments.retain(|a| !a.data.is_empty());
            doc.items.push(item);
            count += 1;
        }
        Ok((count, created))
    })?;
    if count == 0 {
        warnings.push("The file holds no items.".into());
    }
    Ok((count, created, warnings))
}

fn add_to_account(
    account: &SharedAccount,
    names: &HashMap<String, String>,
    items: Vec<Item>,
    folder_override: &str,
    mut warnings: Vec<String>,
) -> Result<(u32, u32, Vec<String>), Failure> {
    let mut ids: HashMap<String, String> = HashMap::new();
    let before = bw::with_doc(account, |d| Ok(d.folders.len()))?;
    let mut count = 0u32;
    let mut failed = 0u32;
    for mut item in items {
        item.folder_id = if !folder_override.is_empty() {
            folder_override.to_owned()
        } else if let Some(name) = names.get(&item.folder_id) {
            match ids.get(name) {
                Some(id) => id.clone(),
                None => {
                    let id = bw::ensure_folder(account, name)?;
                    ids.insert(name.clone(), id.clone());
                    id
                }
            }
        } else {
            String::new()
        };
        item.id.clear();
        item.organization_id.clear();
        item.collection_ids.clear();
        item.deleted_date = 0;
        item.extensions.clear();
        let attachments = std::mem::take(&mut item.attachments);
        match bw::create_item(account, item) {
            Ok(id) => {
                count += 1;
                for a in attachments.iter().filter(|a| !a.data.is_empty()) {
                    if let Err(e) = bw::attach(account, &id, &a.file_name, &a.data) {
                        warnings.push(format!(
                            "Attachment {} was not uploaded: {}",
                            a.file_name, e.message
                        ));
                    }
                }
            }
            Err(_) => failed += 1,
        }
    }
    if failed > 0 {
        warnings.push(format!("{failed} items could not be saved to the server."));
    }
    let after = bw::with_doc(account, |d| Ok(d.folders.len()))?;
    Ok((
        count,
        u32::try_from(after.saturating_sub(before)).unwrap_or(0),
        warnings,
    ))
}

// ---------------------------------------------------------------------------------------------
// Import

pub(crate) fn import(state: &State, r: ImportRequest) -> Result<R, Failure> {
    let path = PathBuf::from(r.path.trim());
    let data = read_file(&path)?;
    let password = optional_text(r.password.as_ref())?;
    let (imported, format_name) = if passw0rd_kdbx::is_kdbx(&data) {
        let key_file =
            (!r.key_file_path.trim().is_empty()).then(|| PathBuf::from(r.key_file_path.trim()));
        let mut key = local::kdbx_key(password.as_bytes(), key_file.as_deref(), None)?;
        (
            kpx::import_kdbx(&data, &mut key).map_err(ix_err)?,
            "KeePass database".to_owned(),
        )
    } else {
        let format = if r.format.is_empty() {
            ix::detect(&data).ok_or_else(|| {
                invalid("the file's format was not recognized; choose the app it came from")
            })?
        } else {
            Format::from_id(&r.format).ok_or_else(|| invalid("unknown import format"))?
        };
        let pw = (!password.is_empty()).then(|| password.as_bytes());
        (
            ix::import(format, &data, pw).map_err(ix_err)?,
            format.name().to_owned(),
        )
    };
    let (items, folders, warnings) = add_to_vault(state, &r.vault_id, imported, &r.folder_id)?;
    Ok(R::ImportResult(ImportResult {
        items,
        folders,
        warnings,
        format: format_name,
    }))
}

// ---------------------------------------------------------------------------------------------
// Reading items out of a vault

struct Selection {
    name: String,
    folders: Vec<Folder>,
    items: Vec<Item>,
    account: Option<SharedAccount>,
}

/// "“Name”" for one item, "N items" otherwise (for Windows Hello prompts).
fn describe_items(items: &[Item]) -> String {
    match items {
        [one] => format!("\u{201c}{}\u{201d}", one.name),
        _ => format!("{} items", items.len()),
    }
}

/// The chosen items (all but the trash when `ids` is empty), with their folders.
fn select(state: &State, vault_id: &str, ids: &[String]) -> Result<Selection, Failure> {
    let pick = |doc: &passw0rd_proto::v1::VaultDocument| -> passw0rd_vault::Result<(Vec<Folder>, Vec<Item>)> {
        let items: Vec<Item> = if ids.is_empty() {
            doc.items.iter().filter(|i| i.deleted_date == 0).cloned().collect()
        } else {
            ids.iter()
                .map(|id| document::find(doc, id).cloned())
                .collect::<passw0rd_vault::Result<_>>()?
        };
        Ok((doc.folders.clone(), items))
    };
    // Bound first: an `if let` keeps its scrutinee's lock guard for the whole block, and the block
    // takes the registry lock again (a std Mutex deadlocks on that).
    let account = state.vaults().account(vault_id);
    if let Some(account) = account {
        let (folders, mut items) = bw::with_doc(&account, pick)?;
        // As in Bitwarden, organization items stay out of personal exports and copies (their
        // collections may hide passwords from this member).
        if !ids.is_empty() && items.iter().any(|i| !i.organization_id.is_empty()) {
            return Err(invalid(
                "organization items cannot be exported or copied here; an organization admin can export them",
            ));
        }
        items.retain(|i| i.organization_id.is_empty());
        let name = state
            .vaults()
            .info(vault_id)
            .map(|i| i.name)
            .unwrap_or_default();
        return Ok(Selection {
            name,
            folders,
            items,
            account: Some(account),
        });
    }
    let v = state.vaults();
    let vault = v.get(vault_id)?;
    let (folders, items) = pick(vault.doc()?)?;
    Ok(Selection {
        name: vault.name(),
        folders,
        items,
        account: None,
    })
}

/// Bitwarden attachments live on the server: fetch their content for formats that hold files.
fn fetch_attachments(sel: &mut Selection, warnings: &mut Vec<String>) {
    let Some(account) = &sel.account else { return };
    for item in &mut sel.items {
        for a in &mut item.attachments {
            if !a.data.is_empty() {
                continue;
            }
            match bw::attachment_bytes(account, &item.id, &a.id) {
                Ok(data) => a.data = data.to_vec(),
                Err(e) => warnings.push(format!(
                    "{}: attachment {} skipped ({})",
                    item.name, a.file_name, e.message
                )),
            }
        }
        item.attachments.retain(|a| !a.data.is_empty());
    }
}

// ---------------------------------------------------------------------------------------------
// Export

pub(crate) fn export(state: &State, r: ExportRequest) -> Result<R, Failure> {
    let path = PathBuf::from(r.path.trim());
    if path.as_os_str().is_empty() {
        return Err(invalid("choose where to save the export"));
    }
    let mut sel = select(state, &r.vault_id, &r.item_ids)?;
    let mut warnings = Vec::new();
    let format = ExportFormat::try_from(r.format).map_err(|_| invalid("unknown export format"))?;
    // An export hands out every password at once, so a click (which another program running as
    // the user could make) is not enough while Windows Hello is set up.
    let file = path
        .file_name()
        .map_or_else(|| r.path.clone(), |f| f.to_string_lossy().into_owned());
    let unencrypted = matches!(
        format,
        ExportFormat::BitwardenJson | ExportFormat::BitwardenCsv
    );
    state.confirm_with_hello(
        r.hwnd,
        &format!(
            "Export {} from {} to {file}{}?",
            describe_items(&sel.items),
            sel.name,
            if unencrypted { ", unencrypted" } else { "" }
        ),
    )?;
    let mut skipped = 0u32;
    let bytes: Zeroizing<Vec<u8>> = match format {
        ExportFormat::BitwardenJson => Zeroizing::new(
            bwx::export_json(&sel.folders, &sel.items)
                .map_err(ix_err)?
                .into_bytes(),
        ),
        ExportFormat::BitwardenJsonProtected => {
            let password = optional_text(r.password.as_ref())?;
            let plain = Zeroizing::new(bwx::export_json(&sel.folders, &sel.items).map_err(ix_err)?);
            Zeroizing::new(
                bwx::protect(&plain, password.as_bytes())
                    .map_err(ix_err)?
                    .into_bytes(),
            )
        }
        ExportFormat::BitwardenCsv => {
            let (text, left_out) = bwx::export_csv(&sel.folders, &sel.items);
            skipped = u32::try_from(left_out).unwrap_or(u32::MAX);
            if left_out > 0 {
                warnings.push(format!(
                    "{left_out} items are not logins or notes; Bitwarden CSV cannot hold them."
                ));
            }
            Zeroizing::new(text.into_bytes())
        }
        ExportFormat::Kdbx => {
            let password = optional_text(r.password.as_ref())?;
            let key_file =
                (!r.key_file_path.trim().is_empty()).then(|| PathBuf::from(r.key_file_path.trim()));
            if password.is_empty() && key_file.is_none() {
                return Err(invalid("enter a password for the KeePass database"));
            }
            fetch_attachments(&mut sel, &mut warnings);
            let mut key = local::kdbx_key(password.as_bytes(), key_file.as_deref(), None)?;
            Zeroizing::new(
                kpx::export_kdbx(&sel.name, &sel.folders, &sel.items, &mut key).map_err(ix_err)?,
            )
        }
    };
    if !matches!(format, ExportFormat::Kdbx) && sel.items.iter().any(|i| !i.attachments.is_empty())
    {
        warnings.push(
            "Attachments are not part of this format; export them separately or use KeePass."
                .into(),
        );
    }
    if path.exists() {
        // The picker asked before replacing; replace atomically.
        std::fs::remove_file(&path).map_err(VaultError::from)?;
    }
    passw0rd_vault::session::write_atomic(&path, &bytes)?;
    Ok(R::ExportResult(ExportResult {
        items: u32::try_from(sel.items.len()).unwrap_or(u32::MAX) - skipped,
        skipped,
        warnings,
    }))
}

pub(crate) fn copy_item_json(state: &State, r: &CopyItemJsonRequest) -> Result<R, Failure> {
    let sel = select(state, &r.vault_id, std::slice::from_ref(&r.item_id))?;
    let item = sel.items.first().ok_or(VaultError::NotFound)?;
    let text = Zeroizing::new(bwx::export_item(item).map_err(ix_err)?);
    crate::dispatch::copy(&text, r.hwnd, true, r.clear_after_seconds)?;
    Ok(R::Ok(passw0rd_proto::v1::Ok {}))
}

// ---------------------------------------------------------------------------------------------
// Transfer

pub(crate) fn transfer(state: &State, r: TransferItemsRequest) -> Result<R, Failure> {
    if r.source_vault_id == r.target_vault_id {
        return Err(invalid("choose a different vault"));
    }
    if r.item_ids.is_empty() {
        return Err(invalid("choose the items to move"));
    }
    if !state.vaults().ids().contains(&r.target_vault_id) {
        return Err(VaultError::NotFound.into());
    }
    let mut warnings = Vec::new();
    let mut sel = select(state, &r.source_vault_id, &r.item_ids)?;
    // The target may be a vault another program created with a password it knows, or a
    // Bitwarden account on its server: like an export, this needs Windows Hello when set up.
    let target = state
        .vaults()
        .info(&r.target_vault_id)
        .map(|i| i.name)
        .unwrap_or_default();
    state.confirm_with_hello(
        r.hwnd,
        &format!(
            "{} {} from {} to {target}?",
            if r.r#move { "Move" } else { "Copy" },
            describe_items(&sel.items),
            sel.name
        ),
    )?;
    fetch_attachments(&mut sel, &mut warnings);
    let folder_names: HashMap<&str, &str> = sel
        .folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();
    let mut imported = Imported::default();
    let mut temp: HashMap<String, String> = HashMap::new();
    for item in &sel.items {
        let mut copy = item.clone();
        copy.folder_id = match folder_names.get(item.folder_id.as_str()) {
            Some(name) => {
                let next = format!("import:{}", temp.len());
                let id = temp.entry((*name).to_owned()).or_insert(next).clone();
                if !imported.folders.iter().any(|f| f.id == id) {
                    imported.folders.push(Folder {
                        id: id.clone(),
                        name: (*name).to_owned(),
                        revision_date: 0,
                    });
                }
                id
            }
            None => String::new(),
        };
        imported.items.push(copy);
    }
    let (count, _, more) = add_to_vault(state, &r.target_vault_id, imported, &r.target_folder_id)?;
    warnings.extend(more);
    if r.r#move && count as usize == sel.items.len() {
        if let Some(account) = &sel.account {
            for id in &r.item_ids {
                if let Err(e) = bw::delete(account, id, true) {
                    warnings.push(format!(
                        "Copied, but not removed from the source: {}",
                        e.message
                    ));
                }
            }
        } else {
            modify(state, &r.source_vault_id, |doc| {
                for id in &r.item_ids {
                    document::delete_permanently(doc, id)?;
                }
                Ok(())
            })?;
        }
    } else if r.r#move {
        warnings.push("Not every item was copied, so nothing was removed from the source.".into());
    }
    Ok(R::TransferResult(TransferResult {
        items: count,
        warnings,
    }))
}
