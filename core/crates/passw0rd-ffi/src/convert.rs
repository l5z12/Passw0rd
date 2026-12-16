//! Convert an unlocked vault (`.pw0vault`, `.kdbx`, or Bitwarden personal items) into a new
//! `.pw0vault` or `.kdbx` file. Secrets never leave the core.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use passw0rd_crypto::kdf::Argon2Params;
use passw0rd_crypto::{Zeroizing, uuid_v4};
use passw0rd_kdbx::placeholders::{Placeholders, has_reference};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    ConvertOptions, ConvertVaultRequest, ConvertVaultResult, Folder, Item, VaultDocument,
    VaultFormat, VaultKind,
};
use passw0rd_vault::session::LocalVault;
use passw0rd_vault::{VaultError, document, now_ms};

use crate::core::State;
use crate::dispatch::{Failure, invalid};
use crate::local::{self, LocalFile};
use crate::vaults::SharedAccount;
use crate::{bw, kdbx_settings, secure_input};

fn optional_text(
    r: Option<&passw0rd_proto::v1::SecureInputRef>,
) -> Result<Zeroizing<String>, Failure> {
    match r {
        Some(p) => secure_input::text(Some(p)).map_err(invalid),
        None => Ok(Zeroizing::new(String::new())),
    }
}

fn plural(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("1 {singular}")
    } else {
        format!("{n} {plural}")
    }
}

fn is_prompt_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Keeps untrusted vault and file names single-line and free of control or bidi-override
/// characters before interpolating them into the Windows Hello confirmation message.
pub(crate) fn sanitize_prompt_text(raw: &str, fallback: &str) -> String {
    sanitize_prompt_text_with_limit(raw, fallback, 80)
}

pub(crate) fn sanitize_prompt_text_with_limit(
    raw: &str,
    fallback: &str,
    max_chars: usize,
) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if is_prompt_unsafe(c) { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return fallback.to_owned();
    }
    let mut chars = collapsed.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}\u{2026}")
    } else {
        head
    }
}

/// Checks whether any text field of `item` still contains a KeePass `{REF:...}` reference.
fn item_has_reference(item: &Item) -> bool {
    if has_reference(&item.name) || has_reference(&item.notes) {
        return true;
    }
    if item.fields.iter().any(|f| has_reference(&f.value)) {
        return true;
    }
    match &item.data {
        Some(Data::Login(l)) => {
            has_reference(&l.username)
                || has_reference(&l.password)
                || l.uris.iter().any(|u| has_reference(&u.uri))
        }
        Some(Data::Card(c)) => [
            &c.cardholder_name,
            &c.brand,
            &c.number,
            &c.exp_month,
            &c.exp_year,
            &c.code,
        ]
        .into_iter()
        .any(|s| has_reference(s)),
        Some(Data::Identity(i)) => [
            &i.title,
            &i.first_name,
            &i.middle_name,
            &i.last_name,
            &i.address1,
            &i.address2,
            &i.address3,
            &i.city,
            &i.state,
            &i.postal_code,
            &i.country,
            &i.company,
            &i.email,
            &i.phone,
            &i.ssn,
            &i.username,
            &i.passport_number,
            &i.license_number,
        ]
        .into_iter()
        .any(|s| has_reference(s)),
        Some(Data::SshKey(k)) => {
            has_reference(&k.private_key)
                || has_reference(&k.public_key)
                || has_reference(&k.fingerprint)
        }
        Some(Data::BankAccount(b)) => [
            &b.bank_name,
            &b.name_on_account,
            &b.account_type,
            &b.account_number,
            &b.routing_number,
            &b.branch_number,
            &b.pin,
            &b.swift_code,
            &b.iban,
            &b.bank_contact_phone,
        ]
        .into_iter()
        .any(|s| has_reference(s)),
        Some(Data::DriversLicense(d)) => [
            &d.first_name,
            &d.middle_name,
            &d.last_name,
            &d.date_of_birth,
            &d.license_number,
            &d.issuing_country,
            &d.issuing_state,
            &d.issue_date,
            &d.issuing_authority,
            &d.expiration_date,
            &d.license_class,
        ]
        .into_iter()
        .any(|s| has_reference(s)),
        Some(Data::Passport(p)) => [
            &p.surname,
            &p.given_name,
            &p.date_of_birth,
            &p.sex,
            &p.birth_place,
            &p.nationality,
            &p.passport_number,
            &p.passport_type,
            &p.issuing_country,
            &p.issuing_authority,
            &p.issue_date,
            &p.expiration_date,
            &p.national_identification_number,
        ]
        .into_iter()
        .any(|s| has_reference(s)),
        Some(Data::SecureNote(_)) | None => false,
    }
}

struct BuiltDocument {
    doc: VaultDocument,
    skipped: u32,
    warnings: Vec<String>,
}

/// Filters and transforms `source_doc` into a clean target `VaultDocument`.
#[allow(clippy::too_many_arguments)]
fn build_document(
    source_doc: &VaultDocument,
    source_kind: VaultKind,
    source_path: Option<&Path>,
    target_format: VaultFormat,
    name: String,
    options: &ConvertOptions,
    account: Option<&SharedAccount>,
) -> Result<BuiltDocument, Failure> {
    let now = now_ms();
    let kdbx_to_pw0 = source_kind == VaultKind::Kdbx && target_format == VaultFormat::Pw0vault;
    let placeholders = if kdbx_to_pw0 && !options.keep_kdbx_placeholders {
        let mut p = Placeholders::new(source_doc);
        if let Some(sp) = source_path {
            p = p.with_path(sp);
        }
        if let Some(t) = passw0rd_win::clock::local_now() {
            p = p.with_local_time(t);
        }
        Some(p)
    } else {
        None
    };

    let mut warnings = Vec::new();
    let mut folders = Vec::new();
    let mut folder_id_map: HashMap<String, String> = HashMap::new();
    if !options.exclude_folders {
        let mut seen_names: HashSet<String> = HashSet::new();
        for f in &source_doc.folders {
            let clean = f
                .name
                .split('/')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("/");
            if clean.is_empty() {
                continue;
            }
            let final_name = if target_format == VaultFormat::Pw0vault {
                if seen_names.insert(clean.to_lowercase()) {
                    clean
                } else {
                    let mut n = 2usize;
                    let renamed = loop {
                        let candidate = format!("{clean} ({n})");
                        if seen_names.insert(candidate.to_lowercase()) {
                            break candidate;
                        }
                        n += 1;
                    };
                    warnings.push(format!(
                        "Folder \"{clean}\" was renamed to \"{renamed}\" because Passw0rd vaults treat folder names case-insensitively."
                    ));
                    renamed
                }
            } else {
                clean
            };
            let new_id = uuid_v4().map_err(VaultError::from)?;
            folder_id_map.insert(f.id.clone(), new_id.clone());
            folders.push(Folder {
                id: new_id,
                name: final_name,
                revision_date: if f.revision_date > 0 {
                    f.revision_date
                } else {
                    now
                },
            });
        }
    }

    let excluded_types: HashSet<i32> = options.exclude_types.iter().copied().collect();
    let mut items = Vec::new();
    let mut org_skipped = 0usize;
    let mut option_skipped = 0usize;
    let mut extra_passkeys = 0usize;
    let mut keeagent_count = 0usize;
    let mut kdbx_meta_count = 0usize;
    let mut trashed_kept = 0usize;
    let mut refreshed_trash = 0usize;
    let mut unresolved_refs = 0usize;

    for src in &source_doc.items {
        if !src.organization_id.is_empty() {
            org_skipped += 1;
            continue;
        }
        if src.deleted_date != 0 {
            if options.exclude_trash {
                option_skipped += 1;
                continue;
            }
        } else if src.archived_date != 0 && options.exclude_archived {
            option_skipped += 1;
            continue;
        }
        if excluded_types.contains(&(document::item_type(src) as i32)) {
            option_skipped += 1;
            continue;
        }

        if kdbx_to_pw0 {
            if passw0rd_kdbx::keeagent::settings(src).is_some_and(|s| s.allowed) {
                keeagent_count += 1;
            }
            if passw0rd_kdbx::map::has_kdbx_only_metadata(src) {
                kdbx_meta_count += 1;
            }
        }

        let mut item = match &placeholders {
            Some(p) => {
                let resolved = p.item(src).unwrap_or_else(|| src.clone());
                if item_has_reference(&resolved) {
                    unresolved_refs += 1;
                }
                resolved
            }
            None => src.clone(),
        };

        let source_item_id = std::mem::replace(&mut item.id, uuid_v4().map_err(VaultError::from)?);
        item.folder_id = if options.exclude_folders {
            String::new()
        } else {
            folder_id_map
                .get(&item.folder_id)
                .cloned()
                .unwrap_or_default()
        };
        if item.name.trim().is_empty() {
            item.name = "--".into();
        }
        item.organization_id.clear();
        item.collection_ids.clear();
        item.extensions.clear();
        if item.creation_date <= 0 {
            item.creation_date = now;
        }
        if item.revision_date <= 0 {
            item.revision_date = now;
        }

        if item.deleted_date != 0 {
            trashed_kept += 1;
            if kdbx_to_pw0 && item.deleted_date < now - document::TRASH_RETENTION_MS {
                item.deleted_date = now;
                refreshed_trash += 1;
            }
        }

        if options.exclude_passkeys {
            if let Some(Data::Login(l)) = &mut item.data {
                l.fido2_credentials.clear();
            }
        } else if target_format == VaultFormat::Kdbx
            && let Some(Data::Login(l)) = &item.data
            && l.fido2_credentials.len() > 1
        {
            extra_passkeys += l.fido2_credentials.len() - 1;
        }

        if options.exclude_password_history {
            item.password_history.clear();
        }

        if options.exclude_attachments {
            item.attachments.clear();
        } else {
            let mut kept_attachments = Vec::with_capacity(item.attachments.len());
            for mut a in std::mem::take(&mut item.attachments) {
                if let Some(acct) = account
                    && a.data.is_empty()
                {
                    match bw::attachment_bytes(acct, &source_item_id, &a.id) {
                        Ok(data) => a.data = data.to_vec(),
                        Err(e) => {
                            warnings.push(format!(
                                "{}: attachment {} skipped ({})",
                                item.name, a.file_name, e.message
                            ));
                            continue;
                        }
                    }
                }
                a.id = uuid_v4().map_err(VaultError::from)?;
                a.size = a.data.len() as u64;
                kept_attachments.push(a);
            }
            item.attachments = kept_attachments;
        }

        items.push(item);
    }

    if org_skipped > 0 {
        warnings.push(format!(
            "{} not included (only personal items can be converted).",
            plural(
                org_skipped,
                "organization item was",
                "organization items were"
            )
        ));
    }
    if extra_passkeys > 0 {
        warnings.push(format!(
            "{} could not be saved: KeePass entries hold one passkey each.",
            plural(extra_passkeys, "additional passkey", "additional passkeys")
        ));
    }
    if keeagent_count > 0 {
        warnings.push(format!(
            "{} kept, but Passw0rd vaults serve SSH keys from SSH key items instead of KeeAgent attachments.",
            plural(keeagent_count, "KeeAgent entry was", "KeeAgent entries were")
        ));
    }
    if kdbx_meta_count > 0 {
        warnings.push(format!(
            "{} KeePass-only metadata (such as tags, custom icons, colors or auto-type settings) that Passw0rd vaults do not store.",
            plural(kdbx_meta_count, "item had", "items had")
        ));
    }
    if kdbx_to_pw0 && trashed_kept > 0 {
        if refreshed_trash > 0 {
            warnings.push(format!(
                "Passw0rd vaults remove items from Trash after 30 days; {} reset so {} won't be removed right away.",
                plural(
                    refreshed_trash,
                    "older recycle-bin item had its deletion date",
                    "older recycle-bin items had their deletion dates"
                ),
                if refreshed_trash == 1 { "it" } else { "they" }
            ));
        } else {
            warnings.push(
                "Passw0rd vaults automatically remove items from Trash after 30 days.".into(),
            );
        }
    }
    if unresolved_refs > 0 {
        warnings.push(format!(
            "{} KeePass field references ({{REF:...}}) that could not be resolved.",
            plural(
                unresolved_refs,
                "item still contains",
                "items still contain"
            )
        ));
    }

    let doc = VaultDocument {
        name,
        created: if source_doc.created > 0 {
            source_doc.created
        } else {
            now
        },
        folders,
        items,
        tombstones: Vec::new(),
        extensions: HashMap::new(),
    };
    let skipped = u32::try_from(org_skipped.saturating_add(option_skipped)).unwrap_or(u32::MAX);
    Ok(BuiltDocument {
        doc,
        skipped,
        warnings,
    })
}

pub(crate) fn convert(state: &State, r: ConvertVaultRequest) -> Result<R, Failure> {
    let path = PathBuf::from(r.path.trim());
    if path.as_os_str().is_empty() {
        return Err(invalid("choose where to save the converted vault"));
    }
    if path.exists() {
        return Err(VaultError::AlreadyExists.into());
    }
    let target_format =
        VaultFormat::try_from(r.format).map_err(|_| invalid("unknown vault format"))?;
    let kdbx_target = target_format == VaultFormat::Kdbx;

    let password = optional_text(r.password.as_ref())?;
    let key_file =
        (!r.key_file_path.trim().is_empty()).then(|| PathBuf::from(r.key_file_path.trim()));
    if !kdbx_target {
        if key_file.is_some() || r.hardware_key.is_some() {
            return Err(invalid("key files and YubiKeys are for KeePass databases"));
        }
        if password.is_empty() {
            return Err(invalid("enter a master password"));
        }
    } else if password.is_empty() && key_file.is_none() && r.hardware_key.is_none() {
        return Err(invalid(
            "enter a master password, or choose a key file or a YubiKey",
        ));
    }
    let kdbx_time = if kdbx_target {
        kdbx_settings::decryption_time(r.kdbx_decryption_time_ms)?
    } else {
        0
    };
    let kdbx_key = if kdbx_target {
        Some(local::kdbx_key(
            password.as_bytes(),
            key_file.as_deref(),
            r.hardware_key.as_ref(),
        )?)
    } else {
        None
    };

    // Inspect the source vault first (exists, unlocked, compatible direction) without holding the
    // registry lock across any Bitwarden / Hello / KDF calls.
    let account = state.vaults().account(&r.source_vault_id);
    let (source_kind, source_name, source_path) = if let Some(acct) = &account {
        bw::with_doc(acct, |_| Ok(()))?;
        let name = state
            .vaults()
            .info(&r.source_vault_id)
            .map(|i| i.name)
            .unwrap_or_default();
        (VaultKind::Bitwarden, name, None)
    } else {
        let v = state.vaults();
        let vault = v.get(&r.source_vault_id)?;
        let _ = vault.doc()?;
        (vault.kind(), vault.name(), Some(vault.path().to_owned()))
    };

    match (source_kind, target_format) {
        (VaultKind::Local, VaultFormat::Pw0vault) => {
            return Err(invalid("this vault is already a Passw0rd vault"));
        }
        (VaultKind::Kdbx, VaultFormat::Kdbx) => {
            return Err(invalid("this database is already a KeePass database"));
        }
        _ => {}
    }

    // Converting copies every secret into a new file encrypted with a caller-supplied key: like
    // export and vault transfer, it requires Windows Hello confirmation when Hello is set up.
    let raw_file = path
        .file_name()
        .map_or_else(|| r.path.clone(), |f| f.to_string_lossy().into_owned());
    let prompt_source = sanitize_prompt_text(&source_name, "this vault");
    let prompt_file = sanitize_prompt_text(&raw_file, "the target file");
    let format_label = if kdbx_target {
        "a KeePass database"
    } else {
        "a Passw0rd vault"
    };
    state.confirm_with_hello(
        r.hwnd,
        &format!("Convert {prompt_source} to {format_label} ({prompt_file})?"),
    )?;

    // Read the source document freshly (it may have locked while the Hello prompt was open).
    let source_doc = if let Some(acct) = &account {
        bw::with_doc(acct, |d| Ok(d.clone()))?
    } else {
        let v = state.vaults();
        v.get(&r.source_vault_id)?.doc()?.clone()
    };

    let vault_name = if !r.name.trim().is_empty() {
        r.name.trim().to_owned()
    } else if !source_name.trim().is_empty() {
        source_name.trim().to_owned()
    } else {
        path.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Vault".into())
    };
    let options = r.options.unwrap_or_default();
    let built = build_document(
        &source_doc,
        source_kind,
        source_path.as_deref(),
        target_format,
        vault_name,
        &options,
        account.as_ref(),
    )?;
    let items_written = u32::try_from(built.doc.items.len()).unwrap_or(u32::MAX);
    let folders_written = u32::try_from(built.doc.folders.len()).unwrap_or(u32::MAX);
    let backups = state.vaults().backups();

    // Key derivation and disk writes run without holding the registry lock.
    let (vault, recovery_key) = if let Some(key) = kdbx_key {
        let mut settings = passw0rd_kdbx::format::Settings::new_default()?;
        settings.kdf = settings.kdf.benchmarked(kdbx_time)?;
        let v = passw0rd_kdbx::KdbxVault::create_with_document(
            &path,
            built.doc,
            key,
            Some(backups),
            settings,
            Some(kdbx_time),
        )?;
        (LocalFile::Kdbx(v), String::new())
    } else {
        let (v, rk) = LocalVault::create_with_document(
            &path,
            built.doc,
            password.as_bytes(),
            Argon2Params::LOCAL_VAULT_DEFAULT,
            Some(backups),
        )?;
        (LocalFile::Pw0(v), rk.to_string())
    };

    let info = (|| -> Result<_, Failure> {
        let mut v = state.vaults();
        let id = v.insert(vault)?;
        if let Err(e) = v.observe_generation(&id) {
            v.remove(&id);
            return Err(e.into());
        }
        match v.info(&id) {
            Ok(info) => Ok(info),
            Err(e) => {
                v.remove(&id);
                Err(e.into())
            }
        }
    })();
    let info = match info {
        Ok(info) => info,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    };

    Ok(R::ConvertVault(ConvertVaultResult {
        vault: Some(info),
        recovery_key,
        items: items_written,
        folders: folders_written,
        skipped: built.skipped,
        warnings: built.warnings,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use passw0rd_proto::v1::{Attachment, Fido2Credential, ItemType, Login, SecureNote};

    #[test]
    fn bitwarden_conversion_skips_org_items_and_warns() {
        let doc = VaultDocument {
            name: "user@example.com".into(),
            folders: vec![
                Folder {
                    id: "f1".into(),
                    name: "Work".into(),
                    revision_date: 1000,
                },
                Folder {
                    id: "f2".into(),
                    name: "work".into(),
                    revision_date: 2000,
                },
            ],
            items: vec![
                Item {
                    id: "p1".into(),
                    name: "Personal".into(),
                    folder_id: "f2".into(),
                    data: Some(Data::Login(Login {
                        username: "me".into(),
                        password: "pw".into(),
                        ..Login::default()
                    })),
                    ..Item::default()
                },
                Item {
                    id: "o1".into(),
                    name: "Shared".into(),
                    organization_id: "org-1".into(),
                    collection_ids: vec!["col-1".into()],
                    data: Some(Data::SecureNote(SecureNote {})),
                    ..Item::default()
                },
            ],
            ..VaultDocument::default()
        };

        let built = build_document(
            &doc,
            VaultKind::Bitwarden,
            None,
            VaultFormat::Pw0vault,
            "My Local".into(),
            &ConvertOptions::default(),
            None,
        )
        .unwrap();
        assert_eq!(built.doc.name, "My Local");
        assert_eq!(built.doc.folders.len(), 2);
        assert_eq!(built.doc.folders[0].name, "Work");
        assert_eq!(built.doc.folders[1].name, "work (2)");
        assert_eq!(built.doc.items.len(), 1);
        assert_eq!(built.doc.items[0].name, "Personal");
        assert_eq!(built.doc.items[0].folder_id, built.doc.folders[1].id);
        assert_eq!(built.skipped, 1);
        assert!(
            built
                .warnings
                .iter()
                .any(|w| w.contains("renamed to \"work (2)\"")),
            "{:?}",
            built.warnings
        );
        assert!(
            built
                .warnings
                .iter()
                .any(|w| w.contains("1 organization item was not included")),
            "{:?}",
            built.warnings
        );

        // KDBX target preserves distinct folders without renaming.
        let kdbx_built = build_document(
            &doc,
            VaultKind::Bitwarden,
            None,
            VaultFormat::Kdbx,
            "My Kdbx".into(),
            &ConvertOptions::default(),
            None,
        )
        .unwrap();
        assert_eq!(kdbx_built.doc.folders.len(), 2);
        assert_eq!(kdbx_built.doc.folders[0].name, "Work");
        assert_eq!(kdbx_built.doc.folders[1].name, "work");
        assert_eq!(
            kdbx_built.doc.items[0].folder_id,
            kdbx_built.doc.folders[1].id
        );
    }

    #[test]
    fn kdbx_to_pw0_refreshes_expired_trash_and_warns_keeagent() {
        let old_deleted = now_ms() - document::TRASH_RETENTION_MS - 86_400_000;
        let keeagent_xml =
            b"<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey></EntrySettings>";
        let doc = VaultDocument {
            name: "Kee".into(),
            items: vec![
                Item {
                    id: "old-trash".into(),
                    name: "Old".into(),
                    deleted_date: old_deleted,
                    data: Some(Data::SecureNote(SecureNote {})),
                    ..Item::default()
                },
                Item {
                    id: "agent".into(),
                    name: "SSH".into(),
                    data: Some(Data::Login(Login::default())),
                    attachments: vec![Attachment {
                        id: "a1".into(),
                        file_name: "KeeAgent.settings".into(),
                        size: keeagent_xml.len() as u64,
                        data: keeagent_xml.to_vec(),
                    }],
                    ..Item::default()
                },
            ],
            ..VaultDocument::default()
        };

        let built = build_document(
            &doc,
            VaultKind::Kdbx,
            None,
            VaultFormat::Pw0vault,
            "Converted".into(),
            &ConvertOptions::default(),
            None,
        )
        .unwrap();
        assert_eq!(built.doc.items.len(), 2);
        let trashed = built.doc.items.iter().find(|i| i.name == "Old").unwrap();
        assert!(trashed.deleted_date > old_deleted);
        assert!(
            built.warnings.iter().any(|w| w.contains("KeeAgent")),
            "{:?}",
            built.warnings
        );
        assert!(
            built
                .warnings
                .iter()
                .any(|w| w.contains("1 older recycle-bin item")),
            "{:?}",
            built.warnings
        );
    }

    #[test]
    fn kdbx_target_warns_about_multiple_passkeys_and_respects_options() {
        let pk = |id: &str| Fido2Credential {
            credential_id: id.into(),
            rp_id: "example.com".into(),
            user_name: "alice".into(),
            ..Fido2Credential::default()
        };
        let doc = VaultDocument {
            name: "V".into(),
            items: vec![Item {
                id: "l1".into(),
                name: "MultiPK".into(),
                data: Some(Data::Login(Login {
                    fido2_credentials: vec![pk("c1"), pk("c2"), pk("c3")],
                    ..Login::default()
                })),
                ..Item::default()
            }],
            ..VaultDocument::default()
        };

        let built = build_document(
            &doc,
            VaultKind::Local,
            None,
            VaultFormat::Kdbx,
            "Out".into(),
            &ConvertOptions::default(),
            None,
        )
        .unwrap();
        assert!(
            built
                .warnings
                .iter()
                .any(|w| w.contains("2 additional passkeys")),
            "{:?}",
            built.warnings
        );

        let excluded = build_document(
            &doc,
            VaultKind::Local,
            None,
            VaultFormat::Kdbx,
            "Out".into(),
            &ConvertOptions {
                exclude_types: vec![ItemType::Login as i32],
                ..ConvertOptions::default()
            },
            None,
        )
        .unwrap();
        assert!(excluded.doc.items.is_empty());
        assert_eq!(excluded.skipped, 1);
        assert!(excluded.warnings.is_empty());
    }

    #[test]
    fn preserves_zero_byte_attachments_and_warns_kdbx_metadata() {
        let mut tagged = Item {
            id: "i1".into(),
            name: "Tagged".into(),
            data: Some(Data::SecureNote(SecureNote {})),
            attachments: vec![Attachment {
                id: "a0".into(),
                file_name: "empty.txt".into(),
                size: 0,
                data: Vec::new(),
            }],
            ..Item::default()
        };
        tagged.extensions.insert(
            passw0rd_kdbx::map::EXT_ENTRY.into(),
            "<Entry><IconID>0</IconID><Tags>work;important</Tags></Entry>".into(),
        );
        let mut plain = Item {
            id: "i2".into(),
            name: "Plain".into(),
            data: Some(Data::SecureNote(SecureNote {})),
            ..Item::default()
        };
        plain.extensions.insert(
            passw0rd_kdbx::map::EXT_ENTRY.into(),
            "<Entry><IconID>0</IconID><ForegroundColor /><BackgroundColor /><OverrideURL /><Tags /><AutoType><Enabled>True</Enabled></AutoType></Entry>".into(),
        );

        let doc = VaultDocument {
            name: "Kee".into(),
            items: vec![tagged, plain],
            ..VaultDocument::default()
        };
        let built = build_document(
            &doc,
            VaultKind::Kdbx,
            None,
            VaultFormat::Pw0vault,
            "Out".into(),
            &ConvertOptions::default(),
            None,
        )
        .unwrap();
        let item = built.doc.items.iter().find(|i| i.name == "Tagged").unwrap();
        assert_eq!(item.attachments.len(), 1);
        assert_eq!(item.attachments[0].file_name, "empty.txt");
        assert!(item.attachments[0].data.is_empty());
        assert!(
            built
                .warnings
                .iter()
                .any(|w| w.contains("1 item had KeePass-only metadata")),
            "{:?}",
            built.warnings
        );
    }

    #[test]
    fn sanitizes_hello_prompt_names() {
        assert_eq!(
            sanitize_prompt_text("Vault\r\nApprove?\u{202E}evil", "fallback"),
            "Vault Approve? evil"
        );
        assert_eq!(sanitize_prompt_text("\t\n\u{200F}", "fallback"), "fallback");
        let long = "a".repeat(100);
        let capped = sanitize_prompt_text(&long, "fallback");
        assert_eq!(capped.chars().count(), 81);
        assert!(capped.ends_with('\u{2026}'));
    }
}
