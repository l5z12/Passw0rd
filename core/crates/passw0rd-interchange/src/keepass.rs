//! KeePass: the KeePass 2 XML export, KDBX databases (import with their key), and KDBX export.
//! Both reuse `passw0rd-kdbx`'s mapping, so groups, TOTP, passkeys and attachments come along.

use passw0rd_kdbx::key::CompositeKey;
use passw0rd_kdbx::map;
use passw0rd_kdbx::xml::{Element, Node};
use passw0rd_proto::v1::{Folder, Item, VaultDocument};

use crate::{Error, Imported, Result};

/// Folders of a mapped document as an import (ids made temporary, KeePass-only data dropped).
fn from_document(doc: VaultDocument) -> Imported {
    let mut out = Imported::default();
    let mut ids = std::collections::HashMap::new();
    for (n, f) in doc.folders.into_iter().enumerate() {
        let id = format!("import:{n}");
        ids.insert(f.id, id.clone());
        out.folders.push(Folder {
            id,
            name: f.name,
            revision_date: 0,
        });
    }
    let mut trashed = 0;
    for mut item in doc.items {
        if item.deleted_date != 0 {
            trashed += 1;
            continue;
        }
        item.folder_id = ids.get(&item.folder_id).cloned().unwrap_or_default();
        item.id.clear();
        item.extensions.clear();
        for a in &mut item.attachments {
            a.id.clear();
        }
        out.items.push(item);
    }
    if trashed > 0 {
        out.warnings.push(format!(
            "{trashed} items in the recycle bin were not imported."
        ));
    }
    out
}

/// Removes attachments that point past the XML's attachment pool. Returns how many entries (not
/// counting history versions) lost one.
fn drop_missing_attachments(el: &mut Element, pool: usize, in_history: bool) -> usize {
    let missing = |b: &Element| {
        b.child("Value")
            .and_then(|v| v.attr("Ref"))
            .is_some_and(|r| r.trim().parse::<usize>().map_or(true, |i| i >= pool))
    };
    let mut count = 0;
    if el.name == "Entry" {
        let before = el.children.len();
        el.children
            .retain(|n| !matches!(n, Node::Element(b) if b.name == "Binary" && missing(b)));
        if !in_history && el.children.len() != before {
            count += 1;
        }
    }
    let history = in_history || el.name == "History";
    for c in el.elements_mut() {
        count += drop_missing_attachments(c, pool, history);
    }
    count
}

/// "KeePass XML (2.x)" exports.
pub fn import_xml(data: &[u8]) -> Result<Imported> {
    let text = std::str::from_utf8(data)
        .map_err(|_| Error::Invalid("the file is not UTF-8 text".into()))?;
    let (mut root, binaries) = passw0rd_kdbx::format::read_xml_export(text)?;
    // KeePassXC's XML export of a KDBX 4 database keeps the references but leaves the
    // attachments' content out (it lives in the KDBX 4 inner header, which XML has no place for).
    let missing = drop_missing_attachments(&mut root, binaries.len(), false);
    let mut out = from_document(map::to_document(&root, &binaries)?);
    if missing > 0 {
        let items = if missing == 1 {
            "1 item has attachments".to_owned()
        } else {
            format!("{missing} items have attachments")
        };
        out.warnings.push(format!(
            "{items} that are not in the XML file (KeePassXC leaves them out of XML exports). \
             Import the .kdbx database itself to keep them."
        ));
    }
    Ok(out)
}

/// A KeePass database, opened with its key.
pub fn import_kdbx(data: &[u8], key: &mut CompositeKey) -> Result<Imported> {
    let db = passw0rd_kdbx::format::read(data, key)?;
    Ok(from_document(map::to_document(&db.root, &db.binaries)?))
}

/// A new KDBX 4.1 database with `items` and the folders they use.
pub fn export_kdbx(
    name: &str,
    folders: &[Folder],
    items: &[Item],
    key: &mut CompositeKey,
) -> Result<Vec<u8>> {
    let used: std::collections::HashSet<&str> =
        items.iter().map(|i| i.folder_id.as_str()).collect();
    let mut doc = VaultDocument {
        name: name.to_owned(),
        ..VaultDocument::default()
    };
    // Keep parent folders of used ones, so nested paths stay intact.
    doc.folders = folders
        .iter()
        .filter(|f| {
            used.contains(f.id.as_str())
                || folders.iter().any(|c| {
                    used.contains(c.id.as_str()) && c.name.starts_with(&format!("{}/", f.name))
                })
        })
        .cloned()
        .collect();
    doc.items = items
        .iter()
        .map(|i| {
            let mut i = i.clone();
            i.extensions.retain(|k, _| map::is_kdbx_extension(k));
            i.organization_id.clear();
            i.collection_ids.clear();
            i
        })
        .collect();
    Ok(passw0rd_kdbx::write_new(&doc, key)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn xml_export_with_groups_and_protected_values() {
        let xml = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta><DatabaseName>Exported</DatabaseName><Binaries><Binary ID="0" Compressed="False">aGVsbG8=</Binary></Binaries></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><Name>Email</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>
        <Times><CreationTime>2020-01-01T10:00:00Z</CreationTime><LastModificationTime>2021-01-01T10:00:00Z</LastModificationTime></Times>
        <String><Key>Title</Key><Value>Mail</Value></String>
        <String><Key>UserName</Key><Value>me</Value></String>
        <String><Key>Password</Key><Value ProtectInMemory="True">s3cret</Value></String>
        <String><Key>PIN</Key><Value ProtectInMemory="True">9876</Value></String>
        <Binary><Key>a.txt</Key><Value Ref="0" /></Binary>
      </Entry>
    </Group>
  </Group></Root>
</KeePassFile>"#;
        let out = import_xml(xml.as_bytes()).unwrap();
        assert_eq!(out.folders[0].name, "Email");
        let item = &out.items[0];
        assert_eq!(item.folder_id, out.folders[0].id);
        assert_eq!(item.attachments[0].data, b"hello");
        assert_eq!(item.fields[0].r#type, 1, "protected custom field is hidden");
        assert_eq!(item.creation_date, 1_577_872_800_000);
    }

    /// KeePassXC 2.8's XML export of a KDBX 4 database: references, but no `Meta/Binaries`.
    #[test]
    fn xml_export_without_attachment_content() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<KeePassFile>
  <Meta><Generator>KeePassXC</Generator><DatabaseName>X</DatabaseName></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>
      <Times><CreationTime>g5aQ4g4AAAA=</CreationTime><LastModificationTime>g5aQ4g4AAAA=</LastModificationTime></Times>
      <String><Key>Title</Key><Value>With file</Value></String>
      <String><Key>Password</Key><Value ProtectInMemory="True">pw</Value></String>
      <Binary><Key>a.bin</Key><Value Ref="0"/></Binary>
      <History><Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>
        <String><Key>Title</Key><Value>With file</Value></String>
        <Binary><Key>a.bin</Key><Value Ref="0"/></Binary>
      </Entry></History>
    </Entry>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAABA==</UUID>
      <String><Key>Title</Key><Value>Plain</Value></String>
    </Entry>
  </Group></Root>
</KeePassFile>"#;
        let out = import_xml(xml.as_bytes()).unwrap();
        let names: Vec<&str> = out.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["With file", "Plain"]);
        assert!(out.items[0].attachments.is_empty());
        assert_eq!(out.warnings.len(), 1, "{:?}", out.warnings);
        assert!(
            out.warnings[0].starts_with("1 item has attachments"),
            "{:?}",
            out.warnings
        );
    }

    #[test]
    fn export_reopens_with_the_key() {
        let items = vec![crate::login_item(
            "A",
            "u",
            "p",
            crate::uris(["https://a.example"]),
            "",
            "",
        )];
        let bytes = export_kdbx(
            "Out",
            &[],
            &items,
            &mut CompositeKey::new(Some(b"pw"), None).unwrap(),
        )
        .unwrap();
        let back = import_kdbx(&bytes, &mut CompositeKey::new(Some(b"pw"), None).unwrap()).unwrap();
        assert_eq!(back.items.len(), 1);
        assert_eq!(back.items[0].name, "A");
    }
}
