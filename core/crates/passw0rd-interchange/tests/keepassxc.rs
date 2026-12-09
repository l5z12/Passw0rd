//! Interop with KeePassXC itself, through its command line (`keepassxc-cli`, KeePassXC 2.7+):
//!
//! * databases KeePassXC writes (KDBX 3.1 from the CLI; KDBX 4 with KeePassXC's own features
//!   from an XML import) open in Passw0rd, which reads them exactly as KeePassXC's own decrypted
//!   XML export says;
//! * Passw0rd's databases (each cipher and KDF, each kind of key) open in KeePassXC and lose
//!   nothing when KeePassXC saves them, and KeePassXC's entries lose nothing when Passw0rd does;
//! * edits on both sides merge, keys changed on one side open on the other, and KeePassXC's XML
//!   and CSV exports import.
//!
//! Set `PASSW0RD_KEEPASSXC_CLI` to the path of `keepassxc-cli`. Without it these tests pass
//! without checking anything (and say so on stderr).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use passw0rd_crypto::raw::Argon2Variant;
use passw0rd_crypto::{Zeroizing, b64, random_array};
use passw0rd_interchange::{Format, keepass};
use passw0rd_kdbx::cipher::Cipher;
use passw0rd_kdbx::format::{self, Settings};
use passw0rd_kdbx::kdf::{self, Kdf};
use passw0rd_kdbx::key::{CompositeKey, KeyFileChange};
use passw0rd_kdbx::map;
use passw0rd_kdbx::session::HardwareChange;
use passw0rd_kdbx::xml::{self, Element, Node, Protect};
use passw0rd_kdbx::{KdbxVault, VaultDocument, VaultError};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::{
    Attachment, Card, CustomField, CustomFieldType, Fido2Credential, Folder, Item, Login, LoginUri,
    SecureNote,
};

/// Non-ASCII titles and user names (Cyrillic "mail" + a key emoji, Cyrillic "alice").
const MAIL: &str = "\u{41f}\u{43e}\u{447}\u{442}\u{430} \u{1F511}";
const ALICE_RU: &str = "\u{430}\u{43b}\u{438}\u{441}\u{430}";
const SECRET: &str = "s3cret \u{fc} \u{1F511}";
const BLOB: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x01\x02 attachment \xff\xfe";
const MASTODON_OTP: &str =
    "otpauth://totp/Mastodon:alice?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Mastodon";
/// A 1x1 PNG (custom icon).
const PNG_1X1: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

// ---------------------------------------------------------------------------------------------
// keepassxc-cli

/// How a database opens: a password and/or a key file.
#[derive(Clone)]
struct Creds {
    password: Option<String>,
    key_file: Option<PathBuf>,
}

impl Creds {
    fn password(p: &str) -> Self {
        Self {
            password: Some(p.into()),
            key_file: None,
        }
    }

    fn both(p: &str, key_file: PathBuf) -> Self {
        Self {
            password: Some(p.into()),
            key_file: Some(key_file),
        }
    }

    fn key_file(key_file: PathBuf) -> Self {
        Self {
            password: None,
            key_file: Some(key_file),
        }
    }

    fn key(&self) -> CompositeKey {
        let kf = self.key_file.as_ref().map(|p| std::fs::read(p).unwrap());
        CompositeKey::new(self.password.as_deref().map(str::as_bytes), kf.as_deref()).unwrap()
    }
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

struct Kx {
    exe: PathBuf,
    dir: PathBuf,
}

impl Drop for Kx {
    fn drop(&mut self) {
        // A failed test keeps its databases for a look.
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Kx {
    /// The CLI and a fresh working directory, or `None` (the test is skipped).
    fn new(test: &str) -> Option<Self> {
        let Some(exe) = std::env::var_os("PASSW0RD_KEEPASSXC_CLI").map(PathBuf::from) else {
            eprintln!("{test}: skipped (set PASSW0RD_KEEPASSXC_CLI to keepassxc-cli)");
            return None;
        };
        let tag: String = random_array::<6>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dir = std::env::temp_dir().join(format!("passw0rd-kpxc-{test}-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self { exe, dir })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Runs the CLI with `stdin` lines. Panics with its output if it fails; returns stdout.
    fn run(&self, args: &[&str], stdin: &[&str]) -> Vec<u8> {
        let mut child = Command::new(&self.exe)
            .args(args)
            .current_dir(&self.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("keepassxc-cli starts");
        if let Some(mut input) = child.stdin.take() {
            for line in stdin {
                let _ = writeln!(input, "{line}");
            }
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "keepassxc-cli {args:?} failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    /// `db-create`, or `import` of `xml`, with `creds` as the new key.
    fn create(&self, db: &Path, creds: &Creds, xml: Option<&Path>) {
        let mut args = vec![
            if xml.is_some() { "import" } else { "db-create" },
            "-q",
            "-t",
            "100",
        ];
        if creds.password.is_some() {
            args.push("-p");
        }
        if let Some(k) = &creds.key_file {
            args.extend(["--set-key-file", s(k)]);
        }
        if let Some(x) = xml {
            args.push(s(x));
        }
        args.push(s(db));
        let pw = creds.password.as_deref().unwrap_or_default();
        let lines = if creds.password.is_some() {
            vec![pw, pw]
        } else {
            Vec::new()
        };
        self.run(&args, &lines);
    }

    /// `cmd [opts] db [args]` on an existing database, opened with `creds`.
    fn on(
        &self,
        cmd: &str,
        db: &Path,
        creds: &Creds,
        opts: &[&str],
        args: &[&str],
        stdin: &[&str],
    ) -> Vec<u8> {
        let mut all = vec![cmd, "-q"];
        if let Some(k) = &creds.key_file {
            all.extend(["-k", s(k)]);
        }
        if creds.password.is_none() {
            all.push("--no-password");
        }
        all.extend_from_slice(opts);
        all.push(s(db));
        all.extend_from_slice(args);
        let mut lines: Vec<&str> = creds.password.as_deref().into_iter().collect();
        lines.extend_from_slice(stdin);
        self.run(&all, &lines)
    }

    fn text(&self, cmd: &str, db: &Path, creds: &Creds, opts: &[&str], args: &[&str]) -> String {
        String::from_utf8(self.on(cmd, db, creds, opts, args, &[])).expect("UTF-8 output")
    }

    /// One attribute of an entry (protected ones in clear).
    fn show(&self, db: &Path, creds: &Creds, entry: &str, attr: &str) -> String {
        let out = self.text("show", db, creds, &["-s", "-a", attr], &[entry]);
        out.trim_end_matches(['\r', '\n']).to_owned()
    }

    fn info(&self, db: &Path, creds: &Creds) -> String {
        self.text("db-info", db, creds, &[], &[])
    }

    /// KeePassXC's decrypted XML export: the tree, and the document Passw0rd maps it to.
    ///
    /// KeePassXC leaves attachment content out of XML exports of KDBX 4 files (the references
    /// stay), so for those the pool comes from the file; tests check attachments with
    /// `attachment-export` instead.
    fn export(&self, db: &Path, creds: &Creds) -> (Element, VaultDocument) {
        let xml = self.text("export", db, creds, &["-f", "xml"], &[]);
        let (mut root, mut binaries) = format::read_xml_export(&xml).unwrap();
        protect_in_memory(&mut root);
        if binaries.is_empty() {
            binaries = format::read(&std::fs::read(db).unwrap(), &mut creds.key())
                .unwrap()
                .binaries;
        }
        let doc = map::to_document(&root, &binaries).unwrap();
        (root, doc)
    }

    /// An attachment as KeePassXC extracts it.
    fn attachment(&self, db: &Path, creds: &Creds, entry: &str, name: &str) -> Vec<u8> {
        let out = self.path("attachment.out");
        let _ = std::fs::remove_file(&out);
        self.on(
            "attachment-export",
            db,
            creds,
            &[],
            &[entry, name, s(&out)],
            &[],
        );
        std::fs::read(&out).unwrap()
    }

    /// Passw0rd's reading of the file, checked against KeePassXC's.
    fn read_both(&self, what: &str, db: &Path, creds: &Creds) -> (VaultDocument, Element) {
        let file = format::read(&std::fs::read(db).unwrap(), &mut creds.key())
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        let ours = map::to_document(&file.root, &file.binaries).unwrap();
        let (root, theirs) = self.export(db, creds);
        assert_same(what, &ours, &theirs);
        (ours, root)
    }
}

// ---------------------------------------------------------------------------------------------
// Comparing

/// An export's `ProtectInMemory` values in the form a database file has (`Protected`), so what
/// Passw0rd keeps of them (history, in `extensions`) compares equal.
fn protect_in_memory(el: &mut Element) {
    for c in el.elements_mut() {
        protect_in_memory(c);
    }
    if el.name == "Value"
        && el
            .attr("ProtectInMemory")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        let text = el.text();
        el.remove_attr("ProtectInMemory");
        el.set_attr("Protected", "True");
        el.children = vec![Node::Protected(Zeroizing::new(text.into_bytes()))];
    }
}

/// Stored KeePass XML (`extensions`) by meaning:
///
/// * empty elements are dropped (KeePass reads them as absent);
/// * children are in name order (KeePass readers don't care; each app writes its own order),
///   same-named ones in their order, except keyed ones (strings, attachments, custom data
///   items), which are in key order (KeePassXC writes them sorted);
/// * what KeePassXC's `export` makes up is left out: `_LAST_MODIFIED` (rewritten by every
///   export) and `Meta/SettingsChanged` (filled in when the file has none).
fn norm(store: &str) -> String {
    fn walk(el: &mut Element) {
        for c in el.elements_mut() {
            walk(c);
        }
        let parent = el.name.clone();
        el.children.retain(|n| match n {
            Node::Element(e) => {
                !(e.children.is_empty() && e.attrs.is_empty())
                    && !(parent == "CustomData" && e.child_text("Key") == "_LAST_MODIFIED")
                    && !(parent == "Meta" && e.name == "SettingsChanged")
            }
            _ => true,
        });
        if el.children.iter().all(|n| matches!(n, Node::Element(_))) {
            el.children.sort_by_key(|n| match n {
                Node::Element(e) => {
                    let keyed = matches!(e.name.as_str(), "String" | "Binary" | "Item");
                    (
                        e.name.clone(),
                        if keyed {
                            e.child_text("Key")
                        } else {
                            String::new()
                        },
                    )
                }
                _ => (String::new(), String::new()),
            });
        }
    }
    if !store.starts_with('<') {
        return store.to_owned();
    }
    match xml::parse(store, &mut Protect::Store) {
        Ok(mut el) => {
            walk(&mut el);
            xml::to_store(&el)
        }
        Err(_) => store.to_owned(),
    }
}

/// Where two texts part, with some context.
fn first_difference(a: &str, b: &str) -> String {
    let (ca, cb): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let at = ca.iter().zip(&cb).take_while(|(x, y)| x == y).count();
    let part = |c: &[char]| -> String {
        c[at.saturating_sub(120)..(at + 200).min(c.len())]
            .iter()
            .collect()
    };
    format!("at char {at}:\n      {}\n   vs {}", part(&ca), part(&cb))
}

fn ext_diff(what: &str, a: &HashMap<String, String>, b: &HashMap<String, String>) -> Vec<String> {
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let mut d = Vec::new();
    for k in keys {
        match (a.get(k).map(|v| norm(v)), b.get(k).map(|v| norm(v))) {
            (Some(x), Some(y)) if x != y => {
                d.push(format!("{what}{k} {}", first_difference(&x, &y)));
            }
            (x, y) if x.is_none() != y.is_none() => {
                d.push(format!("{what}{k}: {x:?}\n    vs {y:?}"));
            }
            _ => {}
        }
    }
    d
}

fn item<'a>(doc: &'a VaultDocument, name: &str) -> &'a Item {
    doc.items
        .iter()
        .find(|i| i.name == name)
        .unwrap_or_else(|| {
            let names: Vec<&str> = doc.items.iter().map(|i| i.name.as_str()).collect();
            panic!("no item {name:?} in {names:?}")
        })
}

fn login(i: &Item) -> &Login {
    match &i.data {
        Some(Data::Login(l)) => l,
        other => panic!("{}: not a login: {other:?}", i.name),
    }
}

fn folder_name(doc: &VaultDocument, id: &str) -> String {
    doc.folders
        .iter()
        .find(|f| f.id == id)
        .map(|f| f.name.clone())
        .unwrap_or_default()
}

/// Field by field, what differs between two versions of an item.
fn item_diff(a: &Item, b: &Item) -> Vec<String> {
    let mut d = Vec::new();
    macro_rules! cmp {
        ($($f:ident),*) => {$(
            if a.$f != b.$f {
                d.push(format!("{}: {:?}\n    vs {:?}", stringify!($f), a.$f, b.$f));
            }
        )*};
    }
    cmp!(
        name,
        notes,
        favorite,
        folder_id,
        reprompt,
        creation_date,
        revision_date,
        deleted_date,
        data,
        fields,
        password_history,
        archived_date
    );
    let att = |i: &Item| -> Vec<(String, String, usize)> {
        i.attachments
            .iter()
            .map(|a| (a.id.clone(), a.file_name.clone(), a.data.len()))
            .collect()
    };
    if a.attachments != b.attachments {
        d.push(format!("attachments: {:?}\n    vs {:?}", att(a), att(b)));
    }
    d.extend(ext_diff("extension ", &a.extensions, &b.extensions));
    d
}

/// Passw0rd's reading of a database equals KeePassXC's (its export through the same mapping).
fn assert_same(what: &str, ours: &VaultDocument, theirs: &VaultDocument) {
    let a = map::canonical(ours).unwrap();
    let b = map::canonical(theirs).unwrap();
    let mut d = Vec::new();
    for i in &a.items {
        match b.items.iter().find(|j| j.id == i.id) {
            None => d.push(format!("only Passw0rd has {:?}", i.name)),
            Some(j) => {
                for line in item_diff(i, j) {
                    d.push(format!("{:?} {line}", i.name));
                }
            }
        }
    }
    for j in &b.items {
        if !a.items.iter().any(|i| i.id == j.id) {
            d.push(format!("only KeePassXC has {:?}", j.name));
        }
    }
    if a.folders != b.folders {
        d.push(format!("folders: {:?}\n    vs {:?}", a.folders, b.folders));
    }
    d.extend(ext_diff(
        "document extension ",
        &a.extensions,
        &b.extensions,
    ));
    let (mut ra, mut rb) = (a.clone(), b.clone());
    for r in [&mut ra, &mut rb] {
        r.items.clear();
        r.folders.clear();
        r.extensions.clear();
    }
    if ra != rb {
        d.push(format!("document: {ra:?}\n    vs {rb:?}"));
    }
    if d.is_empty() {
        return;
    }
    panic!(
        "{what}: Passw0rd and KeePassXC read the database differently (Passw0rd first):\n{}",
        d.join("\n")
    );
}

fn find_entry<'a>(g: &'a Element, title: &str) -> Option<&'a Element> {
    for e in g.children_named("Entry") {
        if string_of(e, "Title").as_deref() == Some(title) {
            return Some(e);
        }
    }
    g.elements().find_map(|c| find_entry(c, title))
}

fn find_group<'a>(g: &'a Element, name: &str) -> Option<&'a Element> {
    for c in g.children_named("Group") {
        if c.child_text("Name") == name {
            return Some(c);
        }
        if let Some(x) = find_group(c, name) {
            return Some(x);
        }
    }
    None
}

fn string_of(e: &Element, key: &str) -> Option<String> {
    e.children_named("String")
        .find(|s| s.child_text("Key") == key)
        .map(|s| s.child_text("Value"))
}

/// An entry's strings: key -> (value, attributes of `<Value>`).
fn strings(e: &Element) -> BTreeMap<String, (String, Vec<(String, String)>)> {
    e.children_named("String")
        .map(|s| {
            let v = s.child("Value");
            (
                s.child_text("Key"),
                (
                    v.map(Element::text).unwrap_or_default(),
                    v.map(|v| v.attrs.clone()).unwrap_or_default(),
                ),
            )
        })
        .collect()
}

/// What differs in an entry between two exports. With `edited`, what an edit changes (the
/// password, the modification time, the history) is left out.
fn entry_diff(a: &Element, b: &Element, edited: bool) -> Vec<String> {
    let mut d = Vec::new();
    let names: BTreeSet<&str> = a
        .elements()
        .chain(b.elements())
        .map(|e| e.name.as_str())
        .collect();
    for name in names {
        match name {
            "String" => {
                let (sa, sb) = (strings(a), strings(b));
                let keys: BTreeSet<&String> = sa.keys().chain(sb.keys()).collect();
                for k in keys {
                    if !(edited && k == "Password") && sa.get(k) != sb.get(k) {
                        d.push(format!(
                            "String {k}: {:?}\n    vs {:?}",
                            sa.get(k),
                            sb.get(k)
                        ));
                    }
                }
            }
            // Pool indexes can change; the content is compared through the documents.
            "Binary" => {
                let keys = |e: &Element| -> Vec<String> {
                    e.children_named("Binary")
                        .map(|b| b.child_text("Key"))
                        .collect()
                };
                if keys(a) != keys(b) {
                    d.push(format!("attachments: {:?} vs {:?}", keys(a), keys(b)));
                }
            }
            "History" => {
                let n = |e: &Element| {
                    e.child("History")
                        .map_or(0, |h| h.children_named("Entry").count())
                };
                if !edited && n(a) != n(b) {
                    d.push(format!("history: {} vs {} versions", n(a), n(b)));
                }
            }
            "Times" => {
                let (ta, tb) = (a.child("Times"), b.child("Times"));
                let fields: BTreeSet<&str> = ta
                    .into_iter()
                    .chain(tb)
                    .flat_map(Element::elements)
                    .map(|e| e.name.as_str())
                    .collect();
                for f in fields {
                    if edited && f == "LastModificationTime" {
                        continue;
                    }
                    let (x, y) = (ta.and_then(|t| t.child(f)), tb.and_then(|t| t.child(f)));
                    if x != y {
                        d.push(format!("Times/{f}: {x:?} vs {y:?}"));
                    }
                }
            }
            _ => {
                let (x, y): (Vec<_>, Vec<_>) = (
                    a.children_named(name).map(canon).collect(),
                    b.children_named(name).map(canon).collect(),
                );
                if x != y {
                    d.push(format!("{name}: {x:?}\n    vs {y:?}"));
                }
            }
        }
    }
    d
}

/// An element by meaning (see [`norm`]).
fn canon(e: &Element) -> String {
    norm(&xml::to_store(e))
}

/// A group's own settings (without its entries and subgroups).
fn group_settings(g: &Element) -> String {
    let mut t = g.clone();
    t.remove_children("Entry");
    t.remove_children("Group");
    canon(&t)
}

fn info_line<'a>(info: &'a str, key: &str) -> &'a str {
    info.lines()
        .find(|l| l.starts_with(key))
        .unwrap_or_else(|| panic!("db-info has no {key:?}:\n{info}"))
}

// ---------------------------------------------------------------------------------------------
// Content

fn new_id() -> String {
    map::uuid_text(&random_array::<16>().unwrap())
}

/// Now, in whole seconds (KeePass's precision).
fn now_s() -> i64 {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    i64::try_from(ms).unwrap() / 1000 * 1000
}

fn simple_login(name: &str, folder: &str, username: &str) -> Item {
    let t = now_s();
    Item {
        id: new_id(),
        name: name.into(),
        folder_id: folder.into(),
        creation_date: t,
        revision_date: t,
        data: Some(Data::Login(Login {
            username: username.into(),
            password: "pw".into(),
            ..Login::default()
        })),
        ..Item::default()
    }
}

/// Changes a login's password as the app does (a new revision date).
fn edit_password(doc: &mut VaultDocument, name: &str, password: &str) {
    let i = doc.items.iter_mut().find(|i| i.name == name).unwrap();
    if let Some(Data::Login(l)) = &mut i.data {
        l.password = password.into();
    }
    i.revision_date = now_s().max(i.revision_date + 1000);
}

fn field(name: &str, value: &str, t: CustomFieldType) -> CustomField {
    CustomField {
        name: name.into(),
        value: value.into(),
        r#type: t as i32,
        linked_id: 0,
    }
}

/// Every kind of thing Passw0rd stores in a KeePass database.
fn passw0rd_items(folder: &str) -> Vec<Item> {
    let (der, _) = passw0rd_crypto::ecdsa::generate_p256().unwrap();
    let t = now_s() - 86_400_000;
    let example = Item {
        id: new_id(),
        name: "Example".into(),
        notes: "line 1\nline 2 & <tags> \u{fc}".into(),
        favorite: true,
        folder_id: folder.into(),
        creation_date: t,
        revision_date: t,
        data: Some(Data::Login(Login {
            username: "alice".into(),
            password: SECRET.into(),
            totp: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example".into(),
            uris: vec![
                LoginUri {
                    uri: "https://example.com".into(),
                    r#match: 0,
                },
                LoginUri {
                    uri: "https://login.example.com/path".into(),
                    r#match: 2,
                },
            ],
            fido2_credentials: vec![Fido2Credential {
                credential_id: new_id(),
                key_type: "public-key".into(),
                key_algorithm: "ECDSA".into(),
                key_curve: "P-256".into(),
                key_value: b64::encode_url_unpadded(&der),
                rp_id: "example.com".into(),
                user_handle: b64::encode_url_unpadded(b"user-1234"),
                user_name: "alice".into(),
                rp_name: "Example".into(),
                user_display_name: "Alice".into(),
                discoverable: true,
                creation_date: t,
                ..Fido2Credential::default()
            }],
            ..Login::default()
        })),
        fields: vec![
            field("PIN", "1234", CustomFieldType::Hidden),
            field("Remember", "true", CustomFieldType::Boolean),
            field("Recovery", "a b c", CustomFieldType::Text),
        ],
        attachments: vec![Attachment {
            id: new_id(),
            file_name: "note.bin".into(),
            size: BLOB.len() as u64,
            data: BLOB.to_vec(),
        }],
        ..Item::default()
    };
    let card = Item {
        id: new_id(),
        name: "Visa".into(),
        folder_id: folder.into(),
        creation_date: t,
        revision_date: t,
        data: Some(Data::Card(Card {
            cardholder_name: "Alice".into(),
            brand: "Visa".into(),
            number: "4111111111111111".into(),
            exp_month: "12".into(),
            exp_year: "2030".into(),
            code: "123".into(),
        })),
        ..Item::default()
    };
    let note = Item {
        id: new_id(),
        name: "Wi-Fi".into(),
        notes: "SSID: home\nKey: 1234".into(),
        creation_date: t,
        revision_date: t,
        data: Some(Data::SecureNote(SecureNote {})),
        ..Item::default()
    };
    let mut trashed = simple_login("Old account", folder, "old");
    trashed.deleted_date = now_s();
    let mut plain = simple_login(MAIL, "", ALICE_RU);
    plain.creation_date = t;
    plain.revision_date = t;
    vec![example, card, note, trashed, plain]
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn uuid(n: u8) -> String {
    b64::encode(&[n; 16])
}

fn times_el(created: &str, modified: &str, expiry: Option<&str>) -> String {
    let (exp, expires) = expiry.map_or((modified, "False"), |e| (e, "True"));
    format!(
        "<Times><LastModificationTime>{modified}</LastModificationTime><CreationTime>{created}</CreationTime><LastAccessTime>{modified}</LastAccessTime><ExpiryTime>{exp}</ExpiryTime><Expires>{expires}</Expires><UsageCount>2</UsageCount><LocationChanged>{created}</LocationChanged></Times>"
    )
}

fn entry_el(
    id: &str,
    head: &str,
    times: &str,
    strings: &[(&str, &str, bool)],
    tail: &str,
) -> String {
    let mut e = format!("<Entry><UUID>{id}</UUID>{head}{times}");
    for (k, v, protected) in strings {
        let attr = if *protected {
            " ProtectInMemory=\"True\""
        } else {
            ""
        };
        e.push_str(&format!(
            "<String><Key>{}</Key><Value{attr}>{}</Value></String>",
            esc(k),
            esc(v)
        ));
    }
    e.push_str(tail);
    e.push_str("</Entry>");
    e
}

/// A KeePass XML file with what KeePassXC users have: tags, custom icons, colors, auto-type,
/// TOTP in each of KeePassXC's and KeePass's forms, a passkey, extra URLs, protected custom
/// fields, attachments, history, custom data, a recycle bin and deleted objects.
struct Rich {
    xml: String,
    der: Vec<u8>,
    credential_id: String,
    user_handle: String,
}

impl Rich {
    fn new() -> Self {
        let der = passw0rd_crypto::ecdsa::generate_p256().unwrap().0.to_vec();
        // KeePassXC writes Botan's PEM: 64 columns, a final newline.
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for c in b64::encode(&der).as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(c).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        let credential_id = b64::encode_url_unpadded(&random_array::<16>().unwrap());
        let user_handle = b64::encode_url_unpadded(&random_array::<32>().unwrap());
        let (root, social, bin, icon, gone) = (uuid(1), uuid(2), uuid(3), uuid(4), uuid(5));
        let (t0, t1, t2) = (
            "2026-01-01T10:00:00Z",
            "2026-02-01T10:00:00Z",
            "2026-03-01T10:00:00Z",
        );
        let group_times = times_el(t0, t0, None);

        let mastodon_head = format!(
            "<IconID>1</IconID><CustomIconUUID>{icon}</CustomIconUUID><ForegroundColor>#FF0000</ForegroundColor><BackgroundColor>#FFFF00</BackgroundColor><OverrideURL>cmd://firefox {{URL}}</OverrideURL><Tags>social;2fa</Tags>"
        );
        let mastodon_strings = |password: &'static str| -> Vec<(&'static str, &'static str, bool)> {
            vec![
                ("Title", "Mastodon", false),
                ("UserName", "alice", false),
                ("Password", password, true),
                ("URL", "https://mastodon.example", false),
                ("Notes", "first line\nsecond line \u{fc}", false),
                ("otp", MASTODON_OTP, true),
                ("KP2A_URL", "https://social.example", false),
                ("KP2A_URL_1", "androidapp://org.joinmastodon.android", false),
                ("Recovery codes", "1111 2222", true),
                ("Security question", "blue", false),
            ]
        };
        let binary = "<Binary><Key>qr.png</Key><Value Ref=\"0\"/></Binary>";
        let autotype = "<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation><DefaultSequence>{USERNAME}{TAB}{PASSWORD}{ENTER}</DefaultSequence><Association><Window>Mastodon - *</Window><KeystrokeSequence>{PASSWORD}{ENTER}</KeystrokeSequence></Association></AutoType>";
        let custom =
            "<CustomData><Item><Key>Rich.Entry</Key><Value>kept too</Value></Item></CustomData>";
        let older = entry_el(
            &uuid(6),
            &mastodon_head,
            &times_el(t0, t1, None),
            &mastodon_strings("toot-1"),
            &format!("{binary}{autotype}"),
        );
        let mastodon = entry_el(
            &uuid(6),
            &mastodon_head,
            &times_el(t0, t2, Some("2030-01-01T00:00:00Z")),
            &mastodon_strings("toot-2"),
            &format!("{binary}{autotype}{custom}<History>{older}</History>"),
        );
        let plain = "<IconID>0</IconID>";
        let github = entry_el(
            &uuid(7),
            "<IconID>0</IconID><Tags>Passkey</Tags>",
            &times_el(t0, t1, None),
            &[
                ("Title", "GitHub", false),
                ("UserName", "alice", false),
                ("Password", "", true),
                ("URL", "https://github.com", false),
                ("KPEX_PASSKEY_USERNAME", "alice", false),
                // Protected as KeePassXC's BrowserService writes it.
                ("KPEX_PASSKEY_CREDENTIAL_ID", &credential_id, true),
                ("KPEX_PASSKEY_PRIVATE_KEY_PEM", &pem, true),
                ("KPEX_PASSKEY_RELYING_PARTY", "github.com", false),
                ("KPEX_PASSKEY_USER_HANDLE", &user_handle, true),
                ("KPEX_PASSKEY_FLAG_BE", "1", false),
                ("KPEX_PASSKEY_FLAG_BS", "1", false),
            ],
            "",
        );
        let legacy = entry_el(
            &uuid(8),
            plain,
            &times_el(t0, t1, None),
            &[
                ("Title", "Legacy TOTP", false),
                ("UserName", "bob", false),
                ("Password", "x", true),
                ("TOTP Seed", "JBSWY3DPEHPK3PXP", true),
                ("TOTP Settings", "30;8", false),
            ],
            "",
        );
        let keepass_totp = entry_el(
            &uuid(9),
            plain,
            &times_el(t0, t1, None),
            &[
                ("Title", "KeePass TOTP", false),
                ("UserName", "carol", false),
                ("Password", "y", true),
                ("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP", true),
                ("TimeOtp-Length", "8", false),
                ("TimeOtp-Period", "60", false),
                ("TimeOtp-Algorithm", "HMAC-SHA-256", false),
            ],
            "",
        );
        let trashed = entry_el(
            &uuid(10),
            &format!("<IconID>0</IconID><PreviousParentGroup>{social}</PreviousParentGroup>"),
            &times_el(t0, t1, None),
            &[
                ("Title", "Trashed", false),
                ("UserName", "gone", false),
                ("Password", "z", true),
            ],
            "",
        );
        let blob = b64::encode(BLOB);
        let mut x = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<KeePassFile><Meta>",
        );
        x.push_str("<Generator>KeePassXC</Generator><DatabaseName>Rich</DatabaseName><DatabaseDescription>Interop test</DatabaseDescription><DefaultUserName>alice</DefaultUserName><MaintenanceHistoryDays>365</MaintenanceHistoryDays><Color>#00FF00</Color>");
        x.push_str("<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection>");
        x.push_str(&format!("<CustomIcons><Icon><UUID>{icon}</UUID><Data>{PNG_1X1}</Data><Name>Mastodon</Name><LastModificationTime>{t0}</LastModificationTime></Icon></CustomIcons>"));
        x.push_str(&format!("<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{bin}</RecycleBinUUID><RecycleBinChanged>{t0}</RecycleBinChanged>"));
        x.push_str("<HistoryMaxItems>10</HistoryMaxItems><HistoryMaxSize>6291456</HistoryMaxSize>");
        x.push_str(&format!(
            "<Binaries><Binary ID=\"0\" Compressed=\"False\">{blob}</Binary></Binaries>"
        ));
        x.push_str("<CustomData><Item><Key>Rich.Meta</Key><Value>kept</Value></Item></CustomData>");
        x.push_str("</Meta><Root>");
        x.push_str(&format!("<Group><UUID>{root}</UUID><Name>Rich</Name><IconID>48</IconID>{group_times}<IsExpanded>True</IsExpanded>"));
        x.push_str(&github);
        x.push_str(&legacy);
        x.push_str(&keepass_totp);
        x.push_str(&format!("<Group><UUID>{social}</UUID><Name>Social</Name><Notes>Group notes</Notes><IconID>1</IconID><CustomIconUUID>{icon}</CustomIconUUID>{group_times}<IsExpanded>False</IsExpanded>"));
        x.push_str("<DefaultAutoTypeSequence>{USERNAME}{ENTER}</DefaultAutoTypeSequence><EnableAutoType>false</EnableAutoType><EnableSearching>null</EnableSearching>");
        x.push_str("<CustomData><Item><Key>Rich.Group</Key><Value>kept as well</Value></Item></CustomData>");
        x.push_str(&mastodon);
        x.push_str("</Group>");
        x.push_str(&format!("<Group><UUID>{bin}</UUID><Name>Recycle Bin</Name><IconID>43</IconID>{group_times}<EnableAutoType>false</EnableAutoType><EnableSearching>false</EnableSearching>"));
        x.push_str(&trashed);
        x.push_str("</Group></Group>");
        x.push_str(&format!("<DeletedObjects><DeletedObject><UUID>{gone}</UUID><DeletionTime>{t1}</DeletionTime></DeletedObject></DeletedObjects>"));
        x.push_str("</Root></KeePassFile>\n");
        Self {
            xml: x,
            der,
            credential_id,
            user_handle,
        }
    }

    /// The database KeePassXC makes from the XML.
    fn database(&self, kx: &Kx, creds: &Creds) -> PathBuf {
        let xml = kx.path("rich.xml");
        std::fs::write(&xml, &self.xml).unwrap();
        let db = kx.path("rich.kdbx");
        kx.create(&db, creds, Some(&xml));
        db
    }
}

// ---------------------------------------------------------------------------------------------
// Tests

#[test]
fn keepassxc_cli_databases_open_in_passw0rd() {
    let Some(kx) = Kx::new("cli") else { return };
    let attachment = kx.path("invoice.bin");
    std::fs::write(&attachment, BLOB).unwrap();
    let cases = [
        ("password", Creds::password("correct horse")),
        (
            "password and key file",
            Creds::both("correct horse", kx.path("both.keyx")),
        ),
        ("key file only", Creds::key_file(kx.path("only.keyx"))),
    ];
    for (n, (what, creds)) in cases.iter().enumerate() {
        let db = kx.path(&format!("cli{n}.kdbx"));
        kx.create(&db, creds, None);
        for g in ["Work", "Work/Servers"] {
            kx.on("mkdir", &db, creds, &[], &[g], &[]);
        }
        kx.on(
            "add",
            &db,
            creds,
            &[
                "-u",
                "admin",
                "--url",
                "https://192.168.1.1",
                "--notes",
                "rack 3 & <b>",
                "-p",
            ],
            &["Work/Servers/Router"],
            &["router-1"],
        );
        kx.on(
            "add",
            &db,
            creds,
            &["-u", ALICE_RU, "--url", "https://mail.example.com", "-p"],
            &[MAIL],
            &["mail-1"],
        );
        kx.on("edit", &db, creds, &["-p"], &[MAIL], &["mail-2"]);
        kx.on(
            "attachment-import",
            &db,
            creds,
            &[],
            &[MAIL, "invoice.pdf", s(&attachment)],
            &[],
        );
        let check = |ours: &VaultDocument| {
            let router = item(ours, "Router");
            assert_eq!(
                folder_name(ours, &router.folder_id),
                "Work/Servers",
                "{what}"
            );
            assert_eq!(router.notes, "rack 3 & <b>", "{what}");
            let l = login(router);
            assert_eq!(
                (l.username.as_str(), l.password.as_str()),
                ("admin", "router-1")
            );
            assert_eq!(l.uris[0].uri, "https://192.168.1.1");
            let mail = item(ours, MAIL);
            assert_eq!(login(mail).username, ALICE_RU, "{what}");
            assert_eq!(login(mail).password, "mail-2", "{what}");
            assert_eq!(
                mail.password_history.first().map(|h| h.password.as_str()),
                Some("mail-1"),
                "{what}"
            );
            assert_eq!(mail.attachments.len(), 1, "{what}");
            assert_eq!(mail.attachments[0].file_name, "invoice.pdf");
            assert_eq!(mail.attachments[0].data, BLOB, "{what}");
        };

        // So far KeePassXC keeps the file at KDBX 3.1 (and its XML export has the attachments).
        let v3 = kx.path(&format!("cli{n}-v3.kdbx"));
        std::fs::copy(&db, &v3).unwrap();
        let p = format::probe(&std::fs::read(&v3).unwrap()).unwrap();
        assert_eq!(
            (p.major, p.minor),
            (3, 1),
            "{what}: the CLI writes KDBX 3.1"
        );
        let (ours, _) = kx.read_both(&format!("{what}, KDBX 3.1"), &v3, creds);
        check(&ours);

        // Moving an entry to the recycle bin makes it KDBX 4.1 (the entry's previous group).
        kx.on("add", &db, creds, &["-u", "old"], &["Old"], &[]);
        kx.on("rm", &db, creds, &[], &["Old"], &[]);
        let p = format::probe(&std::fs::read(&db).unwrap()).unwrap();
        eprintln!(
            "{what}: after rm, KeePassXC wrote KDBX {}.{}",
            p.major, p.minor
        );
        let (ours, _) = kx.read_both(what, &db, creds);
        check(&ours);
        assert_ne!(
            item(&ours, "Old").deleted_date,
            0,
            "{what}: removed = in the trash"
        );
        assert!(
            ours.folders.iter().all(|f| !f.name.contains("Recycle")),
            "{what}: the recycle bin is no folder"
        );

        // Passw0rd edits the KDBX 3.1 file and saves it as KDBX 4.1.
        let mut v = KdbxVault::open(&v3, None).unwrap();
        v.unlock(creds.key()).unwrap();
        assert_eq!(v.format_version(), "3.1");
        v.modify(|doc| {
            edit_password(doc, "Router", "router-2");
            Ok(())
        })
        .unwrap();
        assert_eq!(v.format_version(), "4.1");
        assert_eq!(
            kx.show(&v3, creds, "Work/Servers/Router", "Password"),
            "router-2"
        );
        assert_eq!(
            kx.attachment(&v3, creds, MAIL, "invoice.pdf"),
            BLOB,
            "{what}"
        );
        let (_, theirs) = kx.export(&v3, creds);
        assert_same(
            &format!("{what}, 3.1 saved by Passw0rd"),
            v.doc().unwrap(),
            &theirs,
        );

        // Passw0rd edits KeePassXC's KDBX 4.1 file.
        let mut v = KdbxVault::open(&db, None).unwrap();
        v.unlock(creds.key()).unwrap();
        let work = ours
            .folders
            .iter()
            .find(|f| f.name == "Work")
            .unwrap()
            .id
            .clone();
        v.modify(|doc| {
            edit_password(doc, "Router", "router-2");
            doc.items.push(simple_login("From Passw0rd", &work, "p0"));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            kx.show(&db, creds, "Work/Servers/Router", "Password"),
            "router-2"
        );
        assert_eq!(kx.show(&db, creds, "Work/From Passw0rd", "UserName"), "p0");
        assert_eq!(
            kx.attachment(&db, creds, MAIL, "invoice.pdf"),
            BLOB,
            "{what}"
        );
        let (_, theirs) = kx.export(&db, creds);
        assert_same(
            &format!("{what}, saved by Passw0rd"),
            v.doc().unwrap(),
            &theirs,
        );
        assert_eq!(
            item(&theirs, "Router").password_history[0].password,
            "router-1",
            "{what}: KeePassXC has the old password in the history"
        );

        // KeePassXC edits Passw0rd's file; Passw0rd picks the changes up.
        kx.on(
            "add",
            &db,
            creds,
            &["-u", "kx"],
            &["Work/From KeePassXC"],
            &[],
        );
        kx.on(
            "edit",
            &db,
            creds,
            &["-p"],
            &["Work/Servers/Router"],
            &["router-3"],
        );
        assert!(v.sync().unwrap(), "{what}");
        let doc = v.doc().unwrap();
        assert_eq!(login(item(doc, "Router")).password, "router-3", "{what}");
        assert_eq!(
            folder_name(doc, &item(doc, "From KeePassXC").folder_id),
            "Work"
        );

        // Both change it at once: Passw0rd merges KeePassXC's change when it saves.
        kx.on("add", &db, creds, &[], &["Concurrent KeePassXC"], &[]);
        let ((), merged) = v
            .modify(|doc| {
                doc.items.push(simple_login("Concurrent Passw0rd", "", ""));
                Ok(())
            })
            .unwrap();
        assert!(merged, "{what}");
        let (_, theirs) = kx.export(&db, creds);
        item(&theirs, "Concurrent KeePassXC");
        item(&theirs, "Concurrent Passw0rd");
        assert_same(&format!("{what}, after a merge"), v.doc().unwrap(), &theirs);
    }
}

#[test]
fn passw0rd_databases_open_in_keepassxc() {
    let Some(kx) = Kx::new("p0") else { return };
    let kf = kx.path("passw0rd.keyx");
    std::fs::write(&kf, &*passw0rd_kdbx::key::generate_key_file().unwrap()).unwrap();
    let default = Settings::new_default().unwrap();
    let argon2d = Kdf::Argon2 {
        variant: Argon2Variant::D,
        salt: random_array::<32>().unwrap().to_vec(),
        memory: 16 << 20,
        iterations: 3,
        parallelism: 2,
        version: 0x13,
        secret: Vec::new(),
        associated: Vec::new(),
    };
    let aes_kdf = Kdf::Aes {
        uuid: kdf::AES_KDBX4,
        seed: random_array().unwrap(),
        rounds: 200_000,
    };
    let cases = [
        (
            "AES-256, Argon2id",
            Creds::password("correct horse"),
            default.clone(),
            "AES 256-bit",
            "Argon2id",
        ),
        (
            "Twofish, Argon2d",
            Creds::both("correct horse", kf.clone()),
            Settings {
                cipher: Cipher::Twofish,
                kdf: argon2d,
                ..default.clone()
            },
            "Twofish 256-bit",
            "Argon2d",
        ),
        (
            "ChaCha20, AES-KDF",
            Creds::key_file(kf.clone()),
            Settings {
                cipher: Cipher::ChaCha20,
                kdf: aes_kdf,
                ..default.clone()
            },
            "ChaCha20 256-bit",
            "AES",
        ),
        (
            "uncompressed",
            Creds::password("pw"),
            Settings {
                compressed: false,
                ..default
            },
            "AES 256-bit",
            "Argon2id",
        ),
    ];
    for (n, (what, creds, settings, cipher, kdf_name)) in cases.into_iter().enumerate() {
        let db = kx.path(&format!("p0-{n}.kdbx"));
        let mut v = KdbxVault::create(&db, "From Passw0rd", creds.key(), None).unwrap();
        v.change_settings(settings).unwrap();
        let folder = Folder {
            id: new_id(),
            name: "Work/Servers".into(),
            revision_date: now_s(),
        };
        let items = passw0rd_items(&folder.id);
        v.modify(|doc| {
            doc.folders.push(folder.clone());
            doc.items.extend(items.clone());
            Ok(())
        })
        .unwrap();

        let info = kx.info(&db, &creds);
        for want in [
            format!("Cipher: {cipher}"),
            format!("KDF: {kdf_name}"),
            "Number of passkeys: 1".into(),
            "Entries with TOTP setup: 1".into(),
        ] {
            assert!(
                info.contains(&want),
                "{what}: db-info lacks {want:?}:\n{info}"
            );
        }
        let (_, theirs) = kx.export(&db, &creds);
        assert_same(what, v.doc().unwrap(), &theirs);
        let example = "Work/Servers/Example";
        assert_eq!(
            kx.attachment(&db, &creds, example, "note.bin"),
            BLOB,
            "{what}"
        );
        assert_eq!(kx.show(&db, &creds, example, "Password"), SECRET, "{what}");
        assert_eq!(kx.show(&db, &creds, MAIL, "UserName"), ALICE_RU, "{what}");
        assert_eq!(
            kx.show(&db, &creds, example, "KPEX_PASSKEY_RELYING_PARTY"),
            "example.com"
        );
        let code = kx.text("show", &db, &creds, &["-t"], &[example]);
        let code = code.trim();
        assert!(
            code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
            "{what}: TOTP {code:?}"
        );

        // KeePassXC saves it: everything Passw0rd wrote reads back the same.
        let before = map::canonical(v.doc().unwrap()).unwrap();
        let before_settings = v.settings().unwrap().clone();
        kx.on(
            "add",
            &db,
            &creds,
            &["-u", "bob"],
            &["Work/Added in KeePassXC"],
            &[],
        );
        let bytes = std::fs::read(&db).unwrap();
        let back = format::read(&bytes, &mut creds.key()).unwrap();
        assert_eq!(back.settings.cipher, before_settings.cipher, "{what}");
        assert_eq!(
            back.settings.compressed, before_settings.compressed,
            "{what}"
        );
        assert_eq!(
            format!("{:?}", back.settings.kdf),
            format!("{:?}", before_settings.kdf),
            "{what}: KeePassXC keeps the KDF"
        );
        let after = map::canonical(&map::to_document(&back.root, &back.binaries).unwrap()).unwrap();
        for i in &before.items {
            let j = after
                .items
                .iter()
                .find(|j| j.id == i.id)
                .unwrap_or_else(|| panic!("{what}: KeePassXC dropped {:?}", i.name));
            let d = item_diff(i, j);
            assert!(
                d.is_empty(),
                "{what}: KeePassXC's save changed {:?}:\n{}",
                i.name,
                d.join("\n")
            );
        }
        assert_eq!(
            folder_name(&after, &item(&after, "Added in KeePassXC").folder_id),
            "Work"
        );
        let p = format::probe(&bytes).unwrap();
        eprintln!(
            "{what}: KeePassXC saved Passw0rd's 4.1 file as KDBX {}.{}",
            p.major, p.minor
        );
        assert!(v.sync().unwrap(), "{what}");
    }
}

#[test]
fn keepassxc_features_survive_passw0rd() {
    let Some(kx) = Kx::new("rich") else { return };
    let rich = Rich::new();
    let creds = Creds::password("pw");
    let db = rich.database(&kx, &creds);
    let bytes = std::fs::read(&db).unwrap();
    let p = format::probe(&bytes).unwrap();
    eprintln!("KeePassXC's XML import wrote KDBX {}.{}", p.major, p.minor);

    let (ours, before) = kx.read_both("KeePassXC's import", &db, &creds);
    assert_eq!(
        kx.attachment(&db, &creds, "Social/Mastodon", "qr.png"),
        BLOB
    );

    // What Passw0rd makes of KeePassXC's fields.
    let social = ours.folders.iter().find(|f| f.name == "Social").unwrap();
    let m = item(&ours, "Mastodon");
    assert_eq!(m.folder_id, social.id);
    let l = login(m);
    assert_eq!(l.password, "toot-2");
    assert_eq!(l.totp, MASTODON_OTP);
    let uris: Vec<&str> = l.uris.iter().map(|u| u.uri.as_str()).collect();
    assert_eq!(
        uris,
        [
            "https://mastodon.example",
            "https://social.example",
            "androidapp://org.joinmastodon.android"
        ]
    );
    assert_eq!(m.notes, "first line\nsecond line \u{fc}");
    let fields: Vec<(&str, &str, i32)> = m
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.as_str(), f.r#type))
        .collect();
    assert!(
        fields.contains(&(
            "Recovery codes",
            "1111 2222",
            CustomFieldType::Hidden as i32
        )),
        "{fields:?}"
    );
    assert!(
        fields.contains(&("Security question", "blue", CustomFieldType::Text as i32)),
        "{fields:?}"
    );
    assert_eq!(m.attachments.len(), 1);
    assert_eq!(m.attachments[0].file_name, "qr.png");
    assert_eq!(m.attachments[0].data, BLOB);
    assert_eq!(
        m.password_history.first().map(|h| h.password.as_str()),
        Some("toot-1")
    );
    let pk = &login(item(&ours, "GitHub")).fido2_credentials;
    assert_eq!(pk.len(), 1);
    assert_eq!(pk[0].rp_id, "github.com");
    assert_eq!(pk[0].user_name, "alice");
    assert_eq!(pk[0].key_value, b64::encode_url_unpadded(&rich.der));
    assert_eq!(pk[0].key_curve, "P-256");
    assert_eq!(pk[0].user_handle, rich.user_handle);
    assert_eq!(
        login(item(&ours, "Legacy TOTP")).totp,
        "otpauth://totp/KeePass?secret=JBSWY3DPEHPK3PXP&period=30&digits=8"
    );
    assert_eq!(
        login(item(&ours, "KeePass TOTP")).totp,
        "otpauth://totp/KeePass?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&algorithm=SHA256"
    );
    let t = item(&ours, "Trashed");
    assert_ne!(t.deleted_date, 0);
    if find_entry(&before, "Trashed")
        .and_then(|e| e.child("PreviousParentGroup"))
        .is_some()
    {
        assert_eq!(t.folder_id, social.id, "a trashed item remembers its group");
    }

    // Passw0rd edits one entry and adds another.
    let info_before = kx.info(&db, &creds);
    let mut v = KdbxVault::open(&db, None).unwrap();
    v.unlock(creds.key()).unwrap();
    v.modify(|doc| {
        edit_password(doc, "Mastodon", "toot-3");
        doc.items.push(simple_login("Added in Passw0rd", "", "p0"));
        Ok(())
    })
    .unwrap();
    let (after, theirs) = kx.export(&db, &creds);
    assert_same("saved by Passw0rd", v.doc().unwrap(), &theirs);
    assert_eq!(
        kx.show(&db, &creds, "Social/Mastodon", "Password"),
        "toot-3"
    );
    assert_eq!(
        kx.attachment(&db, &creds, "Social/Mastodon", "qr.png"),
        BLOB
    );
    kx.text("show", &db, &creds, &["-t"], &["Social/Mastodon"]);
    let info_after = kx.info(&db, &creds);
    for key in [
        "Number of passkeys",
        "Entries with TOTP setup",
        "Number of expired entries",
    ] {
        assert_eq!(
            info_line(&info_before, key),
            info_line(&info_after, key),
            "db-info"
        );
    }

    // KeePassXC's entries are as it wrote them, but for what the edit changed.
    let mut problems = Vec::new();
    for title in [
        "Mastodon",
        "GitHub",
        "Legacy TOTP",
        "KeePass TOTP",
        "Trashed",
    ] {
        let a = find_entry(&before, title).unwrap();
        let b = find_entry(&after, title).unwrap();
        for d in entry_diff(a, b, title == "Mastodon") {
            problems.push(format!("{title}: {d}"));
        }
    }
    let history: Vec<String> = find_entry(&after, "Mastodon")
        .and_then(|e| e.child("History"))
        .map(|h| {
            h.children_named("Entry")
                .map(|e| string_of(e, "Password").unwrap_or_default())
                .collect()
        })
        .unwrap_or_default();
    if history != ["toot-1", "toot-2"] {
        problems.push(format!("Mastodon history: {history:?}"));
    }
    assert_eq!(
        string_of(
            find_entry(&after, "GitHub").unwrap(),
            "KPEX_PASSKEY_CREDENTIAL_ID"
        ),
        Some(rich.credential_id.clone())
    );
    // The database and its groups.
    let meta = |r: &Element| r.child("Meta").cloned().unwrap();
    for name in [
        "DatabaseName",
        "DatabaseDescription",
        "DefaultUserName",
        "Color",
        "MemoryProtection",
        "CustomIcons",
        "RecycleBinEnabled",
        "RecycleBinUUID",
        "HistoryMaxItems",
        "HistoryMaxSize",
        "CustomData",
    ] {
        let (x, y) = (
            meta(&before).child(name).map(canon),
            meta(&after).child(name).map(canon),
        );
        if x != y {
            problems.push(format!("Meta/{name}: {x:?}\n    vs {y:?}"));
        }
    }
    for g in ["Social", "Recycle Bin"] {
        let (x, y) = (
            find_group(&before, g).map(group_settings),
            find_group(&after, g).map(group_settings),
        );
        if x != y {
            problems.push(format!("group {g}: {x:?}\n    vs {y:?}"));
        }
    }
    let deleted = |r: &Element| {
        r.child("Root")
            .and_then(|r| r.child("DeletedObjects"))
            .map(canon)
    };
    if deleted(&before) != deleted(&after) {
        problems.push(format!(
            "DeletedObjects: {:?}\n    vs {:?}",
            deleted(&before),
            deleted(&after)
        ));
    }
    assert!(
        problems.is_empty(),
        "Passw0rd's save changed KeePassXC's data:\n{}",
        problems.join("\n")
    );
}

/// Field references and placeholders resolve to what KeePassXC resolves them to (its `show`
/// prints attributes resolved).
#[test]
fn field_references_resolve_as_in_keepassxc() {
    let Some(kx) = Kx::new("refs") else { return };
    let db = kx.path("refs.kdbx");
    let creds = Creds::password("pw");
    let mut v = KdbxVault::create(&db, "Refs", creds.key(), None).unwrap();

    let mut bank = simple_login("Bank", "", "alice");
    bank.notes = "Branch 12".into();
    if let Some(Data::Login(l)) = &mut bank.data {
        l.password = SECRET.into();
        l.uris = vec![LoginUri {
            uri: "https://user:pw@bank.example:8443/login?x=1#top".into(),
            r#match: 0,
        }];
    }
    bank.fields = vec![
        field("PIN", "1234", CustomFieldType::Hidden),
        field("Greeting", "hello {USERNAME}", CustomFieldType::Text),
    ];
    let hex: String = bank.id.chars().filter(|c| *c != '-').collect();
    let mut refs = simple_login("Refs", "", &format!("{{REF:U@I:{hex}}}"));
    if let Some(Data::Login(l)) = &mut refs.data {
        l.password = format!("{{REF:P@I:{}}}", hex.to_uppercase());
        l.uris = vec![LoginUri {
            uri: "{REF:A@T:Bank}".into(),
            r#match: 0,
        }];
    }
    // Where Passw0rd differs on purpose (KeePass 2's partial matches and `{URL:RMVSCM}`, its
    // `{GROUP}` and `{DB_*}` placeholders), there is nothing of KeePassXC's to compare with.
    let texts = [
        format!("{{REF:N@I:{hex}}}"),
        "{REF:U@T:Bank}".to_owned(),
        "{REF:A@U:alice}".into(),
        "{REF:T@O:1234}".into(),
        "{REF:T@P:{REF:P@T:Bank}}".into(),
        "{REF:P@T:Nobody}".into(),
        "{TITLE}-{USERNAME}-{PASSWORD}".into(),
        "{S:Title} {S:Missing}".into(),
        "{T-CONV:/{USERNAME}/upper/}".into(),
        "{T-CONV:/{PASSWORD}/base64/}".into(),
        "{T-CONV:/{PASSWORD}/hex/}".into(),
        "{T-CONV:/a b&c/uri/}".into(),
        "{T-REPLACE-RX:/{USERNAME}/(a)(l)/$2$1/}".into(),
        "{URL:SCM} {URL:HOST} {URL:PORT} {URL:PATH} {URL:QUERY} {URL:FRAGMENT}".into(),
        "{URL:USERINFO} {URL:USERNAME} {URL:PASSWORD}".into(),
        "{UUID}".into(),
        "\\{USERNAME\\}".into(),
        "{TAB}{ENTER} {x{}y}{TITLE} a{b }{".into(),
    ];
    refs.fields = texts
        .iter()
        .enumerate()
        .map(|(n, t)| field(&format!("F{n:02}"), t, CustomFieldType::Text))
        .collect();
    let (bank_c, refs_c) = (bank.clone(), refs.clone());
    v.modify(|doc| {
        doc.items.extend([bank_c, refs_c]);
        Ok(())
    })
    .unwrap();

    let names: Vec<String> = (0..texts.len()).map(|n| format!("F{n:02}")).collect();
    let mut opts = vec!["-s", "-a", "UserName", "-a", "Password", "-a", "URL"];
    for n in &names {
        opts.extend(["-a", n.as_str()]);
    }
    let out = kx.text("show", &db, &creds, &opts, &["Refs"]);
    let theirs: Vec<&str> = out.lines().collect();

    let doc = v.doc().unwrap();
    let p = passw0rd_kdbx::placeholders::Placeholders::new(doc);
    let refs = item(doc, "Refs");
    let l = login(refs);
    let mut ours = vec![
        p.resolve(refs, &l.username),
        p.resolve(refs, &l.password),
        p.resolve(refs, &l.uris[0].uri),
    ];
    ours.extend(texts.iter().map(|t| p.resolve(refs, t)));
    assert_eq!(theirs.len(), ours.len(), "{out}");
    let labels = ["UserName", "Password", "URL"]
        .into_iter()
        .map(str::to_owned)
        .chain(texts.iter().cloned());
    for ((label, ours), theirs) in labels.zip(&ours).zip(&theirs) {
        assert_eq!(ours.as_str(), *theirs, "{label}");
    }
    assert_eq!(ours[1].as_str(), SECRET);
}

/// A folder deleted in Passw0rd is, for KeePassXC, the group in its recycle bin with its
/// subgroups and entries; emptying the bin there leaves Passw0rd an empty trash.
#[test]
fn deleted_folders_are_groups_in_keepassxcs_recycle_bin() {
    let Some(kx) = Kx::new("bin") else { return };
    let db = kx.path("bin.kdbx");
    let creds = Creds::password("pw");
    let mut v = KdbxVault::create(&db, "Bin", creds.key(), None).unwrap();
    let work = Folder {
        id: new_id(),
        name: "Work".into(),
        revision_date: now_s(),
    };
    let servers = Folder {
        id: new_id(),
        name: "Work/Servers".into(),
        revision_date: now_s(),
    };
    let items = [
        simple_login("Laptop", &work.id, "me"),
        simple_login("Web", &servers.id, "root"),
        simple_login("Kept", "", "you"),
    ];
    v.modify(|doc| {
        doc.folders.extend([work.clone(), servers.clone()]);
        doc.items.extend(items.clone());
        Ok(())
    })
    .unwrap();
    v.modify(|doc| map::delete_group(doc, &work.id, now_s()))
        .unwrap();

    let ls = |group: &str| {
        let out = kx.text("ls", &db, &creds, &[], &[group]);
        out.lines().map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(ls("Recycle Bin/Work"), ["Laptop", "Servers/"]);
    assert_eq!(ls("Recycle Bin/Work/Servers"), ["Web"]);
    let top = ls("/");
    assert!(
        top.contains(&"Kept".to_owned()) && !top.contains(&"Work/".to_owned()),
        "{top:?}"
    );
    let (ours, _) = kx.read_both("after deleting a folder", &db, &creds);
    assert_eq!(ours.items.iter().filter(|i| i.deleted_date != 0).count(), 2);
    assert!(ours.folders.is_empty());

    // KeePassXC deletes the bin's group for good (rm on a recycled group); Passw0rd picks it up.
    kx.on("rmdir", &db, &creds, &[], &["Recycle Bin/Work"], &[]);
    assert!(v.sync().unwrap());
    let doc = v.doc().unwrap();
    assert_eq!(doc.items.len(), 1);
    assert_eq!(doc.items[0].name, "Kept");
}

/// The decryption time Passw0rd benchmarks for is KeePassXC's own setting (its slider shows it),
/// and KeePassXC opens the benchmarked file.
#[test]
fn decryption_time_is_keepassxcs_setting() {
    let Some(kx) = Kx::new("time") else { return };
    let db = kx.path("time.kdbx");
    let creds = Creds::password("pw");
    let mut settings = Settings::new_default().unwrap();
    settings.kdf = Kdf::new_default().unwrap().benchmarked(300).unwrap();
    let mut v =
        KdbxVault::create_with(&db, "Time", creds.key(), None, settings, Some(300)).unwrap();
    let (root, _) = kx.export(&db, &creds);
    let preference = |root: &Element| {
        root.child("Meta")
            .and_then(|m| m.child("CustomData"))
            .and_then(|cd| {
                cd.children_named("Item")
                    .find(|i| i.child_text("Key") == "KPXC_DECRYPTION_TIME_PREFERENCE")
                    .map(|i| i.child_text("Value"))
            })
    };
    assert_eq!(preference(&root).as_deref(), Some("300"));
    assert!(kx.info(&db, &creds).contains("KDF: Argon2id"));

    // Set by hand in Passw0rd: KeePassXC no longer finds a decryption time.
    let mut s = v.settings().unwrap().clone();
    s.cipher = Cipher::Twofish;
    v.set_encryption(s, None).unwrap();
    let (root, _) = kx.export(&db, &creds);
    assert_eq!(preference(&root), None);
    assert!(kx.info(&db, &creds).contains("Cipher: Twofish"));
}

#[test]
fn keys_changed_on_either_side() {
    let Some(kx) = Kx::new("rekey") else { return };
    let db = kx.path("rekey.kdbx");
    let first = Creds::password("first password");
    let mut v = KdbxVault::create(&db, "Rekey", first.key(), None).unwrap();
    v.modify(|doc| {
        doc.items.push(simple_login("Kept", "", "u"));
        Ok(())
    })
    .unwrap();

    // KeePassXC sets another password and a key file it makes.
    let kx_key = kx.path("kx.keyx");
    kx.on(
        "db-edit",
        &db,
        &first,
        &["-p", "--set-key-file", s(&kx_key)],
        &[],
        &["second password", "second password"],
    );
    let second = Creds::both("second password", kx_key.clone());
    assert!(
        matches!(v.sync().unwrap_err(), VaultError::Conflict),
        "the open session's key no longer fits"
    );
    let mut fresh = KdbxVault::open(&db, None).unwrap();
    assert!(matches!(
        fresh.unlock(first.key()).unwrap_err(),
        VaultError::Authentication
    ));
    fresh.unlock(second.key()).unwrap();
    assert_eq!(login(item(fresh.doc().unwrap(), "Kept")).username, "u");

    // KeePassXC drops the password: the key file alone opens it in Passw0rd.
    kx.on("db-edit", &db, &second, &["--unset-password"], &[], &[]);
    let mut kf_only = KdbxVault::open(&db, None).unwrap();
    kf_only.unlock(Creds::key_file(kx_key).key()).unwrap();

    // Passw0rd changes the key: KeePassXC opens it with each new one.
    let p0_key = kx.path("p0.keyx");
    std::fs::write(&p0_key, &*passw0rd_kdbx::key::generate_key_file().unwrap()).unwrap();
    let p0_key_bytes = std::fs::read(&p0_key).unwrap();
    kf_only
        .change_credentials(
            Some(b"third password"),
            KeyFileChange::Set(&p0_key_bytes),
            HardwareChange::Keep,
        )
        .unwrap();
    let third = Creds::both("third password", p0_key.clone());
    assert_eq!(kx.show(&db, &third, "Kept", "UserName"), "u");
    kf_only
        .change_credentials(Some(b""), KeyFileChange::Keep, HardwareChange::Keep)
        .unwrap();
    assert_eq!(
        kx.show(&db, &Creds::key_file(p0_key), "Kept", "UserName"),
        "u"
    );
    kf_only
        .change_credentials(
            Some(SECRET.as_bytes()),
            KeyFileChange::Remove,
            HardwareChange::Keep,
        )
        .unwrap();
    assert_eq!(
        kx.show(&db, &Creds::password(SECRET), "Kept", "UserName"),
        "u"
    );
}

#[test]
fn keepassxc_exports_import() {
    let Some(kx) = Kx::new("export") else { return };
    let rich = Rich::new();
    let creds = Creds::password("pw");
    let db = rich.database(&kx, &creds);

    let xml = kx.on("export", &db, &creds, &["-f", "xml"], &[], &[]);
    assert_eq!(passw0rd_interchange::detect(&xml), Some(Format::KeePassXml));
    let from_xml = passw0rd_interchange::import(Format::KeePassXml, &xml, None).unwrap();
    let from_kdbx = keepass::import_kdbx(&std::fs::read(&db).unwrap(), &mut creds.key()).unwrap();
    let mut names: Vec<&str> = from_xml.items.iter().map(|i| i.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["GitHub", "KeePass TOTP", "Legacy TOTP", "Mastodon"]);
    for want in ["recycle bin", "1 item has attachments"] {
        assert!(
            from_xml.warnings.iter().any(|w| w.contains(want)),
            "{want}: {:?}",
            from_xml.warnings
        );
    }
    // The KDBX import has the attachment the XML export left out; otherwise they agree.
    assert_eq!(from_xml.folders, from_kdbx.folders);
    let mastodon = from_kdbx
        .items
        .iter()
        .find(|i| i.name == "Mastodon")
        .unwrap();
    assert_eq!(mastodon.attachments.len(), 1);
    assert_eq!(mastodon.attachments[0].data, BLOB);
    for i in &from_xml.items {
        let mut j = from_kdbx
            .items
            .iter()
            .find(|j| j.name == i.name)
            .unwrap()
            .clone();
        j.attachments.clear();
        let d = item_diff(i, &j);
        assert!(
            d.is_empty(),
            "{}: XML vs KDBX import:\n{}",
            i.name,
            d.join("\n")
        );
    }

    let csv = kx.on("export", &db, &creds, &["-f", "csv"], &[], &[]);
    let header = String::from_utf8_lossy(&csv)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(
        passw0rd_interchange::detect(&csv),
        Some(Format::KeePassXcCsv),
        "CSV header: {header}"
    );
    let from_csv = passw0rd_interchange::import(Format::KeePassXcCsv, &csv, None).unwrap();
    let mut csv_names: Vec<&str> = from_csv.items.iter().map(|i| i.name.as_str()).collect();
    csv_names.sort_unstable();
    assert_eq!(
        csv_names,
        ["GitHub", "KeePass TOTP", "Legacy TOTP", "Mastodon"],
        "CSV header: {header}"
    );
    let m = from_csv
        .items
        .iter()
        .find(|i| i.name == "Mastodon")
        .unwrap();
    let l = login(m);
    assert_eq!(
        (l.username.as_str(), l.password.as_str()),
        ("alice", "toot-2")
    );
    assert_eq!(l.uris[0].uri, "https://mastodon.example");
    assert!(l.totp.contains("JBSWY3DPEHPK3PXP"), "{:?}", l.totp);
    // KeePassXC writes the CSV with Windows line ends there, notes included.
    assert_eq!(
        m.notes.replace("\r\n", "\n"),
        "first line\nsecond line \u{fc}"
    );
    let social = from_csv.folders.iter().find(|f| f.id == m.folder_id);
    assert_eq!(social.map(|f| f.name.as_str()), Some("Social"));

    // Passw0rd's KDBX export of the import (with ids, as a vault gives them) opens in KeePassXC
    // with the same entries, attachment and passkey included.
    let mut folders = from_kdbx.folders.clone();
    let mut items = from_kdbx.items.clone();
    for f in &mut folders {
        let id = new_id();
        for i in items.iter_mut().filter(|i| i.folder_id == f.id) {
            i.folder_id.clone_from(&id);
        }
        f.id = id;
    }
    for i in &mut items {
        i.id = new_id();
    }
    let out = kx.path("exported.kdbx");
    let export_creds = Creds::password("exported");
    let bytes =
        keepass::export_kdbx("Exported", &folders, &items, &mut export_creds.key()).unwrap();
    std::fs::write(&out, bytes).unwrap();
    let (_, theirs) = kx.export(&out, &export_creds);
    let mut exported: Vec<&str> = theirs.items.iter().map(|i| i.name.as_str()).collect();
    exported.sort_unstable();
    assert_eq!(exported, names);
    let info = kx.info(&out, &export_creds);
    assert!(info.contains("Number of passkeys: 1"), "{info}");
    assert_eq!(
        login(item(&theirs, "Mastodon")).totp,
        MASTODON_OTP,
        "TOTP survives the round trip"
    );
    assert_eq!(
        kx.attachment(&out, &export_creds, "Social/Mastodon", "qr.png"),
        BLOB
    );
    assert_eq!(
        kx.show(&out, &export_creds, "GitHub", "KPEX_PASSKEY_CREDENTIAL_ID"),
        rich.credential_id
    );
}
