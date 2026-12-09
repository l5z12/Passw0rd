//! Passw0rd's SSH agent: serves `\\.\pipe\openssh-ssh-agent` with the SSH keys of unlocked
//! vaults. Every signature needs the user's approval (an event to the shell, answered with
//! `AnswerSshRequest`), optionally remembered for a while per key and program. With Windows Hello
//! set up, approving also needs Hello: another program running as the user can press Allow, but
//! it can't pass Hello. The Hello prompt names the program and the key.
//!
//! Keys come from SSH key items and, in KeePass databases, from entries set up for KeeAgent /
//! KeePassXC's SSH agent ("allow use of this key"; the key an attachment or a file, opened with
//! the entry's password). Their "confirm each use" means an approval is never remembered.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use passw0rd_crypto::Zeroizing;
use passw0rd_kdbx::keeagent::{self, KeySource};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    AnswerSshRequestRequest, Event, GenerateSshKeyRequest, GeneratedSshKey, SshAgentStatus,
    SshRequestEvent, event,
};
use passw0rd_ssh::agent::{self, Connection, Destination, Keys};
use passw0rd_win::pipe::{self, Client, PipeError, PipeServer};

use crate::bw;
use crate::core::State;
use crate::dispatch::{Failure, invalid};
use crate::local::LocalFile;

const PIPE_NAME: &str = "openssh-ssh-agent";
/// How long the user has to answer the approval window.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the Windows Hello prompt may take once the user chose Allow.
const HELLO_TIMEOUT: Duration = Duration::from_secs(120);

/// What the shell's answer tells the waiting agent thread.
enum Reply {
    /// The user chose Allow and Windows Hello is asking; keep waiting.
    Confirming,
    /// Approved (and for how many minutes to remember it), or not.
    Final(bool, u32),
}

/// A request waiting for the user.
struct Pending {
    reply: mpsc::Sender<Reply>,
    /// What the Windows Hello prompt says.
    hello_message: String,
}

/// (key blob, client image, server host key or empty): what "Allow for 15 minutes" covers.
type Remembered = (Vec<u8>, String, Vec<u8>);

struct Shared {
    state: Weak<State>,
    pending: Mutex<HashMap<String, Pending>>,
    /// Approvals the user said to remember, until when.
    approved: Mutex<HashMap<Remembered, Instant>>,
}

/// The program's file name, or its process id when its path is unknown.
fn program_name(client: &Client) -> String {
    std::path::Path::new(&client.image).file_name().map_or_else(
        || format!("Process {}", client.pid),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Waits for the shell's answer: [`APPROVAL_TIMEOUT`] for the click, then [`HELLO_TIMEOUT`] once
/// Windows Hello is asking. Returns whether the request was approved, and for how many minutes.
fn wait_for_answer(rx: &mpsc::Receiver<Reply>) -> Option<u32> {
    let mut timeout = APPROVAL_TIMEOUT;
    loop {
        match rx.recv_timeout(timeout) {
            Ok(Reply::Confirming) => timeout = HELLO_TIMEOUT,
            Ok(Reply::Final(true, minutes)) => return Some(minutes),
            Ok(Reply::Final(false, _)) | Err(_) => return None,
        }
    }
}

struct Agent {
    _server: PipeServer,
    shared: Arc<Shared>,
}

static AGENT: Mutex<Option<Agent>> = Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// An SSH key of an unlocked vault.
struct VaultKey {
    key: Arc<passw0rd_ssh::Key>,
    vault_name: String,
    /// KeeAgent's "confirm each use": an approval is never remembered.
    always_ask: bool,
}

/// A KeePass entry set up for KeeAgent / KeePassXC's SSH agent: where its key is.
struct KeeAgentEntry {
    vault_id: String,
    vault_name: String,
    item_id: String,
    text: Result<Zeroizing<String>, PathBuf>,
    passphrase: Zeroizing<String>,
    comment: String,
    confirm: bool,
}

/// KeeAgent keys opened so far, by (vault, item), with a digest of what they were opened from:
/// a passphrase-protected key costs a bcrypt KDF run to open. Dropped when the vault locks.
type OpenedKeys = HashMap<(String, String), ([u8; 32], Arc<passw0rd_ssh::Key>)>;
static KEEAGENT_KEYS: LazyLock<Mutex<OpenedKeys>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Forgets the opened KeeAgent keys of vaults that locked or closed.
pub(crate) fn forget_keys(vault_ids: &[String]) {
    lock(&KEEAGENT_KEYS).retain(|(v, _), _| !vault_ids.contains(v));
}

/// The KeeAgent entries of an unlocked KeePass database that allow the agent to use their key.
fn keeagent_entries(vault_id: &str, vault_name: &str, f: &LocalFile) -> Vec<KeeAgentEntry> {
    let Ok(doc) = f.doc() else {
        return Vec::new();
    };
    let Some(p) = f.placeholders() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in doc.items.iter().filter(|i| i.deleted_date == 0) {
        let Some(s) = keeagent::settings(item).filter(|s| s.allowed) else {
            continue;
        };
        let Some(source) = &s.key else {
            continue;
        };
        let text = match source {
            KeySource::Attachment(_) => match keeagent::private_key(item, source, f.path()) {
                Ok((text, _)) => Ok(text),
                Err(_) => continue,
            },
            KeySource::File(typed) => Err(keeagent::key_path(typed, f.path())),
        };
        let file = match source {
            KeySource::Attachment(n) => n.clone(),
            KeySource::File(typed) => keeagent::key_path(typed, f.path())
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        };
        let user = p.resolve(item, keeagent::entry_string(item, "UserName"));
        out.push(KeeAgentEntry {
            vault_id: vault_id.to_owned(),
            vault_name: vault_name.to_owned(),
            item_id: item.id.clone(),
            text,
            passphrase: p.resolve(item, keeagent::entry_string(item, "Password")),
            // KeePassXC's name for a key without a comment of its own.
            comment: if user.is_empty() {
                item.name.clone()
            } else {
                format!("{}@{file}", user.as_str())
            },
            confirm: s.confirm,
        });
    }
    out
}

/// Opens KeeAgent keys (reusing ones already open from the same text and passphrase).
fn keeagent_keys(entries: Vec<KeeAgentEntry>, out: &mut Vec<VaultKey>) {
    let mut seen = std::collections::HashSet::new();
    for e in entries {
        // Key files are read here, outside the vault registry's lock.
        let text = match e.text {
            Ok(text) => text,
            Err(path) => match keeagent::read_key_file(&path) {
                Ok(text) => text,
                Err(_) => continue,
            },
        };
        let mut input = Zeroizing::new(Vec::new());
        for part in [
            text.as_bytes(),
            e.passphrase.as_bytes(),
            e.comment.as_bytes(),
        ] {
            input.extend_from_slice(&(part.len() as u64).to_le_bytes());
            input.extend_from_slice(part);
        }
        let digest = passw0rd_crypto::sha256(&input);
        let id = (e.vault_id, e.item_id);
        seen.insert(id.clone());
        let cached = lock(&KEEAGENT_KEYS)
            .get(&id)
            .filter(|(d, _)| *d == digest)
            .map(|(_, k)| Arc::clone(k));
        let key = match cached {
            Some(k) => k,
            None => {
                let passphrase = Some(e.passphrase.as_str()).filter(|p| !p.is_empty());
                let Ok(k) = passw0rd_ssh::load_file(&text, passphrase, &e.comment) else {
                    continue;
                };
                let k = Arc::new(k);
                lock(&KEEAGENT_KEYS).insert(id, (digest, Arc::clone(&k)));
                k
            }
        };
        out.push(VaultKey {
            key,
            vault_name: e.vault_name,
            always_ask: e.confirm,
        });
    }
    // Keys of entries that changed, went away, or whose vault locked.
    lock(&KEEAGENT_KEYS).retain(|id, _| seen.contains(id));
}

fn vault_keys(state: &State) -> Vec<VaultKey> {
    let mut sources = Vec::new();
    let mut keeagent = Vec::new();
    {
        let v = state.vaults();
        for id in v.ids() {
            let name = v.info(&id).map(|i| i.name).unwrap_or_default();
            if let Some(account) = v.account(&id) {
                sources.push((name, None, Some(account)));
            } else if let Ok(f) = v.get(&id)
                && let Ok(doc) = f.doc()
            {
                keeagent.extend(keeagent_entries(&id, &name, f));
                sources.push((name, Some(doc.items.clone()), None));
            }
        }
    }
    let mut out = Vec::new();
    keeagent_keys(keeagent, &mut out);
    for (vault_name, items, account) in sources {
        let items = match (items, account) {
            (Some(items), _) => items,
            (None, Some(a)) => bw::with_doc(&a, |d| Ok(d.items.clone())).unwrap_or_default(),
            _ => continue,
        };
        for item in items.iter().filter(|i| i.deleted_date == 0) {
            if let Some(Data::SshKey(k)) = &item.data
                && !k.private_key.is_empty()
                && let Ok(key) = passw0rd_ssh::load(&k.private_key, &item.name)
            {
                out.push(VaultKey {
                    key: Arc::new(key),
                    vault_name: vault_name.clone(),
                    always_ask: false,
                });
            }
        }
    }
    out
}

/// One client connection: the program, and what it bound its SSH session to.
struct Session {
    shared: Arc<Shared>,
    client: Client,
}

/// The `known_hosts` files OpenSSH reads on Windows: the user's, then the machine's.
fn known_hosts_files() -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let ssh = std::path::Path::new(&home).join(".ssh");
        files.push(ssh.join("known_hosts"));
        files.push(ssh.join("known_hosts2"));
    }
    if let Some(data) = std::env::var_os("ProgramData") {
        files.push(
            std::path::Path::new(&data)
                .join("ssh")
                .join("ssh_known_hosts"),
        );
    }
    files
}

/// The host names `known_hosts` lists for `host_key` (hashed names can't be read back; markers
/// such as `@cert-authority` don't name hosts).
fn known_host_names(text: &str, host_key: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(hosts), Some(_kind), Some(key)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if passw0rd_crypto::b64::decode(key).is_none_or(|k| k.as_slice() != host_key) {
            continue;
        }
        for host in hosts.split(',').filter(|h| !h.starts_with('|')) {
            // "[host]:port" for servers on another port.
            let host = host
                .strip_prefix('[')
                .map_or_else(|| host.to_owned(), |rest| rest.replacen("]:", ":", 1));
            if !names.contains(&host) {
                names.push(host);
            }
        }
    }
    names
}

/// How the user knows the server: its names in `known_hosts`, or its key's fingerprint.
fn server_name(host_key: &[u8]) -> String {
    let mut names = Vec::new();
    for file in known_hosts_files() {
        if let Ok(text) = std::fs::read_to_string(file) {
            for n in known_host_names(&text, host_key) {
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
    }
    if names.is_empty() {
        let fingerprint = passw0rd_crypto::b64::encode(&passw0rd_crypto::sha256(host_key));
        format!(
            "an unknown server (SHA256:{})",
            fingerprint.trim_end_matches('=')
        )
    } else {
        names.truncate(3);
        names.join(", ")
    }
}

impl Keys for Session {
    fn identities(&self) -> Vec<(Vec<u8>, String)> {
        let Some(state) = self.shared.state.upgrade() else {
            return Vec::new();
        };
        vault_keys(&state)
            .into_iter()
            .map(|k| (k.key.public_blob.clone(), k.key.comment.clone()))
            .collect()
    }

    fn sign(
        &self,
        blob: &[u8],
        data: &[u8],
        flags: u32,
        destination: Option<&Destination>,
    ) -> Option<Vec<u8>> {
        let state = self.shared.state.upgrade()?;
        let key = vault_keys(&state)
            .into_iter()
            .find(|k| k.key.public_blob == blob)?;
        // "Allow for 15 minutes" holds for this key, program and server only.
        let remembered = (
            blob.to_vec(),
            self.client.image.clone(),
            destination.map(|d| d.host_key.clone()).unwrap_or_default(),
        );
        let still_approved = !key.always_ask
            && lock(&self.shared.approved)
                .get(&remembered)
                .is_some_and(|until| *until > Instant::now());
        if !still_approved {
            let id = passw0rd_crypto::uuid_v4().ok()?;
            let (tx, rx) = mpsc::channel();
            let program = program_name(&self.client);
            let server = destination.map(|d| server_name(&d.host_key));
            let through = destination
                .and_then(|d| d.forwarded_through.as_deref())
                .map(server_name);
            let place = match (&server, destination, &through) {
                (Some(server), Some(d), Some(through)) => {
                    format!(" to {server} as {}, through {through},", d.user)
                }
                (Some(server), Some(d), None) => format!(" to {server} as {}", d.user),
                _ => String::new(),
            };
            lock(&self.shared.pending).insert(
                id.clone(),
                Pending {
                    reply: tx,
                    hello_message: format!(
                        "Let {program} sign in{place} with the SSH key \u{201c}{}\u{201d} from {}?",
                        key.key.comment, key.vault_name
                    ),
                },
            );
            state.emit(&Event {
                event: Some(event::Event::SshRequest(SshRequestEvent {
                    request_id: id.clone(),
                    key_name: key.key.comment.clone(),
                    vault_name: key.vault_name.clone(),
                    fingerprint: key.key.fingerprint.clone(),
                    client: self.client.image.clone(),
                    client_pid: self.client.pid,
                    windows_hello: state.hello_required(),
                    server: server.unwrap_or_default(),
                    user: destination.map(|d| d.user.clone()).unwrap_or_default(),
                    forwarded_through: through.unwrap_or_default(),
                    always_ask: key.always_ask,
                })),
            });
            let answer = wait_for_answer(&rx);
            // Still listed: never answered (answering takes it out first).
            if lock(&self.shared.pending).remove(&id).is_some() {
                state.emit_prompt_expired(&id);
            }
            let minutes = answer?;
            if minutes > 0 && !key.always_ask {
                lock(&self.shared.approved).insert(
                    remembered,
                    Instant::now() + Duration::from_secs(u64::from(minutes.min(24 * 60)) * 60),
                );
            }
        }
        key.key.sign(data, flags).ok()
    }
}

fn status(state: &State) -> R {
    let running = lock(&AGENT).is_some();
    R::SshAgentStatus(SshAgentStatus {
        running,
        error: if running {
            String::new()
        } else {
            lock(&LAST_ERROR).clone()
        },
        keys: u32::try_from(vault_keys(state).len()).unwrap_or(u32::MAX),
    })
}

pub(crate) fn set(state: &Arc<State>, enable: bool) -> Result<R, Failure> {
    let mut agent = lock(&AGENT);
    if !enable {
        *agent = None;
        lock(&LAST_ERROR).clear();
        drop(agent);
        return Ok(status(state));
    }
    if agent.is_none() {
        let shared = Arc::new(Shared {
            state: Arc::downgrade(state),
            pending: Mutex::new(HashMap::new()),
            approved: Mutex::new(HashMap::new()),
        });
        let factory_shared = Arc::clone(&shared);
        // A session per connection: it remembers which server the client bound its session to.
        let factory: pipe::SessionFactory = Arc::new(move |client: &Client| {
            let session = Session {
                shared: Arc::clone(&factory_shared),
                client: client.clone(),
            };
            let mut connection = Connection::default();
            Some(Box::new(move |body: &[u8]| connection.handle(body, &session)) as pipe::Session)
        });
        match pipe::serve_sessions(PIPE_NAME, agent::MAX_MESSAGE, factory) {
            Ok(server) => {
                *agent = Some(Agent {
                    _server: server,
                    shared,
                });
                lock(&LAST_ERROR).clear();
            }
            Err(PipeError::InUse) => {
                *lock(&LAST_ERROR) = "Windows' OpenSSH Authentication Agent service is using the agent pipe. Stop the service (Services › OpenSSH Authentication Agent) to use Passw0rd's agent.".into();
            }
            Err(e) => *lock(&LAST_ERROR) = e.to_string(),
        }
    }
    drop(agent);
    Ok(status(state))
}

pub(crate) fn get_status(state: &State) -> R {
    status(state)
}

/// Answers a request. Approving with Windows Hello set up blocks until the user has confirmed the
/// Hello prompt; if they cancel it or it fails, the request is denied and the error returned.
pub(crate) fn answer(state: &State, r: &AnswerSshRequestRequest) -> Result<R, Failure> {
    let shared = lock(&AGENT)
        .as_ref()
        .map(|a| Arc::clone(&a.shared))
        .ok_or_else(|| invalid("the SSH agent is not running"))?;
    // Taken out of the map, so the request is answered once, by whoever clicked first.
    let Some(pending) = lock(&shared.pending).remove(&r.request_id) else {
        // It timed out or was answered already.
        return Ok(R::Ok(passw0rd_proto::v1::Ok {}));
    };
    let approved = if r.approve {
        if pending.reply.send(Reply::Confirming).is_err() {
            // The request timed out meanwhile; don't ask Hello for nothing.
            return Ok(R::Ok(passw0rd_proto::v1::Ok {}));
        }
        let confirmed = state.confirm_with_hello(r.hwnd, &pending.hello_message);
        if let Err(e) = confirmed {
            let _ = pending.reply.send(Reply::Final(false, 0));
            return Err(e);
        }
        true
    } else {
        false
    };
    let _ = pending
        .reply
        .send(Reply::Final(approved, r.remember_minutes));
    Ok(R::Ok(passw0rd_proto::v1::Ok {}))
}

pub(crate) fn generate(r: &GenerateSshKeyRequest) -> Result<R, Failure> {
    let g = passw0rd_ssh::generate_ed25519(r.comment.trim()).map_err(|e| invalid(e.to_string()))?;
    Ok(R::GeneratedSshKey(GeneratedSshKey {
        private_key: g.private_openssh.to_string(),
        public_key: g.public_openssh,
        fingerprint: g.fingerprint,
    }))
}

/// Fills an SSH key item's public key and fingerprint from its private key.
pub(crate) fn complete_item(item: &mut passw0rd_proto::v1::Item) {
    if let Some(Data::SshKey(k)) = &mut item.data
        && !k.private_key.is_empty()
        && (k.public_key.is_empty() || k.fingerprint.is_empty())
        && let Ok((public, fingerprint)) = passw0rd_ssh::describe(&k.private_key)
    {
        k.public_key = public;
        k.fingerprint = fingerprint;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Reply, wait_for_answer};
    use std::sync::mpsc;

    #[test]
    fn servers_are_named_from_known_hosts() {
        let key = [0x00, 0x00, 0x00, 0x0b, b's', b's', b'h', b'-', b'e', b'd'];
        let b64 = passw0rd_crypto::b64::encode(&key);
        let text = format!(
            "# comment\n\
             github.com,140.82.121.4 ssh-ed25519 {b64}\n\
             [git.example.org]:2222 ssh-ed25519 {b64}\n\
             |1|c2FsdA==|aGFzaA== ssh-ed25519 {b64}\n\
             @cert-authority *.example.org ssh-ed25519 {b64}\n\
             other.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\n"
        );
        assert_eq!(
            super::known_host_names(&text, &key),
            ["github.com", "140.82.121.4", "git.example.org:2222"]
        );
        assert!(super::known_host_names(&text, b"other").is_empty());
    }

    #[test]
    fn hello_confirmation_keeps_the_request_waiting() {
        let (tx, rx) = mpsc::channel();
        tx.send(Reply::Confirming).unwrap();
        tx.send(Reply::Final(true, 15)).unwrap();
        assert_eq!(wait_for_answer(&rx), Some(15));

        // Cancelling Hello (or denying) refuses the signature.
        tx.send(Reply::Confirming).unwrap();
        tx.send(Reply::Final(false, 0)).unwrap();
        assert_eq!(wait_for_answer(&rx), None);

        // So does a shell that goes away without answering.
        tx.send(Reply::Confirming).unwrap();
        drop(tx);
        assert_eq!(wait_for_answer(&rx), None);
    }

    /// KeeAgent entries of a KeePass database: an attachment key and a file key, each opened
    /// with the entry's password, opened once, and forgotten when the vault locks.
    #[test]
    fn keeagent_entries_offer_their_keys() {
        use passw0rd_proto::v1::item::Data;
        use passw0rd_proto::v1::{Attachment, Item, Login};

        let dir = std::env::temp_dir().join(format!(
            "passw0rd-keeagent-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        std::fs::write(
            dir.join("keys").join("id_rsa"),
            include_str!("../../passw0rd-ssh/tests/pem_rsa_aes128_key"),
        )
        .unwrap();
        let settings = |location: &str, confirm: bool| -> Attachment {
            let xml = format!(
                "<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey>\
                 <UseConfirmConstraintWhenAdding>{confirm}</UseConfirmConstraintWhenAdding>\
                 <Location>{location}</Location></EntrySettings>"
            );
            Attachment {
                id: String::new(),
                file_name: passw0rd_kdbx::keeagent::SETTINGS.into(),
                size: xml.len() as u64,
                data: xml.into_bytes(),
            }
        };
        let entry = |name: &str, attachments: Vec<Attachment>| Item {
            id: passw0rd_crypto::uuid_v4().unwrap(),
            name: name.into(),
            data: Some(Data::Login(Login {
                username: "deploy".into(),
                password: "keepass".into(),
                ..Login::default()
            })),
            attachments,
            ..Item::default()
        };
        let key = include_str!("../../passw0rd-ssh/tests/ed25519_passphrase_key");
        let items = vec![
            entry(
                "Laptop",
                vec![
                    settings(
                        "<SelectedType>attachment</SelectedType><AttachmentName>id_ed25519</AttachmentName>",
                        true,
                    ),
                    Attachment {
                        id: String::new(),
                        file_name: "id_ed25519".into(),
                        size: key.len() as u64,
                        data: key.as_bytes().to_vec(),
                    },
                ],
            ),
            entry(
                "Server",
                vec![settings(
                    "<SelectedType>file</SelectedType><FileName>keys\\id_rsa</FileName>",
                    false,
                )],
            ),
            // Not allowed: not offered.
            entry("Off", Vec::new()),
        ];
        let path = dir.join("agent.kdbx");
        let composite = passw0rd_kdbx::key::CompositeKey::new(Some(b"pw"), None).unwrap();
        let mut v = passw0rd_kdbx::KdbxVault::create(&path, "Agent", composite, None).unwrap();
        v.modify(|doc| {
            doc.items.extend(items.clone());
            Ok(())
        })
        .unwrap();
        let file = super::LocalFile::Kdbx(v);
        let vault = format!("vault-{}", passw0rd_crypto::uuid_v4().unwrap());

        let open = || {
            let mut out = Vec::new();
            super::keeagent_keys(super::keeagent_entries(&vault, "Agent", &file), &mut out);
            out
        };
        let mut keys = open();
        keys.sort_by(|a, b| a.key.comment.cmp(&b.key.comment));
        let names: Vec<(&str, bool)> = keys
            .iter()
            .map(|k| (k.key.comment.as_str(), k.always_ask))
            .collect();
        // The OpenSSH key's own comment; the PEM key gets KeePassXC's "user@file".
        assert_eq!(names, [("alice@laptop", true), ("deploy@id_rsa", false)]);
        assert_eq!(
            keys[1].key.public_openssh.split(' ').nth(1),
            include_str!("../../passw0rd-ssh/tests/pem_rsa_key.pub")
                .split_whitespace()
                .nth(1)
        );
        // Opened once: the next request reuses them.
        let again = open();
        assert!(
            again
                .iter()
                .any(|k| std::sync::Arc::ptr_eq(&k.key, &keys[0].key))
        );
        super::forget_keys(std::slice::from_ref(&vault));
        assert!(
            !super::lock(&super::KEEAGENT_KEYS)
                .keys()
                .any(|(v, _)| *v == vault)
        );
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
