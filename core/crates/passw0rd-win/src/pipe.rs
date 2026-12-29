//! A named-pipe server for length-prefixed messages (the ssh-agent protocol: a 32-bit
//! big-endian length, then the message).
//!
//! * The pipe's DACL grants access only to the current user; remote clients are rejected.
//! * The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a pipe someone else
//!   already serves (Windows' own OpenSSH agent service) is reported instead of shared.
//! * Every client gets its own thread; the handler sees the client's process id and image path
//!   (shown when asking the user to approve). [`serve_sessions`] gives each connection its own
//!   state (the browser channel's keys).
//! * [`PipeClient`] is the other end (the browser's native-messaging host); it reports which
//!   program serves the pipe.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PipeError {
    #[error("another program is already serving this pipe")]
    InUse,
    #[error("the pipe could not be created: error {0}")]
    Os(u32),
}

/// Who is on the other end of a connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Client {
    pub pid: u32,
    /// Full path of the client's executable ("" if Windows did not say).
    pub image: String,
}

/// Answers one message (without its length prefix) with a reply.
pub type Handler = Arc<dyn Fn(&Client, &[u8]) -> Vec<u8> + Send + Sync>;

/// One connection's handler (keeps state between its messages).
pub type Session = Box<dyn FnMut(&[u8]) -> Vec<u8> + Send>;

/// Starts a session for a new client, or refuses it (`None` disconnects).
pub type SessionFactory = Arc<dyn Fn(&Client) -> Option<Session> + Send + Sync>;

/// A per-user pipe name, `prefix-<user SID>` (pipe names are shared by every session on the
/// machine).
#[cfg(windows)]
#[must_use]
pub fn user_pipe_name(prefix: &str) -> Option<String> {
    crate::hardening::current_user_sid().map(|sid| format!("{prefix}-{sid}"))
}

/// A running server; dropping it stops accepting new clients.
pub struct PipeServer {
    stop: Arc<AtomicBool>,
    name: String,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for PipeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeServer")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_SEM_TIMEOUT, HANDLE,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS,
        SECURITY_IDENTIFICATION,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{
        INFINITE, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
    };

    use super::{Client, PipeError, SessionFactory};
    use crate::sys::{SecurityDescriptor, last_error, owned_handle, wide};

    pub(super) type Handle = File;

    fn raw(h: &Handle) -> HANDLE {
        h.as_raw_handle().cast()
    }

    pub(super) fn user_sddl() -> Result<String, PipeError> {
        let sid = crate::hardening::current_user_sid().ok_or(PipeError::Os(0))?;
        Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))
    }

    pub(super) struct PipeSpec {
        name: Vec<u16>,
        sd: SecurityDescriptor,
    }

    impl PipeSpec {
        pub(super) fn from_sddl(path: &str, sddl: &str) -> Result<Self, PipeError> {
            let sd = SecurityDescriptor::from_sddl(sddl).map_err(PipeError::Os)?;
            Ok(Self {
                name: wide(path),
                sd,
            })
        }

        pub(super) fn create(&self, first: bool) -> Result<Handle, PipeError> {
            let attrs = SECURITY_ATTRIBUTES {
                nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
                lpSecurityDescriptor: self.sd.as_ptr(),
                bInheritHandle: 0,
            };
            let open = PIPE_ACCESS_DUPLEX
                | if first {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                };
            // SAFETY: valid name and security attributes; byte-mode blocking pipe.
            let h = unsafe {
                CreateNamedPipeW(
                    self.name.as_ptr(),
                    open,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &raw const attrs,
                )
            };
            // SAFETY: `h` is a newly created pipe handle when valid.
            let Some(owned) = (unsafe { owned_handle(h) }) else {
                let e = last_error();
                return Err(if e == ERROR_ACCESS_DENIED || e == ERROR_PIPE_BUSY {
                    PipeError::InUse
                } else {
                    PipeError::Os(e)
                });
            };
            Ok(File::from(owned))
        }
    }

    /// Waits for a client. `false` if the wait failed.
    pub(super) fn accept(h: &Handle) -> bool {
        // SAFETY: valid pipe handle, synchronous connect.
        let ok = unsafe { ConnectNamedPipe(raw(h), ptr::null_mut()) };
        ok != 0 || last_error() == ERROR_PIPE_CONNECTED
    }

    /// Connects to the pipe and disconnects at once (wakes up `accept`).
    pub(super) fn poke(path: &str) {
        let _ = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_ANONYMOUS)
            .open(path);
    }

    fn client_of(h: &Handle) -> Client {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        unsafe { GetNamedPipeClientProcessId(raw(h), &raw mut pid) };
        process(pid)
    }

    fn server_of(h: &Handle) -> Client {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        unsafe { GetNamedPipeServerProcessId(raw(h), &raw mut pid) };
        process(pid)
    }

    fn process(pid: u32) -> Client {
        let mut image = String::new();
        // SAFETY: query-only access; wrapped in `OwnedHandle` immediately.
        let handle =
            unsafe { owned_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)) };
        if let Some(p) = handle {
            let mut buf = vec![0u16; 1024];
            let mut len = u32::try_from(buf.len()).unwrap_or(0);
            // SAFETY: `p` is an open process handle and `buf` holds `len` UTF-16 units.
            if unsafe {
                QueryFullProcessImageNameW(
                    p.as_raw_handle().cast(),
                    PROCESS_NAME_WIN32,
                    buf.as_mut_ptr(),
                    &raw mut len,
                )
            } != 0
            {
                image = String::from_utf16_lossy(&buf[..len as usize]);
            }
        }
        Client { pid, image }
    }

    fn write_frame(mut h: &Handle, body: &[u8]) -> bool {
        let Ok(n) = u32::try_from(body.len()) else {
            return false;
        };
        let mut framed = n.to_be_bytes().to_vec();
        framed.extend_from_slice(body);
        h.write_all(&framed).is_ok()
    }

    fn read_frame(mut h: &Handle, max: usize) -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        h.read_exact(&mut len).ok()?;
        let n = u32::from_be_bytes(len) as usize;
        if n > max {
            return None;
        }
        let mut body = vec![0u8; n];
        h.read_exact(&mut body).ok()?;
        Some(body)
    }

    /// Opens a client end; the server may only identify (not impersonate) this process.
    /// Waits through brief `ERROR_PIPE_BUSY` windows while the server creates the next listening
    /// instance for concurrent clients.
    pub(super) fn connect(path: &str) -> Result<(Handle, Client), PipeError> {
        const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
        // Win32 reserves 0 (NMPWAIT_USE_DEFAULT_WAIT), 1 (NMPWAIT_NOWAIT) and u32::MAX
        // (NMPWAIT_WAIT_FOREVER) in WaitNamedPipeW, so clamp real timeouts into 2..=5_000 ms.
        const MIN_WAIT_MS: u32 = 2;
        const MAX_WAIT_MS: u32 = 5_000;
        let deadline = std::time::Instant::now() + CONNECT_TIMEOUT;
        let wide_path = wide(path);
        let file = loop {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(path)
            {
                Ok(file) => break file,
                Err(e) => {
                    let code = e.raw_os_error().map_or(0, i32::cast_unsigned);
                    if code != ERROR_PIPE_BUSY {
                        return Err(PipeError::Os(code));
                    }
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(PipeError::Os(ERROR_PIPE_BUSY));
                    }
                    let wait_ms = u32::try_from(rem.as_millis())
                        .unwrap_or(MAX_WAIT_MS)
                        .clamp(MIN_WAIT_MS, MAX_WAIT_MS);
                    // SAFETY: `wide_path` is a valid NUL-terminated UTF-16 pipe path.
                    if unsafe { WaitNamedPipeW(wide_path.as_ptr(), wait_ms) } == 0 {
                        let wait_err = last_error();
                        if wait_err != ERROR_SEM_TIMEOUT {
                            return Err(PipeError::Os(wait_err));
                        }
                    }
                }
            }
        };
        let server = server_of(&file);
        Ok((file, server))
    }

    pub(super) fn call(h: &Handle, body: &[u8], max: usize) -> Option<Vec<u8>> {
        if !write_frame(h, body) {
            return None;
        }
        read_frame(h, max)
    }

    /// Runs `f` on a thread of its own once process `pid` has exited. `false` when the process
    /// can't be waited on (gone, or no SYNCHRONIZE access).
    pub(super) fn on_exit(pid: u32, f: Box<dyn FnOnce() + Send>) -> bool {
        // SAFETY: wait-only access; wrapped in `OwnedHandle` immediately.
        let Some(p) = (unsafe { owned_handle(OpenProcess(PROCESS_SYNCHRONIZE, 0, pid)) }) else {
            return false;
        };
        std::thread::Builder::new()
            .name("process-exit".into())
            .spawn(move || {
                // SAFETY: `p` is a valid owned process handle kept alive for the wait.
                unsafe { WaitForSingleObject(p.as_raw_handle().cast(), INFINITE) };
                drop(p);
                f();
            })
            .is_ok()
    }

    pub(super) fn serve_client(
        h: Handle,
        max: usize,
        factory: &SessionFactory,
        stop: &Arc<AtomicBool>,
    ) {
        if stop.load(Ordering::SeqCst) {
            // SAFETY: valid pipe handle.
            unsafe { DisconnectNamedPipe(raw(&h)) };
            return;
        }
        let client = client_of(&h);
        let Some(mut handler) = factory(&client) else {
            // SAFETY: valid pipe handle.
            unsafe { DisconnectNamedPipe(raw(&h)) };
            return;
        };
        let mut len = [0u8; 4];
        while !stop.load(Ordering::SeqCst) && (&h).read_exact(&mut len).is_ok() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let n = u32::from_be_bytes(len) as usize;
            if n == 0 || n > max {
                break;
            }
            let mut body = vec![0u8; n];
            if (&h).read_exact(&mut body).is_err() {
                break;
            }
            let reply = handler(&body);
            if !write_frame(&h, &reply) {
                break;
            }
        }
        // SAFETY: valid pipe handle.
        unsafe { DisconnectNamedPipe(raw(&h)) };
    }
}

/// Serves a stateless handler (each message answered on its own).
#[cfg(windows)]
pub fn serve(name: &str, max_message: usize, handler: Handler) -> Result<PipeServer, PipeError> {
    serve_sessions(
        name,
        max_message,
        Arc::new(move |client: &Client| {
            let (handler, client) = (Arc::clone(&handler), client.clone());
            Some(Box::new(move |body: &[u8]| handler(&client, body)) as Session)
        }),
    )
}

/// Serves `\\.\pipe\<name>`; each connection gets a session from `factory`.
#[cfg(windows)]
pub fn serve_sessions(
    name: &str,
    max_message: usize,
    factory: SessionFactory,
) -> Result<PipeServer, PipeError> {
    let path = format!(r"\\.\pipe\{name}");
    let sddl = imp::user_sddl()?;
    let first = imp::PipeSpec::from_sddl(&path, &sddl)?.create(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let (s, p) = (Arc::clone(&stop), path.clone());
    let thread = std::thread::Builder::new()
        .name("pipe-server".into())
        .spawn(move || {
            let Ok(spec) = imp::PipeSpec::from_sddl(&p, &sddl) else {
                return;
            };
            let mut current = first;
            while !s.load(Ordering::SeqCst) {
                let connected = imp::accept(&current);
                if s.load(Ordering::SeqCst) {
                    return;
                }
                if !connected {
                    // Replace a failed instance before waiting again.
                    current = loop {
                        match spec.create(false) {
                            Ok(h) => break h,
                            Err(_) if s.load(Ordering::SeqCst) => return,
                            Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                        }
                    };
                    continue;
                }
                // Open the next listening instance before handing `current` to a client thread so
                // the pipe always keeps at least one active instance and concurrent clients only
                // see at most a brief ERROR_PIPE_BUSY window.
                let next = loop {
                    if s.load(Ordering::SeqCst) {
                        return;
                    }
                    match spec.create(false) {
                        Ok(h) => break h,
                        Err(_) if s.load(Ordering::SeqCst) => return,
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                    }
                };
                if s.load(Ordering::SeqCst) {
                    return;
                }
                let client_handle = current;
                let (factory, stop) = (Arc::clone(&factory), Arc::clone(&s));
                let _ = std::thread::Builder::new()
                    .name("pipe-client".into())
                    .spawn(move || imp::serve_client(client_handle, max_message, &factory, &stop));
                current = next;
            }
        })
        .map_err(|_| PipeError::Os(0))?;
    Ok(PipeServer {
        stop,
        name: path,
        thread: Some(thread),
    })
}

#[cfg(not(windows))]
pub fn serve(_name: &str, _max_message: usize, _handler: Handler) -> Result<PipeServer, PipeError> {
    Err(PipeError::Os(0))
}

/// Runs `f` on a thread of its own once process `pid` has exited. `false` when the process can't
/// be waited on (already gone, or no SYNCHRONIZE access).
#[cfg(windows)]
pub fn on_process_exit(pid: u32, f: impl FnOnce() + Send + 'static) -> bool {
    imp::on_exit(pid, Box::new(f))
}

/// The client end of a pipe served with this module's framing.
#[cfg(windows)]
pub struct PipeClient {
    handle: imp::Handle,
    /// The program serving the pipe.
    pub server: Client,
    max_message: usize,
}

#[cfg(windows)]
impl std::fmt::Debug for PipeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeClient")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl PipeClient {
    /// Connects to `\\.\pipe\<name>`; a reply longer than `max_message` ends the connection.
    pub fn connect(name: &str, max_message: usize) -> Result<Self, PipeError> {
        let (handle, server) = imp::connect(&format!(r"\\.\pipe\{name}"))?;
        Ok(Self {
            handle,
            server,
            max_message,
        })
    }

    /// Sends one message and waits for the reply (`None`: the connection ended).
    pub fn call(&mut self, body: &[u8]) -> Option<Vec<u8>> {
        imp::call(&self.handle, body, self.max_message)
    }

    /// Runs `f` on a thread of its own once the program serving the pipe has exited. `false`
    /// when it can't be watched (already gone, or it refuses SYNCHRONIZE access).
    pub fn on_server_exit(&self, f: impl FnOnce() + Send + 'static) -> bool {
        on_process_exit(self.server.pid, f)
    }

    /// Passes this process's right to bring a window to the front on to the program serving
    /// the pipe (`AllowSetForegroundWindow`). Windows gives that right to a process the
    /// foreground program just started, such as the browser starting its native-messaging host
    /// when the user clicks; without it, the server's window can only flash in the taskbar.
    /// `false` when this process has no such right to give.
    pub fn allow_server_foreground(&self) -> bool {
        // SAFETY: plain call with a process id; it only changes foreground permissions.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(self.server.pid)
                != 0
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            #[cfg(windows)]
            {
                // Poke repeatedly if the first poke landed in the narrow window between an
                // `accept` returning and the next `create` opening a new pipe instance.
                for _ in 0..50 {
                    if t.is_finished() {
                        break;
                    }
                    imp::poke(&self.name);
                    if t.is_finished() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            let _ = t.join();
        }
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn echoes_framed_messages_and_refuses_a_second_server() {
        let name = format!("passw0rd-test-{}", std::process::id());
        let server = serve(
            &name,
            1024,
            Arc::new(|client: &Client, body: &[u8]| {
                let mut out = body.to_vec();
                out.extend_from_slice(&client.pid.to_be_bytes());
                out
            }),
        )
        .unwrap();
        assert_eq!(
            serve(&name, 1024, Arc::new(|_, b| b.to_vec())).unwrap_err(),
            PipeError::InUse
        );

        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!(r"\\.\pipe\{name}"))
            .unwrap();
        f.write_all(&[0, 0, 0, 3, b'a', b'b', b'c']).unwrap();
        let mut len = [0u8; 4];
        f.read_exact(&mut len).unwrap();
        assert_eq!(u32::from_be_bytes(len), 7);
        let mut body = [0u8; 7];
        f.read_exact(&mut body).unwrap();
        assert_eq!(&body[..3], b"abc");
        assert_eq!(
            u32::from_be_bytes(body[3..].try_into().unwrap()),
            std::process::id()
        );
        drop(f);
        drop(server);
    }

    #[test]
    fn sessions_keep_state_and_the_client_sees_the_server() {
        let name = format!("passw0rd-test-s-{}", std::process::id());
        let server = serve_sessions(
            &name,
            1024,
            Arc::new(|client: &Client| {
                // Refuse nobody here; count messages per connection.
                let _ = client;
                let mut count = 0u8;
                Some(Box::new(move |body: &[u8]| {
                    count += 1;
                    let mut out = vec![count];
                    out.extend_from_slice(body);
                    out
                }) as Session)
            }),
        )
        .unwrap();
        let mut a = PipeClient::connect(&name, 1024).unwrap();
        assert_eq!(a.server.pid, std::process::id());
        let me = std::env::current_exe().unwrap();
        assert!(a.server.image.eq_ignore_ascii_case(&me.to_string_lossy()));
        assert_eq!(a.call(b"x").unwrap(), b"\x01x");
        assert_eq!(a.call(b"y").unwrap(), b"\x02y");
        // A second connection starts its own session.
        let mut b = PipeClient::connect(&name, 1024).unwrap();
        assert_eq!(b.call(b"z").unwrap(), b"\x01z");
        // Replies above the client's limit end the connection.
        let mut small = PipeClient::connect(&name, 2).unwrap();
        assert!(small.call(b"long").is_none());
        drop((a, b, small));
        drop(server);
        assert!(PipeClient::connect(&name, 1024).is_err());
        assert!(user_pipe_name("p").unwrap().starts_with("p-S-1-5-"));
    }

    #[test]
    fn handles_concurrent_clients_without_pipe_busy_failures() {
        let name = format!("passw0rd-test-burst-{}", std::process::id());
        let server = serve(
            &name,
            1024,
            Arc::new(|_client: &Client, body: &[u8]| body.to_vec()),
        )
        .unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let (name, barrier) = (name.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    for round in 0..8 {
                        let mut client = PipeClient::connect(&name, 1024).unwrap();
                        let msg = format!("{i}-{round}");
                        assert_eq!(client.call(msg.as_bytes()).unwrap(), msg.as_bytes());
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        drop(server);
        assert!(PipeClient::connect(&name, 1024).is_err());
    }

    #[test]
    fn drop_shuts_down_cleanly_during_concurrent_traffic() {
        let name = format!("passw0rd-test-drop-{}", std::process::id());
        let server = serve(
            &name,
            1024,
            Arc::new(|_client: &Client, body: &[u8]| body.to_vec()),
        )
        .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let (name, stop) = (name.clone(), Arc::clone(&stop));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        if let Ok(mut client) = PipeClient::connect(&name, 1024) {
                            let _ = client.call(b"ping");
                        }
                    }
                })
            })
            .collect();
        std::thread::sleep(std::time::Duration::from_millis(50));
        drop(server);
        stop.store(true, Ordering::Relaxed);
        for w in workers {
            w.join().unwrap();
        }
        assert!(PipeClient::connect(&name, 1024).is_err());
    }

    #[test]
    fn tells_when_a_process_exits() {
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping -n 2 127.0.0.1 >nul"])
            .spawn()
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(on_process_exit(child.id(), move || tx.send(()).unwrap()));
        // Still running: nothing yet.
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err()
        );
        child.wait().unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("no exit notice");
        assert!(!on_process_exit(u32::MAX - 3, || {}));
    }
}
