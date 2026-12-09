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
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError,
        HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    use super::{Client, PipeError, SessionFactory};

    const GENERIC_READ_WRITE: u32 = 0x8000_0000 | 0x4000_0000;

    pub(super) struct Handle(pub(super) HANDLE);

    // SAFETY: a pipe handle may be used from any thread; each is owned by one thread at a time.
    unsafe impl Send for Handle {}

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle is valid and closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Security attributes allowing only the current user (and SYSTEM).
    struct Security {
        sd: PSECURITY_DESCRIPTOR,
        attrs: SECURITY_ATTRIBUTES,
    }

    impl Drop for Security {
        fn drop(&mut self) {
            // SAFETY: `sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.sd as HLOCAL) };
        }
    }

    fn security() -> Result<Security, PipeError> {
        let sid = crate::hardening::current_user_sid().ok_or(PipeError::Os(0))?;
        let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"));
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: valid NUL-terminated SDDL; `sd` receives a LocalAlloc'd descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: plain error read.
            return Err(PipeError::Os(unsafe { GetLastError() }));
        }
        Ok(Security {
            sd,
            attrs: SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
        })
    }

    pub(super) fn create(path: &str, first: bool) -> Result<Handle, PipeError> {
        let sec = security()?;
        let name = wide(path);
        let open = PIPE_ACCESS_DUPLEX
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        // SAFETY: valid name and security attributes; byte-mode blocking pipe.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                open,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &raw const sec.attrs,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // SAFETY: plain error read.
            let e = unsafe { GetLastError() };
            return Err(if e == ERROR_ACCESS_DENIED || e == ERROR_PIPE_BUSY {
                PipeError::InUse
            } else {
                PipeError::Os(e)
            });
        }
        Ok(Handle(h))
    }

    /// Waits for a client. `false` if the wait failed.
    pub(super) fn accept(h: &Handle) -> bool {
        // SAFETY: valid pipe handle, synchronous connect.
        let ok = unsafe { ConnectNamedPipe(h.0, ptr::null_mut()) };
        // SAFETY: plain error read.
        ok != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
    }

    /// Connects to the pipe and disconnects at once (wakes up `accept`).
    pub(super) fn poke(path: &str) {
        let name = wide(path);
        // SAFETY: valid name; the handle is closed right away.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            // SAFETY: the handle was just opened.
            unsafe { CloseHandle(h) };
        }
    }

    fn client_of(h: &Handle) -> Client {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        unsafe { GetNamedPipeClientProcessId(h.0, &raw mut pid) };
        process(pid)
    }

    fn server_of(h: &Handle) -> Client {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out pointer.
        unsafe { GetNamedPipeServerProcessId(h.0, &raw mut pid) };
        process(pid)
    }

    fn process(pid: u32) -> Client {
        let mut image = String::new();
        // SAFETY: query-only access; the handle is closed below.
        let p = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !p.is_null() {
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            // SAFETY: `buf` holds `len` UTF-16 units.
            if unsafe {
                QueryFullProcessImageNameW(p, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &raw mut len)
            } != 0
            {
                image = String::from_utf16_lossy(&buf[..len as usize]);
            }
            // SAFETY: opened above.
            unsafe { CloseHandle(p) };
        }
        Client { pid, image }
    }

    fn read_exact(h: &Handle, buf: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < buf.len() {
            let mut n = 0u32;
            let want = u32::try_from(buf.len() - done).unwrap_or(u32::MAX);
            // SAFETY: the buffer slice holds `want` bytes; synchronous read.
            let ok = unsafe {
                ReadFile(
                    h.0,
                    buf[done..].as_mut_ptr(),
                    want,
                    &raw mut n,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                return false;
            }
            done += n as usize;
        }
        true
    }

    fn write_all(h: &Handle, data: &[u8]) -> bool {
        let mut done = 0usize;
        while done < data.len() {
            let mut n = 0u32;
            let want = u32::try_from(data.len() - done).unwrap_or(u32::MAX);
            // SAFETY: the slice holds `want` bytes; synchronous write.
            let ok = unsafe {
                WriteFile(
                    h.0,
                    data[done..].as_ptr(),
                    want,
                    &raw mut n,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                return false;
            }
            done += n as usize;
        }
        true
    }

    fn write_frame(h: &Handle, body: &[u8]) -> bool {
        let Ok(n) = u32::try_from(body.len()) else {
            return false;
        };
        let mut framed = n.to_be_bytes().to_vec();
        framed.extend_from_slice(body);
        write_all(h, &framed)
    }

    fn read_frame(h: &Handle, max: usize) -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        if !read_exact(h, &mut len) {
            return None;
        }
        let n = u32::from_be_bytes(len) as usize;
        if n > max {
            return None;
        }
        let mut body = vec![0u8; n];
        read_exact(h, &mut body).then_some(body)
    }

    /// Opens a client end; the server may only identify (not impersonate) this process.
    pub(super) fn connect(path: &str) -> Result<(Handle, Client), PipeError> {
        let name = wide(path);
        // SAFETY: valid name; the handle is owned by the returned `Handle`.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // SAFETY: plain error read.
            return Err(PipeError::Os(unsafe { GetLastError() }));
        }
        let h = Handle(h);
        let server = server_of(&h);
        Ok((h, server))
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
        use windows_sys::Win32::System::Threading::{
            INFINITE, PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };
        // SAFETY: wait-only access; the handle is owned by the `Handle` below.
        let p = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if p.is_null() {
            return false;
        }
        let p = Handle(p);
        std::thread::Builder::new()
            .name("process-exit".into())
            .spawn(move || {
                let p = p; // The whole `Handle` (Send), not just its raw pointer.
                // SAFETY: a valid process handle, kept open until the wait ends.
                unsafe { WaitForSingleObject(p.0, INFINITE) };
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
        let client = client_of(&h);
        let Some(mut handler) = factory(&client) else {
            // SAFETY: valid pipe handle.
            unsafe { DisconnectNamedPipe(h.0) };
            return;
        };
        let mut len = [0u8; 4];
        while !stop.load(Ordering::SeqCst) && read_exact(&h, &mut len) {
            let n = u32::from_be_bytes(len) as usize;
            if n == 0 || n > max {
                break;
            }
            let mut body = vec![0u8; n];
            if !read_exact(&h, &mut body) {
                break;
            }
            let reply = handler(&body);
            if !write_frame(&h, &reply) {
                break;
            }
        }
        // SAFETY: valid pipe handle.
        unsafe { DisconnectNamedPipe(h.0) };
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
    let first = imp::create(&path, true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let (s, p) = (Arc::clone(&stop), path.clone());
    let thread = std::thread::Builder::new()
        .name("pipe-server".into())
        .spawn(move || {
            let mut next = Some(first);
            loop {
                let h = match next.take() {
                    Some(h) => h,
                    None => match imp::create(&p, false) {
                        Ok(h) => h,
                        Err(_) => return,
                    },
                };
                let connected = imp::accept(&h);
                if s.load(Ordering::SeqCst) {
                    return;
                }
                if !connected {
                    continue;
                }
                let (factory, stop) = (Arc::clone(&factory), Arc::clone(&s));
                let _ = std::thread::Builder::new()
                    .name("pipe-client".into())
                    .spawn(move || imp::serve_client(h, max_message, &factory, &stop));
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
        #[cfg(windows)]
        imp::poke(&self.name);
        if let Some(t) = self.thread.take() {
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
