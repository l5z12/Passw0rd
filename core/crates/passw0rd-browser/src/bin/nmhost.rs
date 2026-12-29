//! Passw0rd's native-messaging host. The browser starts it for the Passw0rd extension and
//! talks to it over stdin/stdout (a 32-bit little-endian length, then JSON); it relays each
//! message unchanged to the desktop app over the per-user pipe and the reply back.
//!
//! It only relays: the messages are encrypted end to end between the extension and the app.
//! Before relaying, it checks that the pipe is served by `Passw0rd.exe` from its own folder, so
//! another program squatting the pipe name cannot pose as the app (the extension's own check is
//! the desktop's pinned key; this one protects the first pairing).
#![cfg_attr(not(windows), allow(dead_code))]

use std::io::{Read, Write};
use std::process::ExitCode;

use passw0rd_browser::{MAX_MESSAGE, PIPE_PREFIX};

fn read_message(input: &mut impl Read) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    input.read_exact(&mut len).ok()?;
    let n = u32::from_le_bytes(len) as usize;
    if n == 0 || n > MAX_MESSAGE {
        return None;
    }
    let mut body = vec![0u8; n];
    input.read_exact(&mut body).ok()?;
    Some(body)
}

fn write_message(output: &mut impl Write, body: &[u8]) -> bool {
    let Ok(n) = u32::try_from(body.len()) else {
        return false;
    };
    output.write_all(&n.to_le_bytes()).is_ok()
        && output.write_all(body).is_ok()
        && output.flush().is_ok()
}

fn error(code: &str, message: &str) -> Vec<u8> {
    serde_json::json!({ "t": "error", "error": code, "message": message })
        .to_string()
        .into_bytes()
}

/// Chrome passes the calling origin ("chrome-extension://<id>/"); Firefox the path of the host
/// manifest and the extension id.
fn origin(args: &[String]) -> String {
    args.iter()
        .skip(1)
        .find(|a| a.starts_with("chrome-extension://"))
        .or_else(|| args.get(2))
        .cloned()
        .unwrap_or_default()
}

#[cfg(windows)]
mod relay {
    use std::path::Path;

    use passw0rd_win::pipe::PipeClient;

    use super::{MAX_MESSAGE, PIPE_PREFIX};

    /// Whether `server` is Passw0rd.exe in the same folder as this host.
    fn trusted_server(server: &str) -> bool {
        let (Ok(me), server) = (std::env::current_exe(), Path::new(server)) else {
            return false;
        };
        let same_dir = me
            .parent()
            .zip(server.parent())
            .is_some_and(|(a, b)| a.as_os_str().eq_ignore_ascii_case(b.as_os_str()));
        same_dir
            && server
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("Passw0rd.exe"))
    }

    pub(super) enum Connect {
        Ok(PipeClient),
        NotRunning,
        Untrusted(String),
    }

    pub(super) fn connect() -> Connect {
        // Tests (debug builds only) point the host at their own pipe and server.
        #[cfg(debug_assertions)]
        if let Ok(name) = std::env::var("PASSW0RD_NMHOST_TEST_PIPE") {
            return match PipeClient::connect(&name, MAX_MESSAGE) {
                Ok(c) => Connect::Ok(c),
                Err(_) => Connect::NotRunning,
            };
        }
        let Some(name) = passw0rd_win::pipe::user_pipe_name(PIPE_PREFIX) else {
            return Connect::NotRunning;
        };
        match PipeClient::connect(&name, MAX_MESSAGE) {
            Ok(c) if trusted_server(&c.server.image) => Connect::Ok(c),
            Ok(c) => Connect::Untrusted(c.server.image.clone()),
            Err(_) => Connect::NotRunning,
        }
    }
}

#[cfg(windows)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let origin = origin(&args);
    let mut input = std::io::stdin().lock();
    let mut pipe = match relay::connect() {
        relay::Connect::Ok(mut c) => {
            let host = serde_json::json!({ "t": "host", "v": passw0rd_browser::VERSION, "origin": origin });
            if c.call(host.to_string().as_bytes()).is_none() {
                None
            } else {
                // The browser keeps this host as long as the extension's connection, which the
                // app quitting or turning browser integration off doesn't end: go with the server.
                // The extension then sees the connection close and starts a new host next time,
                // instead of holding the pipe open or getting an error from a dead pipe. Holding
                // stdout lets a reply being written finish first.
                c.on_server_exit(|| {
                    let _out = std::io::stdout().lock();
                    std::process::exit(0);
                });
                c.on_disconnect(|| {
                    let _out = std::io::stdout().lock();
                    std::process::exit(0);
                });
                Some(c)
            }
        }
        relay::Connect::Untrusted(image) => {
            // Answer once so the extension can tell the user, then stop.
            if read_message(&mut input).is_some() {
                let _ = write_message(
                    &mut std::io::stdout().lock(),
                    &error(
                        "untrusted",
                        &format!("The Passw0rd connection is served by another program ({image})."),
                    ),
                );
            }
            return ExitCode::FAILURE;
        }
        relay::Connect::NotRunning => None,
    };
    while let Some(message) = read_message(&mut input) {
        let reply = match pipe.as_mut() {
            Some(p) => {
                // A request can bring Passw0rd's window up ("Open Passw0rd", pairing, the fill
                // limit). The browser started this host while it was the foreground program, so
                // the host may hand that right on; Passw0rd uses it only when it shows a window.
                let _ = p.allow_server_foreground();
                p.call(&message)
            }
            None => None,
        };
        let reply = match reply {
            Some(r) => r,
            None => {
                pipe = None;
                error(
                    "not_running",
                    "Passw0rd is not running, or browser integration is off in its settings.",
                )
            }
        };
        if !write_message(&mut std::io::stdout().lock(), &reply) {
            break;
        }
    }
    ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    let _ = (
        origin(&[]),
        read_message(&mut std::io::empty()),
        write_message(&mut std::io::sink(), b""),
    );
    let _ = (error("", ""), PIPE_PREFIX);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_and_origin() {
        let mut buf = Vec::new();
        assert!(write_message(&mut buf, b"{}"));
        assert_eq!(buf, [2, 0, 0, 0, b'{', b'}']);
        assert_eq!(read_message(&mut &buf[..]).as_deref(), Some(&b"{}"[..]));
        assert!(read_message(&mut &[0u8, 0, 0, 0][..]).is_none());
        assert!(read_message(&mut &[255u8, 255, 255, 255][..]).is_none());
        let chrome = [
            "host".to_owned(),
            "chrome-extension://abc/".to_owned(),
            "--parent-window=0".to_owned(),
        ];
        assert_eq!(origin(&chrome), "chrome-extension://abc/");
        let firefox = [
            "host".to_owned(),
            r"C:\m.json".to_owned(),
            "passw0rd@example".to_owned(),
        ];
        assert_eq!(origin(&firefox), "passw0rd@example");
    }
}
