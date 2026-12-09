//! Live updates from the server's notifications hub: ASP.NET Core SignalR over WebSocket with the
//! MessagePack hub protocol (Vaultwarden only offers MessagePack; Bitwarden accepts it).
//!
//! Wire format: a JSON handshake `{"protocol":"messagepack","version":1}` + 0x1E, then binary
//! frames of messages, each prefixed with its length as a 7-bit varint. A message is a MessagePack
//! array whose first element is the type (1 invocation, 6 ping, 7 close).

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rmpv::Value as Mp;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

use crate::account::{self, Handle};
use crate::{BwError, Result};

const RECORD_SEPARATOR: u8 = 0x1e;
const HANDSHAKE: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";
const PING_INTERVAL: Duration = Duration::from_secs(15);
/// The server pings at least every 15 s; silence for this long means the connection is dead.
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Bitwarden push types (server `PushType`).
pub mod push_type {
    pub const SYNC_CIPHER_UPDATE: i64 = 0;
    pub const SYNC_CIPHER_CREATE: i64 = 1;
    pub const SYNC_LOGIN_DELETE: i64 = 2;
    pub const SYNC_FOLDER_DELETE: i64 = 3;
    pub const SYNC_CIPHERS: i64 = 4;
    pub const SYNC_VAULT: i64 = 5;
    pub const SYNC_ORG_KEYS: i64 = 6;
    pub const SYNC_FOLDER_CREATE: i64 = 7;
    pub const SYNC_FOLDER_UPDATE: i64 = 8;
    pub const SYNC_CIPHER_DELETE: i64 = 9;
    pub const SYNC_SETTINGS: i64 = 10;
    pub const LOG_OUT: i64 = 11;
    pub const SYNC_SEND_CREATE: i64 = 12;
    pub const SYNC_SEND_UPDATE: i64 = 13;
    pub const SYNC_SEND_DELETE: i64 = 14;
    /// Another device asks to log in (login with device).
    pub const AUTH_REQUEST: i64 = 15;
}

/// One notification from the hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Push {
    pub kind: i64,
    /// The device that caused the change (our own changes are skipped).
    pub context_id: Option<String>,
    /// `Payload.Id` (cipher / folder id), when present.
    pub id: Option<String>,
}

/// Appends a length-prefixed message.
fn frame(payload: &[u8], out: &mut Vec<u8>) {
    let mut n = payload.len();
    loop {
        let byte = u8::try_from(n & 0x7f).unwrap_or(0);
        n >>= 7;
        if n == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out.extend_from_slice(payload);
}

/// Splits a binary frame into messages.
fn messages(mut data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let mut len: usize = 0;
        let mut shift = 0;
        let mut i = 0;
        loop {
            let b = *data
                .get(i)
                .ok_or_else(|| BwError::Protocol("hub frame".into()))?;
            len |= usize::from(b & 0x7f) << shift;
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 28 {
                return Err(BwError::Protocol("hub frame length".into()));
            }
        }
        let end = i
            .checked_add(len)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| BwError::Protocol("hub frame truncated".into()))?;
        out.push(&data[i..end]);
        data = &data[end..];
    }
    Ok(out)
}

fn encode(value: &Mp) -> Vec<u8> {
    let mut buf = Vec::new();
    // Writing to a Vec cannot fail.
    let _ = rmpv::encode::write_value(&mut buf, value);
    let mut out = Vec::new();
    frame(&buf, &mut out);
    out
}

fn ping() -> Vec<u8> {
    encode(&Mp::Array(vec![Mp::from(6)]))
}

/// Case-insensitive map lookup (the server uses PascalCase keys).
fn get<'a>(map: &'a Mp, key: &str) -> Option<&'a Mp> {
    map.as_map()?.iter().find_map(|(k, v)| {
        k.as_str()
            .filter(|s| s.eq_ignore_ascii_case(key))
            .map(|_| v)
    })
}

fn as_string(v: &Mp) -> Option<String> {
    match v {
        Mp::String(s) => s.as_str().map(str::to_owned),
        // Ids sometimes arrive as 16-byte GUID binaries; ignore those.
        _ => None,
    }
}

/// What a decoded message means for the client.
#[derive(Debug, PartialEq, Eq)]
enum Incoming {
    Pushes(Vec<Push>),
    Ping,
    Close(Option<String>),
    Other,
}

fn decode_message(bytes: &[u8]) -> Result<Incoming> {
    let mut cursor = bytes;
    let value = rmpv::decode::read_value(&mut cursor)
        .map_err(|_| BwError::Protocol("hub message".into()))?;
    let items = value
        .as_array()
        .ok_or_else(|| BwError::Protocol("hub message shape".into()))?;
    match items.first().and_then(Mp::as_i64) {
        Some(1) => {
            // [1, headers, invocationId, target, arguments, (streamIds)]
            let target = items.get(3).and_then(Mp::as_str).unwrap_or_default();
            if !target.eq_ignore_ascii_case("ReceiveMessage") {
                return Ok(Incoming::Other);
            }
            let pushes = items
                .get(4)
                .and_then(Mp::as_array)
                .into_iter()
                .flatten()
                .filter_map(|arg| {
                    Some(Push {
                        kind: get(arg, "Type")?.as_i64()?,
                        context_id: get(arg, "ContextId").and_then(as_string),
                        id: get(arg, "Payload")
                            .and_then(|p| get(p, "Id"))
                            .and_then(as_string),
                    })
                })
                .collect();
            Ok(Incoming::Pushes(pushes))
        }
        Some(6) => Ok(Incoming::Ping),
        Some(7) => Ok(Incoming::Close(
            items.get(1).and_then(Mp::as_str).map(str::to_owned),
        )),
        _ => Ok(Incoming::Other),
    }
}

/// Events for the owner of the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubEvent {
    /// Vault content changed (already applied to the account).
    Changed,
    /// The hub connected (true) or disconnected (false).
    Live(bool),
    /// A full sync was tried while the hub was unreachable: the account's status (offline mark,
    /// last sync) may be new.
    Synced,
    /// The server ended the session (password changed, sessions deauthorized).
    LoggedOut,
    /// Another device asks to log in; the id of its request.
    LoginRequest(String),
}

async fn handle_push<H: Handle>(h: &H, push: &Push) -> Result<bool> {
    use push_type::{
        LOG_OUT, SYNC_CIPHER_CREATE, SYNC_CIPHER_DELETE, SYNC_CIPHER_UPDATE, SYNC_CIPHERS,
        SYNC_FOLDER_CREATE, SYNC_FOLDER_DELETE, SYNC_FOLDER_UPDATE, SYNC_LOGIN_DELETE,
        SYNC_ORG_KEYS, SYNC_SEND_CREATE, SYNC_SEND_DELETE, SYNC_SEND_UPDATE, SYNC_SETTINGS,
        SYNC_VAULT,
    };
    match (push.kind, &push.id) {
        (SYNC_CIPHER_UPDATE | SYNC_CIPHER_CREATE, Some(id)) => {
            account::refresh_cipher(h, id).await?;
            Ok(true)
        }
        (SYNC_LOGIN_DELETE | SYNC_CIPHER_DELETE, Some(id)) => {
            account::forget_cipher(h, id)?;
            Ok(true)
        }
        (SYNC_SEND_CREATE | SYNC_SEND_UPDATE, Some(id)) => {
            account::refresh_send(h, id).await?;
            Ok(true)
        }
        (SYNC_SEND_DELETE, Some(id)) => {
            account::forget_send(h, id)?;
            Ok(true)
        }
        (
            SYNC_CIPHERS | SYNC_VAULT | SYNC_ORG_KEYS | SYNC_SETTINGS | SYNC_FOLDER_CREATE
            | SYNC_FOLDER_UPDATE | SYNC_FOLDER_DELETE | SYNC_CIPHER_UPDATE | SYNC_CIPHER_CREATE,
            _,
        ) => {
            account::sync(h).await?;
            Ok(true)
        }
        (LOG_OUT, _) => Err(BwError::LoggedOut("the server ended the session".into())),
        _ => Ok(false),
    }
}

/// One connection: runs until it drops, the server closes it, or `stop` fires. `resync`: sync once
/// connected, since pushes were missed (a reconnect) or the account is marked offline.
async fn session<H: Handle>(
    h: &H,
    on_event: &(dyn Fn(HubEvent) + Send + Sync),
    stop: &mut watch::Receiver<bool>,
    resync: bool,
) -> Result<()> {
    let api = h.with(|a| Ok(a.api()))?;
    let token = api.access_token().await?;
    let mut url = url::Url::parse(&crate::env::endpoint(&api.env.notifications, "/hub"))
        .map_err(|_| BwError::Protocol("notifications URL".into()))?;
    let scheme = if url.scheme() == "http" { "ws" } else { "wss" };
    url.set_scheme(scheme)
        .map_err(|()| BwError::Protocol("notifications URL".into()))?;
    url.query_pairs_mut()
        .append_pair("access_token", token.as_str());
    let connector = tokio_tungstenite::Connector::Rustls(Arc::new(crate::trust::client_config(
        api.trust(),
        &[b"http/1.1"],
    )?));
    let (mut ws, _) = tokio::time::timeout(
        Duration::from_secs(20),
        tokio_tungstenite::connect_async_tls_with_config(
            url.as_str(),
            None,
            false,
            Some(connector),
        ),
    )
    .await
    .map_err(|_| BwError::Network("hub connection timed out".into()))?
    .map_err(|e| BwError::Network(format!("hub: {e}")))?;
    drop(token);

    ws.send(Message::text(HANDSHAKE))
        .await
        .map_err(|e| BwError::Network(format!("hub: {e}")))?;
    // Handshake response: "{}" + RS (text or binary). An "error" member means rejection.
    // WebSocket control frames (a server ping) can arrive first; skip them, or the real reply
    // would later be misread as a MessagePack frame.
    let reply_bytes: Vec<u8> = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match ws.next().await {
                None | Some(Ok(Message::Close(_))) => {
                    return Err(BwError::Network("hub closed during handshake".into()));
                }
                Some(Err(e)) => return Err(BwError::Network(format!("hub: {e}"))),
                Some(Ok(Message::Text(t))) => return Ok(t.as_bytes().to_vec()),
                Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
                Some(Ok(_)) => {}
            }
        }
    })
    .await
    .map_err(|_| BwError::Network("hub handshake timed out".into()))??;
    let json_end = reply_bytes
        .iter()
        .position(|&b| b == RECORD_SEPARATOR)
        .unwrap_or(reply_bytes.len());
    let handshake: serde_json::Value =
        serde_json::from_slice(&reply_bytes[..json_end]).unwrap_or(serde_json::Value::Null);
    if let Some(err) = handshake.get("error").and_then(serde_json::Value::as_str) {
        return Err(BwError::Network(format!(
            "hub rejected the connection: {err}"
        )));
    }
    // Frames after the handshake may share the first message.
    let leftover = reply_bytes.get(json_end + 1..).unwrap_or_default().to_vec();

    // Before reporting live, so that report carries the status this sync leaves (the offline
    // mark only clears with a sync). A failed one leaves the account marked offline, and the
    // connection up.
    if resync {
        match account::sync(h).await {
            Ok(true) => on_event(HubEvent::Changed),
            Err(e @ BwError::LoggedOut(_)) => return Err(e),
            Ok(false) | Err(_) => {}
        }
    }

    let _ = h.with(|a| {
        a.status.live = true;
        Ok(())
    });
    on_event(HubEvent::Live(true));
    let own_device = api.device.identifier.clone();

    let mut ticker = tokio::time::interval(PING_INTERVAL);
    ticker.tick().await;
    let mut pending: Vec<Vec<u8>> = vec![leftover];
    let result = loop {
        for data in pending.drain(..) {
            if data.is_empty() {
                continue;
            }
            for msg in messages(&data)? {
                match decode_message(msg)? {
                    Incoming::Pushes(pushes) => {
                        let mut changed = false;
                        for p in pushes {
                            if p.context_id.as_deref() == Some(own_device.as_str())
                                && p.kind != push_type::LOG_OUT
                            {
                                continue;
                            }
                            if p.kind == push_type::AUTH_REQUEST {
                                if let Some(id) = p.id {
                                    on_event(HubEvent::LoginRequest(id));
                                }
                                continue;
                            }
                            changed |= handle_push(h, &p).await?;
                        }
                        if changed {
                            on_event(HubEvent::Changed);
                        }
                    }
                    Incoming::Close(reason) => {
                        return Err(BwError::Network(format!(
                            "hub closed{}",
                            reason.map(|r| format!(": {r}")).unwrap_or_default()
                        )));
                    }
                    Incoming::Ping | Incoming::Other => {}
                }
            }
        }
        tokio::select! {
            _ = stop.changed() => break Ok(()),
            _ = ticker.tick() => {
                if let Err(e) = ws.send(Message::binary(ping())).await {
                    break Err(BwError::Network(format!("hub: {e}")));
                }
            }
            next = tokio::time::timeout(IDLE_TIMEOUT, ws.next()) => {
                match next {
                    Err(_) => break Err(BwError::Network("hub went silent".into())),
                    Ok(None) => break Err(BwError::Network("hub closed".into())),
                    Ok(Some(Err(e))) => break Err(BwError::Network(format!("hub: {e}"))),
                    Ok(Some(Ok(Message::Binary(b)))) => pending.push(b.to_vec()),
                    Ok(Some(Ok(Message::Close(_)))) => break Err(BwError::Network("hub closed".into())),
                    Ok(Some(Ok(_))) => {}
                }
            }
        }
    };
    let _ = ws.close(None).await;
    result
}

/// Keeps a hub connection for an account until `stop` fires, reconnecting with backoff. Falls back
/// to a periodic full sync while the hub is unreachable.
pub async fn run<H: Handle>(
    h: Arc<H>,
    on_event: Arc<dyn Fn(HubEvent) + Send + Sync>,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_secs(5);
    let mut since_sync = Duration::ZERO;
    // The owner synced just before starting this; any later connection follows time without one.
    let mut first = true;
    loop {
        if *stop.borrow() {
            return;
        }
        let started = tokio::time::Instant::now();
        let resync = !first || h.with(|a| Ok(a.status.offline)).unwrap_or(false);
        first = false;
        let result = session(h.as_ref(), on_event.as_ref(), &mut stop, resync).await;
        let _ = h.with(|a| {
            a.status.live = false;
            Ok(())
        });
        on_event(HubEvent::Live(false));
        match result {
            Ok(()) => return,
            Err(BwError::LoggedOut(_)) => {
                on_event(HubEvent::LoggedOut);
                return;
            }
            Err(_) => {}
        }
        // A connection that lived a while resets the backoff.
        if started.elapsed() > Duration::from_secs(60) {
            backoff = Duration::from_secs(5);
        }
        since_sync += backoff;
        if since_sync >= Duration::from_secs(600) {
            since_sync = Duration::ZERO;
            match account::sync(h.as_ref()).await {
                Ok(changed) => {
                    if changed {
                        on_event(HubEvent::Changed);
                    }
                    on_event(HubEvent::Synced);
                }
                Err(BwError::LoggedOut(_)) => {
                    on_event(HubEvent::LoggedOut);
                    return;
                }
                Err(_) => on_event(HubEvent::Synced),
            }
        }
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn invocation(pushes: Vec<Mp>) -> Vec<u8> {
        encode(&Mp::Array(vec![
            Mp::from(1),
            Mp::Map(vec![]),
            Mp::Nil,
            Mp::from("ReceiveMessage"),
            Mp::Array(pushes),
        ]))
    }

    fn push(kind: i64, context: &str, id: &str) -> Mp {
        Mp::Map(vec![
            (Mp::from("ContextId"), Mp::from(context)),
            (Mp::from("Type"), Mp::from(kind)),
            (
                Mp::from("Payload"),
                Mp::Map(vec![(Mp::from("Id"), Mp::from(id))]),
            ),
        ])
    }

    #[test]
    fn frames_round_trip() {
        let long = vec![7u8; 300];
        let mut buf = Vec::new();
        frame(b"ab", &mut buf);
        frame(&long, &mut buf);
        assert_eq!(&buf[..3], &[2, b'a', b'b']);
        assert_eq!(&buf[3..5], &[0xac, 0x02]); // 300 as varint
        let msgs = messages(&buf).unwrap();
        assert_eq!(msgs, vec![&b"ab"[..], &long[..]]);
        assert!(messages(&[5, 1, 2]).is_err());
        assert_eq!(ping(), vec![2, 0x91, 0x06]);
    }

    #[test]
    fn decodes_invocations() {
        let data = invocation(vec![push(0, "dev-1", "cipher-1"), push(11, "x", "u")]);
        let msgs = messages(&data).unwrap();
        assert_eq!(
            decode_message(msgs[0]).unwrap(),
            Incoming::Pushes(vec![
                Push {
                    kind: 0,
                    context_id: Some("dev-1".into()),
                    id: Some("cipher-1".into())
                },
                Push {
                    kind: 11,
                    context_id: Some("x".into()),
                    id: Some("u".into())
                },
            ])
        );
        let p = ping();
        assert_eq!(
            decode_message(messages(&p).unwrap()[0]).unwrap(),
            Incoming::Ping
        );
    }
}
