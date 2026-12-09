//! Drives the core through its C ABI exactly as the C# shell does.
#![allow(
    dead_code,
    unsafe_code,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::expect_used
)]

use std::ffi::c_void;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

use passw0rd_core::{
    P0_OK, p0_call, p0_init, p0_secure_input_free, p0_secure_input_new, p0_secure_input_push,
};
use passw0rd_proto::v1::{ErrorCode, InitConfig, Request, Response, request::Op, response};
use prost::Message;
use zeroize::Zeroize;

/// Owns the boxed sender, as the C# shell's callback owns its GCHandle. Borrowing a sender that
/// lives on the caller's stack is a use-after-free: once the receiver has the message, the caller
/// returns and frees the channel while this thread may still be inside `send`.
unsafe extern "C" fn on_complete(ctx: *mut c_void, data: *const u8, len: usize) {
    let tx = unsafe { Box::from_raw(ctx.cast::<Sender<Vec<u8>>>()) };
    let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    // The receiver is gone only if the caller already timed out.
    let _ = tx.send(bytes);
}

pub fn init(data_dir: &std::path::Path) {
    let cfg = InitConfig {
        data_dir: data_dir.display().to_string(),
        app_version: "test".into(),
        software_pins: true,
        test_without_windows_hello: true,
    }
    .encode_to_vec();
    assert_eq!(
        unsafe { p0_init(cfg.as_ptr(), cfg.len(), None, std::ptr::null_mut()) },
        P0_OK
    );
}

/// Sends a request; the encoded request and response buffers are wiped after use.
pub fn call(op: Op) -> response::Result {
    let (tx, rx) = channel::<Vec<u8>>();
    let mut req = Request { op: Some(op) }.encode_to_vec();
    let ctx = Box::into_raw(Box::new(tx)).cast::<c_void>();
    let status = unsafe { p0_call(req.as_ptr(), req.len(), Some(on_complete), ctx) };
    req.zeroize();
    if status != P0_OK {
        // Not accepted, so the callback never runs: take the sender back.
        drop(unsafe { Box::from_raw(ctx.cast::<Sender<Vec<u8>>>()) });
    }
    assert_eq!(status, P0_OK);
    let mut bytes = rx.recv_timeout(Duration::from_secs(60)).unwrap();
    let resp = Response::decode(bytes.as_slice()).unwrap();
    bytes.zeroize();
    resp.result.unwrap()
}

pub fn expect_error(op: Op) -> ErrorCode {
    match call(op) {
        response::Result::Error(e) => ErrorCode::try_from(e.code).unwrap(),
        other => panic!("expected an error, got {other:?}"),
    }
}

/// Types text into a new SecureInput buffer one UTF-16 unit at a time (like the password box).
pub fn typed(text: &str) -> u64 {
    let id = p0_secure_input_new();
    for u in text.encode_utf16() {
        assert!(p0_secure_input_push(id, u) >= 0);
    }
    id
}

pub fn free_input(id: u64) {
    assert_eq!(p0_secure_input_free(id), 0);
}

pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "pw0-ffi-{tag}-{}",
            passw0rd_crypto::uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
