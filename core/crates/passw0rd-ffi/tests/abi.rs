//! Exercises the C ABI exactly as the shell does: encoded protobuf in, callback out.
//! A single test function because the core is a process-wide singleton.

#![allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::unwrap_used)]

use std::ffi::c_void;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

use passw0rd_core::{
    P0_E_ALREADY_INITIALIZED, P0_E_DECODE, P0_E_INVALID_ARG, P0_E_NOT_INITIALIZED, P0_OK,
    p0_abi_version, p0_call, p0_init, p0_shutdown,
};
use passw0rd_proto::v1::{
    ErrorCode, GetCoreInfoRequest, InitConfig, PingRequest, Request, Response, request::Op,
    response,
};
use prost::Message;

unsafe extern "C" fn on_complete(ctx: *mut c_void, data: *const u8, len: usize) {
    let tx = unsafe { &*ctx.cast::<Sender<Vec<u8>>>() };
    let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    tx.send(bytes).unwrap();
}

fn call(op: Op, tx: &Sender<Vec<u8>>) -> i32 {
    let req = Request { op: Some(op) }.encode_to_vec();
    let ctx = std::ptr::from_ref(tx).cast_mut().cast::<c_void>();
    unsafe { p0_call(req.as_ptr(), req.len(), Some(on_complete), ctx) }
}

fn init() -> i32 {
    let cfg = InitConfig {
        data_dir: std::env::temp_dir().display().to_string(),
        app_version: "test".into(),
        software_pins: true,
        test_without_windows_hello: true,
    }
    .encode_to_vec();
    unsafe { p0_init(cfg.as_ptr(), cfg.len(), None, std::ptr::null_mut()) }
}

#[test]
fn abi_contract() {
    assert_eq!(p0_abi_version(), 2);
    let (tx, rx) = channel::<Vec<u8>>();

    // Calls before init are rejected without invoking the callback.
    assert_eq!(
        call(Op::Ping(PingRequest::default()), &tx),
        P0_E_NOT_INITIALIZED
    );

    assert_eq!(init(), P0_OK);
    assert_eq!(init(), P0_E_ALREADY_INITIALIZED);

    // Ping round trip.
    assert_eq!(
        call(
            Op::Ping(PingRequest {
                payload: "héllo".into()
            }),
            &tx
        ),
        P0_OK
    );
    let resp = Response::decode(&*rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
    match resp.result {
        Some(response::Result::Ping(p)) => assert_eq!(p.payload, "héllo"),
        other => panic!("unexpected {other:?}"),
    }

    // Core info.
    assert_eq!(call(Op::GetCoreInfo(GetCoreInfoRequest {}), &tx), P0_OK);
    let resp = Response::decode(&*rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
    match resp.result {
        Some(response::Result::CoreInfo(info)) => {
            assert_eq!(info.core_version, env!("CARGO_PKG_VERSION"));
            assert!(info.crypto_providers.iter().any(|p| p == "aws-lc-rs"));
        }
        other => panic!("unexpected {other:?}"),
    }

    // Empty request -> INVALID_ARGUMENT error response (callback still fires).
    let empty = Request { op: None }.encode_to_vec();
    let ctx = std::ptr::from_ref(&tx).cast_mut().cast::<c_void>();
    assert_eq!(
        unsafe { p0_call(empty.as_ptr(), empty.len(), Some(on_complete), ctx) },
        P0_OK
    );
    let resp = Response::decode(&*rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
    match resp.result {
        Some(response::Result::Error(e)) => assert_eq!(e.code, ErrorCode::InvalidArgument as i32),
        other => panic!("unexpected {other:?}"),
    }

    // Garbage bytes are a decode error, no callback.
    let junk = [0xffu8, 0xff, 0xff];
    assert_eq!(
        unsafe { p0_call(junk.as_ptr(), junk.len(), Some(on_complete), ctx) },
        P0_E_DECODE
    );
    // Missing callback is rejected.
    assert_eq!(
        unsafe { p0_call(empty.as_ptr(), empty.len(), None, ctx) },
        P0_E_INVALID_ARG
    );

    // Shutdown is idempotent and the core can be re-initialized.
    assert_eq!(p0_shutdown(), P0_OK);
    assert_eq!(p0_shutdown(), P0_OK);
    assert_eq!(init(), P0_OK);
    assert_eq!(p0_shutdown(), P0_OK);

    assert!(rx.try_recv().is_err(), "no stray callbacks");
}
