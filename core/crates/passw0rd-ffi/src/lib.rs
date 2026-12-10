//! C ABI of the Passw0rd core.
//!
//! Contract:
//! * Every exported function catches panics and reports [`P0_E_PANIC`] instead of unwinding into
//!   the caller.
//! * `p0_call` takes a protobuf `Request` and, when it returns [`P0_OK`], invokes the completion
//!   callback **exactly once** (from a core worker thread) with an encoded `Response`. The response
//!   buffer is only valid for the duration of the callback and is zeroized afterwards.
//! * Callbacks must not call back into `p0_shutdown`.

mod browser;
mod bw;
mod convert;
mod core;
mod dispatch;
mod hardware;
mod health;
mod icons;
mod interchange;
mod kdbx_settings;
mod limits;
mod local;
mod passkeys;
mod secure_input;
mod sends;
mod settings;
mod ssh;
mod vaults;

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub use crate::core::{CompletionFn, EventFn};

/// Every heap block freed anywhere in the core is wiped first (decrypted documents, serde
/// scratch buffers, Vec/String growth leftovers), not only the values that remember to zeroize.
#[global_allocator]
static ALLOCATOR: passw0rd_secmem::ZeroizingAllocator = passw0rd_secmem::ZeroizingAllocator;

/// Status codes returned by every exported function.
pub type P0Status = i32;
pub const P0_OK: P0Status = 0;
pub const P0_E_INVALID_ARG: P0Status = -1;
pub const P0_E_NOT_INITIALIZED: P0Status = -2;
pub const P0_E_ALREADY_INITIALIZED: P0Status = -3;
pub const P0_E_PANIC: P0Status = -4;
pub const P0_E_DECODE: P0Status = -5;
pub const P0_E_INTERNAL: P0Status = -6;

/// Bumped on any incompatible change to the exported functions or their semantics.
/// v2: SecureInput exports, vault/item/generator operations.
pub const P0_ABI_VERSION: u32 = 2;

fn guard(f: impl FnOnce() -> P0Status) -> P0Status {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(P0_E_PANIC)
}

/// Returns [`P0_ABI_VERSION`]. The shell refuses to run against a mismatched core.
#[unsafe(no_mangle)]
pub extern "C" fn p0_abi_version() -> u32 {
    P0_ABI_VERSION
}

/// The mitigation mask the core recommends for release builds (`passw0rd_win::hardening::DEFAULT`).
#[unsafe(no_mangle)]
pub extern "C" fn p0_hardening_default() -> u32 {
    passw0rd_win::hardening::DEFAULT
}

/// Applies process-wide exploit mitigations (see `passw0rd_win::hardening` for the flag bits).
/// Writes the mask of measures actually applied to `applied` (may be null).
///
/// # Safety
/// `applied` must be null or point to writable memory for a `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn p0_harden_process(requested: u32, applied: *mut u32) -> P0Status {
    guard(|| {
        let mask = passw0rd_win::hardening::harden_process(requested);
        if !applied.is_null() {
            // SAFETY: caller guarantees `applied` is valid for writes when non-null.
            unsafe { applied.write(mask) };
        }
        P0_OK
    })
}

/// Initializes the core with an encoded `InitConfig`. `event_cb` (optional) receives encoded
/// `Event` messages from core threads; `event_ctx` is passed back verbatim.
///
/// # Safety
/// `cfg` must point to `cfg_len` readable bytes (or be null when `cfg_len` is 0). `event_cb` and
/// `event_ctx` must stay valid until `p0_shutdown` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn p0_init(
    cfg: *const u8,
    cfg_len: usize,
    event_cb: Option<EventFn>,
    event_ctx: *mut c_void,
) -> P0Status {
    guard(|| {
        // SAFETY: forwarded caller guarantee.
        let Some(bytes) = (unsafe { input_slice(cfg, cfg_len) }) else {
            return P0_E_INVALID_ARG;
        };
        crate::core::init(bytes, event_cb, event_ctx)
    })
}

/// Submits an encoded `Request`. On [`P0_OK`] the completion callback will be invoked exactly
/// once with the encoded `Response`; on any other status it is never invoked.
///
/// # Safety
/// `req` must point to `req_len` readable bytes. `cb` must be a valid function for the lifetime
/// of the call and `ctx` is passed back verbatim.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn p0_call(
    req: *const u8,
    req_len: usize,
    cb: Option<CompletionFn>,
    ctx: *mut c_void,
) -> P0Status {
    guard(|| {
        let Some(cb) = cb else {
            return P0_E_INVALID_ARG;
        };
        // SAFETY: forwarded caller guarantee.
        let Some(bytes) = (unsafe { input_slice(req, req_len) }) else {
            return P0_E_INVALID_ARG;
        };
        crate::core::submit(bytes, cb, ctx)
    })
}

/// Stops the core: drops all vault sessions (zeroizing their keys) and joins worker threads.
/// Pending calls complete with a `CANCELLED` error. Safe to call more than once.
#[unsafe(no_mangle)]
pub extern "C" fn p0_shutdown() -> P0Status {
    guard(crate::core::shutdown)
}

// ---- SecureInput -----------------------------------------------------------------------------
// Keystroke-level password entry. Lengths returned are character counts (for bullet display);
// negative values mean "no such buffer" or a caught panic.

fn guard_i32(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(P0_E_PANIC)
}

/// Creates an empty buffer and returns its id (never 0).
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_new() -> u64 {
    catch_unwind(secure_input::create).unwrap_or(0)
}

/// Appends one UTF-16 code unit (control characters are ignored).
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_push(id: u64, unit: u16) -> i32 {
    guard_i32(|| secure_input::push(id, unit))
}

/// Removes the last character.
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_pop(id: u64) -> i32 {
    guard_i32(|| secure_input::pop(id))
}

#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_clear(id: u64) -> i32 {
    guard_i32(|| secure_input::clear(id))
}

#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_len(id: u64) -> i32 {
    guard_i32(|| secure_input::len(id))
}

/// Appends the clipboard's text (read by the core directly, first line only).
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_paste(id: u64) -> i32 {
    guard_i32(|| secure_input::paste(id))
}

/// 1 if both buffers hold the same text, 0 if not, negative on error. Constant time.
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_equals(a: u64, b: u64) -> i32 {
    guard_i32(|| secure_input::equals(a, b))
}

/// Wipes and releases a buffer.
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_free(id: u64) -> i32 {
    guard_i32(|| secure_input::free(id))
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
unsafe fn input_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: caller guarantees `ptr` is valid for `len` bytes; checked non-null above.
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}
