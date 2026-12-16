//! C ABI of the Passw0rd core.
//!
//! Contract:
//! * Every exported function catches panics and reports [`P0_E_PANIC`] instead of unwinding into
//!   the caller.
//! * `p0_call` takes a protobuf `Request` and, when it returns [`P0_OK`], invokes the completion
//!   callback **exactly once** (from a core worker thread) with an encoded `Response`. The response
//!   buffer is only valid for the duration of the callback and is zeroized afterwards.
//! * Callbacks must not call back into `p0_shutdown`.

#[forbid(unsafe_code)]
mod browser;
#[forbid(unsafe_code)]
mod bw;
#[forbid(unsafe_code)]
mod convert;
#[forbid(unsafe_code)]
mod core;
#[forbid(unsafe_code)]
mod dispatch;
#[forbid(unsafe_code)]
mod hardware;
#[forbid(unsafe_code)]
mod health;
#[forbid(unsafe_code)]
mod icons;
#[forbid(unsafe_code)]
mod interchange;
#[forbid(unsafe_code)]
mod kdbx_settings;
#[forbid(unsafe_code)]
mod limits;
#[forbid(unsafe_code)]
mod local;
#[forbid(unsafe_code)]
mod passkeys;
#[forbid(unsafe_code)]
mod secure_input;
#[forbid(unsafe_code)]
mod sends;
#[forbid(unsafe_code)]
mod settings;
#[forbid(unsafe_code)]
mod ssh;
#[forbid(unsafe_code)]
mod vaults;

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};

use zeroize::Zeroize;

/// Completion callback: `(ctx, response_ptr, response_len)`. The buffer is only valid during the call.
pub type CompletionFn = unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);
/// Event callback: `(ctx, event_ptr, event_len)`. The buffer is only valid during the call.
pub type EventFn = unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);

/// Caller-supplied C callback paired with its opaque context token.
///
/// The shell owns the meaning of `ctx` and guarantees `cb` remains valid and callable from any
/// worker thread for the lifetime established at the FFI call.
#[derive(Clone, Copy)]
pub(crate) struct Callback {
    cb: unsafe extern "C" fn(*mut c_void, *const u8, usize),
    ctx: *mut c_void,
}

// SAFETY: `ctx` is never dereferenced by Rust; it is only handed back to the caller, which
// documents it as thread-agnostic.
unsafe impl Send for Callback {}
// SAFETY: see above; no shared access to the pointee happens on the Rust side.
unsafe impl Sync for Callback {}

impl Callback {
    /// # Safety
    /// `cb` must be safe to call from any worker thread with `ctx` and a valid `(ptr, len)` slice
    /// for the full lifetime of this handle.
    unsafe fn new(
        cb: unsafe extern "C" fn(*mut c_void, *const u8, usize),
        ctx: *mut c_void,
    ) -> Self {
        Self { cb, ctx }
    }

    pub(crate) fn deliver(&self, mut buf: Vec<u8>) {
        // SAFETY: guaranteed by `Callback::new`; `buf` is valid for `buf.len()` bytes during the call.
        unsafe { (self.cb)(self.ctx, buf.as_ptr(), buf.len()) };
        buf.zeroize();
    }
}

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
        // SAFETY: caller guarantees `event_cb` and `event_ctx` stay valid until `p0_shutdown` returns.
        let events = event_cb.map(|cb| unsafe { Callback::new(cb, event_ctx) });
        crate::core::init(bytes, events)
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
        // SAFETY: caller guarantees `cb` and `ctx` stay valid until this completion runs.
        let callback = unsafe { Callback::new(cb, ctx) };
        crate::core::submit(bytes, callback)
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

/// Creates an empty 13×4 grouped recovery-key buffer (returns 0 while secure desktop is active).
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_new_recovery() -> u64 {
    catch_unwind(secure_input::create_recovery).unwrap_or(0)
}

/// Inserts one Crockford base32 UTF-16 code unit into a recovery-key buffer at `(group, pos)`.
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_recovery_insert(id: u64, group: u32, pos: u32, unit: u16) -> i32 {
    guard_i32(|| secure_input::recovery_insert(id, group, pos, unit))
}

/// Deletes one character from a recovery-key buffer (`forward != 0` for Delete, `0` for Backspace).
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_recovery_delete(
    id: u64,
    group: u32,
    pos: u32,
    forward: i32,
) -> i32 {
    guard_i32(|| secure_input::recovery_delete(id, group, pos, forward != 0))
}

/// Pastes the clipboard directly into a recovery-key buffer starting at `start_group`.
#[unsafe(no_mangle)]
pub extern "C" fn p0_secure_input_recovery_paste(id: u64, start_group: u32) -> i32 {
    guard_i32(|| secure_input::recovery_paste(id, start_group))
}

/// Reads a recovery-key group's length (`0..=4`). Only writes ASCII UTF-16 code units into
/// `out_units` when `reveal != 0` and `out_units` is non-null.
///
/// # Safety
/// When `reveal != 0` and `out_units` is non-null, `out_units` must point to 4 writable `u16`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn p0_secure_input_recovery_group(
    id: u64,
    group: u32,
    reveal: i32,
    out_units: *mut u16,
) -> i32 {
    guard_i32(|| {
        let out = if reveal != 0 && !out_units.is_null() {
            // SAFETY: caller guarantees `out_units` points to 4 writable `u16` elements.
            Some(unsafe { &mut *out_units.cast::<[u16; 4]>() })
        } else {
            None
        };
        secure_input::recovery_group(id, group, reveal != 0, out)
    })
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
