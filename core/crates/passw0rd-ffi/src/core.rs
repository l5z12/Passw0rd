//! Process-global core state: configuration, the tokio runtime and the event sink.

use std::ffi::c_void;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use passw0rd_proto::v1::{Event, InitConfig, PromptExpiredEvent, Request, Response, event};
use prost::Message;
use zeroize::Zeroize;

use crate::dispatch::{self, error_response};
use crate::limits::SecretLimit;
use crate::vaults::Vaults;
use crate::{
    P0_E_ALREADY_INITIALIZED, P0_E_DECODE, P0_E_INTERNAL, P0_E_NOT_INITIALIZED, P0_OK, P0Status,
};
use passw0rd_proto::v1::ErrorCode;

/// Completion callback: `(ctx, response_ptr, response_len)`. The buffer is only valid during the call.
pub type CompletionFn = unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);
/// Event callback: `(ctx, event_ptr, event_len)`. The buffer is only valid during the call.
pub type EventFn = unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);

/// Opaque caller context pointer. The shell owns what it points to and guarantees it may be used
/// from any thread (it is a GCHandle on the C# side).
#[derive(Clone, Copy)]
struct CallerCtx(*mut c_void);
// SAFETY: the pointer is never dereferenced by Rust; it is only handed back to the caller, which
// documents it as thread-agnostic.
unsafe impl Send for CallerCtx {}
// SAFETY: see above; no shared access to the pointee happens on the Rust side.
unsafe impl Sync for CallerCtx {}

struct EventSink {
    cb: EventFn,
    ctx: CallerCtx,
}

/// State shared with request handlers.
pub(crate) struct State {
    events: Option<EventSink>,
    vaults: Mutex<Vaults>,
    /// Approvals ask Windows Hello when it is set up (off only in tests, see InitConfig).
    use_hello: bool,
    /// The copy and reveal limit.
    secret_limit: SecretLimit,
}

impl State {
    /// A state with no event sink over `data_dir`, for unit tests of request handlers.
    #[cfg(test)]
    pub(crate) fn for_tests(data_dir: &std::path::Path) -> Self {
        Self {
            events: None,
            vaults: Mutex::new(Vaults::new(data_dir, false, false)),
            use_hello: false,
            secret_limit: SecretLimit::default(),
        }
    }

    /// Delivers an event to the shell, if it registered a sink.
    pub(crate) fn emit(&self, event: &Event) {
        if let Some(sink) = &self.events {
            deliver(sink.cb, sink.ctx, event.encode_to_vec());
        }
    }

    /// A question the user didn't answer in time is gone: its window closes instead of offering
    /// buttons that no longer do anything.
    pub(crate) fn emit_prompt_expired(&self, request_id: &str) {
        self.emit(&Event {
            event: Some(event::Event::PromptExpired(PromptExpiredEvent {
                request_id: request_id.to_owned(),
            })),
        });
    }

    pub(crate) fn vaults(&self) -> MutexGuard<'_, Vaults> {
        self.vaults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether approvals (SSH requests, login requests) must be confirmed with Windows Hello: it
    /// is set up for this user, or the check failed (then confirming fails and denies). A click
    /// alone could come from another program running as the user (simulated input, UI
    /// Automation); Hello needs the user's face, fingerprint or PIN.
    /// False in test runs (InitConfig.test_without_windows_hello): nothing asks Windows Hello.
    /// Records that an item hands out a secret (copy, reveal, edit, JSON, attachment), or refuses
    /// past the limit (see [`crate::limits`]).
    pub(crate) fn secret_handed_out(
        &self,
        vault_id: &str,
        item_id: &str,
    ) -> Result<(), dispatch::Failure> {
        self.secret_limit.check(vault_id, item_id)
    }

    /// The user allowed more copies and reveals; Windows Hello confirms when it is set up, since
    /// another program could have pressed the button.
    pub(crate) fn allow_more_secrets(&self, hwnd: u64) -> Result<(), dispatch::Failure> {
        self.confirm_with_hello(
            hwnd,
            "Let Passw0rd copy and show more passwords? It paused after secrets from many different items were used in a short time.",
        )?;
        self.secret_limit.reset();
        Ok(())
    }

    pub(crate) fn uses_hello(&self) -> bool {
        self.use_hello
    }

    pub(crate) fn hello_required(&self) -> bool {
        self.use_hello && passw0rd_win::hello::consent_available() != Ok(false)
    }

    /// Confirms `message` with Windows Hello over `hwnd` when [`Self::hello_required`].
    pub(crate) fn confirm_with_hello(
        &self,
        hwnd: u64,
        message: &str,
    ) -> Result<(), dispatch::Failure> {
        if !self.hello_required() {
            return Ok(());
        }
        let _one_at_a_time = hello_prompt();
        passw0rd_win::hello::confirm(hwnd, message).map_err(Into::into)
    }
}

/// Held while a Windows Hello prompt is up, so approvals ask one at a time.
pub(crate) fn hello_prompt() -> MutexGuard<'static, ()> {
    static PROMPT: Mutex<()> = Mutex::new(());
    PROMPT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Core {
    runtime: tokio::runtime::Runtime,
    state: Arc<State>,
}

static CORE: Mutex<Option<Core>> = Mutex::new(None);

fn lock_core() -> MutexGuard<'static, Option<Core>> {
    // A poisoned lock only means a panic happened while holding it; the Option is still coherent.
    CORE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn init(cfg: &[u8], event_cb: Option<EventFn>, event_ctx: *mut c_void) -> P0Status {
    let Ok(config) = InitConfig::decode(cfg) else {
        return P0_E_DECODE;
    };
    let mut guard = lock_core();
    if guard.is_some() {
        return P0_E_ALREADY_INITIALIZED;
    }
    // Fail closed if the crypto provider is broken.
    if passw0rd_crypto::self_test().is_err() {
        return P0_E_INTERNAL;
    }
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("p0-core")
        .enable_all()
        .build()
    else {
        return P0_E_INTERNAL;
    };
    if config.data_dir.trim().is_empty() {
        return P0_E_DECODE;
    }
    let data_dir = std::path::PathBuf::from(&config.data_dir);
    if std::fs::create_dir_all(&data_dir).is_err() {
        return P0_E_INTERNAL;
    }
    // Self-hosted Bitwarden servers: remember the root their TLS chain ends at, as Windows
    // builds it (passw0rd_bitwarden::trust).
    passw0rd_bitwarden::trust::set_root_resolver(|end_entity, intermediates| {
        passw0rd_win::tls::chain_root(end_entity, intermediates).map(|r| (r.spki, r.subject))
    });
    let events = event_cb.map(|cb| EventSink {
        cb,
        ctx: CallerCtx(event_ctx),
    });
    *guard = Some(Core {
        runtime,
        state: Arc::new(State {
            events,
            vaults: Mutex::new(Vaults::new(
                &data_dir,
                !config.software_pins,
                !config.test_without_windows_hello,
            )),
            use_hello: !config.test_without_windows_hello,
            secret_limit: SecretLimit::default(),
        }),
    });
    P0_OK
}

pub(crate) fn submit(req: &[u8], cb: CompletionFn, ctx: *mut c_void) -> P0Status {
    let Ok(request) = Request::decode(req) else {
        return P0_E_DECODE;
    };
    let guard = lock_core();
    let Some(core) = guard.as_ref() else {
        return P0_E_NOT_INITIALIZED;
    };
    let state = Arc::clone(&core.state);
    let completion = Completion {
        cb,
        ctx: CallerCtx(ctx),
        done: false,
    };
    // The handler runs on the blocking pool (Argon2id, file I/O, Hello prompts) in its own task, so
    // a panic inside it is observed as a JoinError and turned into an error response instead of
    // silently dropping the completion.
    let handler = core
        .runtime
        .spawn_blocking(move || dispatch::dispatch(&state, request));
    core.runtime.spawn(async move {
        let response = match handler.await {
            Ok(response) => response,
            Err(e) if e.is_panic() => error_response(ErrorCode::Internal, "internal error"),
            Err(_) => error_response(ErrorCode::Cancelled, "cancelled"),
        };
        completion.complete(&response);
    });
    P0_OK
}

pub(crate) fn shutdown() -> P0Status {
    // Take the core out first so the lock is not held while tasks are torn down (dropping pending
    // tasks fires their CANCELLED completions back into the shell).
    let core = lock_core().take();
    if let Some(core) = core {
        // Lock every vault first so keys are wiped even if a task outlives the timeout.
        core.state.vaults().lock(None);
        core.runtime.shutdown_timeout(Duration::from_secs(5));
    }
    crate::secure_input::clear_all();
    P0_OK
}

/// Guarantees the "exactly once" completion contract: if the task is dropped before completing
/// (runtime shutdown), the caller still receives a CANCELLED response.
struct Completion {
    cb: CompletionFn,
    ctx: CallerCtx,
    done: bool,
}

impl Completion {
    fn complete(mut self, response: &Response) {
        self.done = true;
        deliver(self.cb, self.ctx, response.encode_to_vec());
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if !self.done {
            self.done = true;
            let response = error_response(ErrorCode::Cancelled, "core shut down");
            deliver(self.cb, self.ctx, response.encode_to_vec());
        }
    }
}

fn deliver(
    cb: unsafe extern "C" fn(*mut c_void, *const u8, usize),
    ctx: CallerCtx,
    mut buf: Vec<u8>,
) {
    // SAFETY: the shell registered `cb`/`ctx` and guarantees they stay valid until shutdown
    // returns; `buf` is valid for `buf.len()` bytes for the duration of the call.
    unsafe { cb(ctx.0, buf.as_ptr(), buf.len()) };
    buf.zeroize();
}
