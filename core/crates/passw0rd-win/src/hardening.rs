//! Process-wide exploit mitigations, applied as the very first thing the shell does in `Main`.
//!
//! Each measure is independent: one failing (e.g. an older OS without a policy) never prevents the
//! others. The caller gets back the mask of measures that were actually applied.

use std::sync::atomic::{AtomicU32, Ordering};

/// Remove the current directory from the DLL search path (DLL planting via a malicious CWD).
pub const DLL_SEARCH: u32 = 1 << 0;
/// Refuse images from remote (UNC) shares or with a low mandatory label; prefer System32 copies.
pub const IMAGE_LOAD: u32 = 1 << 1;
/// Disable legacy extension points (AppInit DLLs, Winsock LSPs, global hooks, legacy IMEs).
pub const EXTENSION_POINTS: u32 = 1 << 2;
/// Raise an exception on any use of an invalid handle instead of silently failing.
pub const STRICT_HANDLES: u32 = 1 << 3;
/// Only load fonts installed in the system fonts directory.
pub const SYSTEM_FONTS_ONLY: u32 = 1 << 4;
/// Arbitrary Code Guard: no executable memory can be created or modified any more. Not in
/// [`DEFAULT`] because a JIT needs dynamic code; the shell adds it when it runs as NativeAOT.
pub const DYNAMIC_CODE: u32 = 1 << 5;
/// Protected DACL on our own process object: other processes of the same user may only query
/// limited information, synchronize and terminate (no VM read/write, no thread injection).
pub const PROCESS_DACL: u32 = 1 << 6;
/// Terminate the process on heap corruption.
pub const HEAP_TERMINATE: u32 = 1 << 7;
/// Replace the process `PATH` with the Windows system directories only, so DLLs resolved through
/// PATH can never come from user-writable folders (e.g. `%USERPROFILE%\.cargo\bin`).
///
/// This stands in for `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)`, which WinUI 3
/// does not tolerate: its lazily loaded resource DLLs (`Microsoft.ui.xaml.resources.*.dll`) stop
/// resolving and `ms-appx:///Microsoft.UI.Xaml/Themes/themeresources.xaml` fails to load.
pub const SANITIZE_PATH: u32 = 1 << 8;
/// Load only DLLs signed by Microsoft from now on (Windows, the Windows App SDK, WebView2). Other
/// programs running as the user can otherwise get a DLL of theirs loaded into Passw0rd through
/// per-user COM registrations or file-explorer add-ons in the Open and Save dialogs. Passw0rd's own
/// `passw0rd_core.dll` is loaded before this applies. Not in [`DEFAULT`]: like [`DYNAMIC_CODE`], the
/// shell adds it for NativeAOT builds only (a JIT runtime maps the app's unsigned assemblies).
///
/// Applying it also turns off Windows' "Bad Image" message boxes for the process
/// (`SEM_FAILCRITICALERRORS`): without that, every DLL the policy refuses shows one, for example
/// the NVIDIA App's overlay hook, which tries to load several times as Passw0rd starts.
pub const MICROSOFT_SIGNED_DLLS: u32 = 1 << 9;
/// No child processes: code that exploits a bug in Passw0rd can't start other programs.
/// Passw0rd's own launches (links, the elevated `reg.exe` for these opt-outs) go through
/// [`crate::shell`], which has Explorer start them. Windows Hello prompts still work under it
/// (both kinds, measured live 2026-11-11); Windows' secure-desktop credential prompt doesn't
/// ([`crate::credui`]), so the shell leaves this out while that setting is on.
pub const NO_CHILD_PROCESSES: u32 = 1 << 10;
/// Don't follow junctions that a non-administrator created (`RedirectionGuard`): a program
/// running as the user can't redirect Passw0rd's file writes (saves, backups, exports) elsewhere by
/// planting a junction in their path.
pub const REDIRECTION_TRUST: u32 = 1 << 11;
/// Side-channel isolation: Passw0rd gets its own security domain for branch prediction (no branch
/// target sharing with other programs, including on the other hyperthread) and its memory pages
/// are never combined with identical pages of other programs.
pub const SIDE_CHANNEL: u32 = 1 << 12;
/// Protected DACLs on Passw0rd's threads, like [`PROCESS_DACL`] on the process. Threads are
/// objects of their own with their own security: without this, any program running as the user
/// can open every thread of Passw0rd to suspend it and read or set its registers
/// (`THREAD_GET_CONTEXT` / `THREAD_SET_CONTEXT`), which is enough to run code inside Passw0rd
/// without ever opening the process. Threads that exist when this applies are changed then; normal
/// threads that start later change their own DACL before running user code (a TLS callback), and
/// OS parallel-loader worker threads that skip thread-attach callbacks are swept on DLL loads and
/// short follow-up timers.
pub const THREAD_DACL: u32 = 1 << 13;
/// Windows' crash and hang reports for Passw0rd leave out heap memory
/// (`WER_FAULT_REPORTING_FLAG_NOHEAP`), which holds decrypted items while a vault is unlocked.
/// Keys are left out of every report anyway (`WerRegisterExcludedMemoryBlock`, passw0rd-secmem).
pub const NO_HEAP_IN_REPORTS: u32 = 1 << 14;

/// Measures enabled by default in release builds, applied first thing in `Main`.
pub const DEFAULT: u32 = DLL_SEARCH
    | SANITIZE_PATH
    | IMAGE_LOAD
    | EXTENSION_POINTS
    | STRICT_HANDLES
    | SYSTEM_FONTS_ONLY
    | PROCESS_DACL
    | HEAP_TERMINATE
    | NO_CHILD_PROCESSES
    | REDIRECTION_TRUST
    | SIDE_CHANNEL
    | THREAD_DACL
    | NO_HEAP_IN_REPORTS;

static APPLIED: AtomicU32 = AtomicU32::new(0);

/// Applies the requested measures and returns the mask of measures that succeeded.
pub fn harden_process(requested: u32) -> u32 {
    let applied = imp::apply(requested);
    APPLIED.fetch_or(applied, Ordering::SeqCst);
    applied
}

/// The current user's SID ("S-1-5-21-..."), for security descriptors and per-user names.
#[cfg(windows)]
pub fn current_user_sid() -> Option<String> {
    imp::current_user_sid()
}

/// Mask of every measure applied so far in this process.
#[must_use]
pub fn applied() -> u32 {
    APPLIED.load(Ordering::SeqCst)
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn apply(_requested: u32) -> u32 {
        0
    }
}

#[cfg(windows)]
mod imp {
    use super::{
        DLL_SEARCH, DYNAMIC_CODE, EXTENSION_POINTS, HEAP_TERMINATE, IMAGE_LOAD,
        MICROSOFT_SIGNED_DLLS, NO_CHILD_PROCESSES, NO_HEAP_IN_REPORTS, PROCESS_DACL,
        REDIRECTION_TRUST, SANITIZE_PATH, SIDE_CHANNEL, STRICT_HANDLES, SYSTEM_FONTS_ONLY,
        THREAD_DACL,
    };
    use crate::sys::{
        SecurityDescriptor, SystemDll, owned_handle, system_directory, wide, wide_to_string,
        windows_directory,
    };
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::sync::atomic::{AtomicIsize, AtomicPtr, AtomicUsize, Ordering};
    use std::sync::{Once, OnceLock};
    use windows_sys::Win32::Foundation::{FILETIME, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, SetKernelObjectSecurity, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
    use windows_sys::Win32::System::ErrorReporting::{
        WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags,
    };
    use windows_sys::Win32::System::LibraryLoader::SetDllDirectoryW;
    use windows_sys::Win32::System::Memory::{
        HeapEnableTerminationOnCorruption, HeapSetInformation,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateThreadpoolTimer, CreateThreadpoolWait, GetCurrentProcess,
        GetCurrentThread, OpenProcessToken, OpenThread, PROCESS_MITIGATION_POLICY,
        PTP_CALLBACK_INSTANCE, PTP_TIMER, PTP_WAIT, ProcessChildProcessPolicy,
        ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy,
        ProcessImageLoadPolicy, ProcessRedirectionTrustPolicy, ProcessSideChannelIsolationPolicy,
        ProcessSignaturePolicy, ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
        SetThreadpoolTimer, SetThreadpoolWait,
    };

    // Bit layouts of the single-DWORD PROCESS_MITIGATION_*_POLICY unions (winnt.h).
    const IMAGE_LOAD_NO_REMOTE: u32 = 1 << 0;
    const IMAGE_LOAD_NO_LOW_LABEL: u32 = 1 << 1;
    const IMAGE_LOAD_PREFER_SYSTEM32: u32 = 1 << 2;
    const EXTENSION_POINT_DISABLE: u32 = 1 << 0;
    const STRICT_HANDLE_RAISE: u32 = 1 << 0;
    const STRICT_HANDLE_PERMANENT: u32 = 1 << 1;
    const FONT_DISABLE_NON_SYSTEM: u32 = 1 << 0;
    const DYNAMIC_CODE_PROHIBIT: u32 = 1 << 0;
    const SIGNATURE_MICROSOFT_ONLY: u32 = 1 << 0;
    const CHILD_PROCESS_NONE: u32 = 1 << 0;
    const REDIRECTION_TRUST_ENFORCE: u32 = 1 << 0;
    // SmtBranchTargetIsolation, IsolateSecurityDomain, DisablePageCombine. Not
    // SpeculativeStoreBypassDisable (an in-process attack, and it slows Argon2) or
    // RestrictCoreSharing.
    const SIDE_CHANNEL_ISOLATION: u32 = (1 << 0) | (1 << 1) | (1 << 2);

    // Process access granted to the owning user: PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
    // | SYNCHRONIZE. Notably absent: PROCESS_VM_READ/WRITE/OPERATION, CREATE_THREAD, DUP_HANDLE.
    const USER_PROCESS_ACCESS: u32 = 0x0000_0001 | 0x0000_1000 | 0x0010_0000;

    // Thread access granted to the owning user: THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE.
    // Notably absent: THREAD_SUSPEND_RESUME, THREAD_GET_CONTEXT / SET_CONTEXT (reading and
    // redirecting a thread), THREAD_SET_INFORMATION, and THREAD_QUERY_INFORMATION (which also
    // opens a thread's impersonation token).
    const USER_THREAD_ACCESS: u32 = 0x0000_0800 | 0x0010_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const DLL_THREAD_ATTACH: u32 = 2;
    const LDR_DLL_NOTIFICATION_REASON_LOADED: u32 = 1;
    // Follow-up sweep delays (ms) after startup or a DLL load to catch `LdrpThreadPool` worker
    // threads that the kernel worker factory finishes spawning asynchronously. Once the burst
    // completes, no timer stays armed while the process is idle.
    const SWEEP_DELAYS_MS: [i64; 3] = [25, 150, 500];

    type LdrDllNotificationFn =
        unsafe extern "system" fn(reason: u32, data: *const c_void, context: *mut c_void);
    type LdrRegisterDllNotificationFn = unsafe extern "system" fn(
        flags: u32,
        notification_function: LdrDllNotificationFn,
        context: *mut c_void,
        cookie: *mut *mut c_void,
    ) -> i32;
    type NtSetEventFn = unsafe extern "system" fn(handle: HANDLE, previous_state: *mut i32) -> i32;

    /// The DACL for Passw0rd's threads once [`THREAD_DACL`] applied (null before). Built once and
    /// never freed: every thread that starts later applies it to itself.
    static THREAD_SD: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static THREAD_WATCHER: Once = Once::new();
    static SWEEP_TIMER: AtomicIsize = AtomicIsize::new(0);
    static SWEEP_STEP: AtomicUsize = AtomicUsize::new(SWEEP_DELAYS_MS.len());
    static NT_SET_EVENT: OnceLock<NtSetEventFn> = OnceLock::new();

    /// A TLS callback: the loader calls every function in the image's `.CRT$XL*` sections (between
    /// the CRT's `.CRT$XLA` and `.CRT$XLZ` markers) for each thread that starts or ends, on that
    /// thread, before the thread runs its own code. This works for a DLL loaded at run time too
    /// (Rust's standard library runs its thread-local destructors the same way, from `.CRT$XLB`).
    #[unsafe(link_section = ".CRT$XLP")]
    #[used]
    static THREAD_CALLBACK: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) =
        on_thread_event;

    unsafe extern "system" fn on_thread_event(_module: *mut c_void, reason: u32, _: *mut c_void) {
        if reason != DLL_THREAD_ATTACH {
            return;
        }
        let sd = THREAD_SD.load(Ordering::Acquire);
        if !sd.is_null() {
            // SAFETY: the current-thread pseudo-handle has full access, WRITE_DAC included; `sd`
            // is the descriptor `protect_threads` built, which is never freed. A failure leaves
            // the thread as it was, so its result is not needed.
            unsafe {
                SetKernelObjectSecurity(
                    GetCurrentThread(),
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    sd,
                );
            }
        }
    }

    pub(super) fn apply(requested: u32) -> u32 {
        let mut applied = 0;
        let mut step = |flag: u32, f: fn() -> bool| {
            if requested & flag != 0 && f() {
                applied |= flag;
            }
        };
        step(HEAP_TERMINATE, heap_terminate_on_corruption);
        step(DLL_SEARCH, remove_cwd_from_dll_search);
        step(SANITIZE_PATH, sanitize_path);
        step(IMAGE_LOAD, || {
            set_policy(
                ProcessImageLoadPolicy,
                IMAGE_LOAD_NO_REMOTE | IMAGE_LOAD_NO_LOW_LABEL | IMAGE_LOAD_PREFER_SYSTEM32,
            )
        });
        step(EXTENSION_POINTS, || {
            set_policy(ProcessExtensionPointDisablePolicy, EXTENSION_POINT_DISABLE)
        });
        step(STRICT_HANDLES, || {
            set_policy(
                ProcessStrictHandleCheckPolicy,
                STRICT_HANDLE_RAISE | STRICT_HANDLE_PERMANENT,
            )
        });
        step(SYSTEM_FONTS_ONLY, || {
            set_policy(ProcessFontDisablePolicy, FONT_DISABLE_NON_SYSTEM)
        });
        step(DYNAMIC_CODE, || {
            set_policy(ProcessDynamicCodePolicy, DYNAMIC_CODE_PROHIBIT)
        });
        step(MICROSOFT_SIGNED_DLLS, || {
            no_bad_image_message_boxes();
            set_policy(ProcessSignaturePolicy, SIGNATURE_MICROSOFT_ONLY)
        });
        step(NO_CHILD_PROCESSES, || {
            set_policy(ProcessChildProcessPolicy, CHILD_PROCESS_NONE)
        });
        step(REDIRECTION_TRUST, || {
            set_policy(ProcessRedirectionTrustPolicy, REDIRECTION_TRUST_ENFORCE)
        });
        step(SIDE_CHANNEL, || {
            set_policy(ProcessSideChannelIsolationPolicy, SIDE_CHANNEL_ISOLATION)
        });
        step(NO_HEAP_IN_REPORTS, || {
            // SAFETY: plain call that sets this process's error-reporting flags.
            unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) >= 0 }
        });
        step(PROCESS_DACL, protect_process_dacl);
        step(THREAD_DACL, protect_threads);
        applied
    }

    /// A DLL refused by the signature policy makes the loader raise a "Bad Image" hard error,
    /// which Windows shows as a message box unless the process's error mode says not to. Programs
    /// started from Explorer or the Start menu get the default mode, which shows them. The load
    /// still just fails either way; only the message box goes. Crash reporting is left alone.
    fn no_bad_image_message_boxes() {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, SetErrorMode,
        };
        // SAFETY: plain calls that read and set the process's error mode.
        unsafe { SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX) };
    }

    fn set_policy(policy: PROCESS_MITIGATION_POLICY, flags: u32) -> bool {
        let value = flags;
        // SAFETY: every policy passed here is documented as a single 32-bit flags union, so a
        // pointer to a u32 with the matching size is a valid lpBuffer/dwLength pair.
        unsafe {
            SetProcessMitigationPolicy(
                policy,
                (&raw const value).cast::<c_void>(),
                size_of::<u32>(),
            ) != 0
        }
    }

    fn heap_terminate_on_corruption() -> bool {
        // SAFETY: a null heap handle selects all heaps for this class; no buffer is required.
        unsafe {
            HeapSetInformation(
                ptr::null_mut(),
                HeapEnableTerminationOnCorruption,
                ptr::null(),
                0,
            ) != 0
        }
    }

    /// `PATH=<System32>;<Windows>;<System32>\Wbem`, built from the real system locations.
    pub(super) fn system_path() -> Option<String> {
        let system = system_directory()?;
        let windows = windows_directory()?;
        Some(format!("{system};{windows};{system}\\Wbem"))
    }

    fn sanitize_path() -> bool {
        let Some(path) = system_path() else {
            return false;
        };
        let name = wide("PATH");
        let value = wide(&path);
        // SAFETY: both strings are NUL-terminated; SetEnvironmentVariableW serializes access to the
        // process environment block itself (unlike std::env::set_var, no Rust-side state is involved).
        unsafe { SetEnvironmentVariableW(name.as_ptr(), value.as_ptr()) != 0 }
    }

    fn remove_cwd_from_dll_search() -> bool {
        let empty: [u16; 1] = [0];
        // SAFETY: an empty, NUL-terminated string removes the current directory from the
        // search path (documented behaviour of SetDllDirectoryW).
        unsafe { SetDllDirectoryW(empty.as_ptr()) != 0 }
    }

    /// A protected DACL (`D:P`, nothing inherited) giving SYSTEM full access (services, WER) and
    /// the user and OWNER RIGHTS only `user_access`. The OWNER RIGHTS entry takes away the
    /// READ_CONTROL | WRITE_DAC an owner would otherwise always have.
    fn user_limited_descriptor(user_access: u32) -> Option<SecurityDescriptor> {
        let user_sid = current_user_sid()?;
        let sddl =
            format!("D:P(A;;GA;;;SY)(A;;{user_access:#x};;;{user_sid})(A;;{user_access:#x};;;OW)");
        SecurityDescriptor::from_sddl(&sddl).ok()
    }

    /// Sets `sd` as the protected DACL of the object `handle` refers to.
    fn set_dacl(handle: HANDLE, sd: PSECURITY_DESCRIPTOR) -> bool {
        // SAFETY: `handle` is open with WRITE_DAC and `sd` is a valid self-relative descriptor.
        unsafe {
            SetKernelObjectSecurity(
                handle,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            ) != 0
        }
    }

    fn protect_process_dacl() -> bool {
        let Some(sd) = user_limited_descriptor(USER_PROCESS_ACCESS) else {
            return false;
        };
        // SAFETY: GetCurrentProcess returns a pseudo-handle with full access, including WRITE_DAC.
        set_dacl(unsafe { GetCurrentProcess() }, sd.as_ptr())
    }

    /// Applies `sd` to every thread currently in this process that does not yet carry it.
    fn sweep_threads(sd: PSECURITY_DESCRIPTOR) -> bool {
        // SAFETY: a snapshot of the threads in the system, owned by `OwnedHandle`.
        let Some(snapshot) =
            (unsafe { owned_handle(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) })
        else {
            return false;
        };
        let pid = std::process::id();
        let mut entry = THREADENTRY32 {
            dwSize: u32::try_from(size_of::<THREADENTRY32>()).unwrap_or(0),
            ..THREADENTRY32::default()
        };
        let mut all = true;
        // SAFETY: `entry` is a THREADENTRY32 with dwSize set, as Thread32First/Next require.
        let mut more =
            unsafe { Thread32First(snapshot.as_raw_handle().cast(), &raw mut entry) } != 0;
        while more {
            if entry.th32OwnerProcessID == pid {
                // Fails for a thread that ended meanwhile, and for one that already carries the
                // protected DACL (which doesn't give the owner WRITE_DAC): both are fine.
                // SAFETY: opens a thread by id; wrapped in `OwnedHandle` immediately.
                let thread = unsafe { owned_handle(OpenThread(WRITE_DAC, 0, entry.th32ThreadID)) };
                if let Some(thread) = thread {
                    all &= set_dacl(thread.as_raw_handle().cast(), sd);
                }
            }
            // SAFETY: as for Thread32First.
            more = unsafe { Thread32Next(snapshot.as_raw_handle().cast(), &raw mut entry) } != 0;
        }
        all
    }

    fn arm_sweep_timer(delay_ms: i64) {
        let timer = SWEEP_TIMER.load(Ordering::Acquire);
        if timer == 0 {
            return;
        }
        // Relative due time in 100 ns intervals (negative per SetThreadpoolTimer).
        let due_100ns = (-(delay_ms * 10_000)).cast_unsigned();
        let due = FILETIME {
            dwLowDateTime: (due_100ns & 0xffff_ffff) as u32,
            dwHighDateTime: (due_100ns >> 32) as u32,
        };
        // SAFETY: `timer` is a valid process-lifetime PTP_TIMER; `due` is valid for the call.
        unsafe {
            SetThreadpoolTimer(timer, &raw const due, 0, 0);
        }
    }

    fn schedule_follow_up_sweeps() {
        SWEEP_STEP.store(1, Ordering::Release);
        arm_sweep_timer(SWEEP_DELAYS_MS[0]);
    }

    unsafe extern "system" fn on_dll_load(reason: u32, _data: *const c_void, context: *mut c_void) {
        if reason != LDR_DLL_NOTIFICATION_REASON_LOADED || context.is_null() {
            return;
        }
        if let Some(&nt_set_event) = NT_SET_EVENT.get() {
            // SAFETY: runs under the Windows loader lock. `context` is the process-lifetime event
            // created in `start_thread_watcher`; `NtSetEvent` is a single syscall that acquires no
            // user-mode locks and preserves the calling thread's last error.
            unsafe {
                nt_set_event(context, ptr::null_mut());
            }
        }
    }

    unsafe extern "system" fn on_dll_load_event(
        _instance: PTP_CALLBACK_INSTANCE,
        context: *mut c_void,
        wait: PTP_WAIT,
        _result: u32,
    ) {
        let sd = THREAD_SD.load(Ordering::Acquire);
        if !sd.is_null() {
            let _ = sweep_threads(sd);
            schedule_follow_up_sweeps();
        }
        // Re-arm for future DLL loads. Because `context` is an auto-reset event, any signal raised
        // while `sweep_threads` ran stays pending and triggers one coalesced follow-up immediately.
        // SAFETY: `wait` and `context` (the auto-reset event) live for the process lifetime.
        unsafe {
            SetThreadpoolWait(wait, context, ptr::null());
        }
    }

    unsafe extern "system" fn on_sweep_timer(
        _instance: PTP_CALLBACK_INSTANCE,
        _context: *mut c_void,
        _timer: PTP_TIMER,
    ) {
        let sd = THREAD_SD.load(Ordering::Acquire);
        if !sd.is_null() {
            let _ = sweep_threads(sd);
        }
        let next = SWEEP_STEP.fetch_add(1, Ordering::AcqRel);
        if let Some(&delay_ms) = SWEEP_DELAYS_MS.get(next) {
            arm_sweep_timer(delay_ms);
        }
    }

    /// Watches DLL loads and schedules short follow-up thread sweeps so worker threads created
    /// with `THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH` (notably Windows' parallel DLL loader pool,
    /// `LdrpThreadPool`, whose `TppWorkerThread` workers skip `DLL_THREAD_ATTACH` and TLS
    /// callbacks) also receive the protected DACL.
    fn start_thread_watcher() {
        THREAD_WATCHER.call_once(|| {
            let Some(ntdll) = SystemDll::load("ntdll.dll") else {
                return;
            };
            // SAFETY: signatures match ntdll's `LdrRegisterDllNotification` and `NtSetEvent`.
            let (Some(register), Some(nt_set_event)) = (unsafe {
                (
                    ntdll.symbol::<LdrRegisterDllNotificationFn>(c"LdrRegisterDllNotification"),
                    ntdll.symbol::<NtSetEventFn>(c"NtSetEvent"),
                )
            }) else {
                return;
            };
            let _ = NT_SET_EVENT.set(nt_set_event);
            // Auto-reset, initially non-signaled event kept for the process lifetime.
            // SAFETY: plain CreateEventW call with null attributes and name.
            let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
            if event.is_null() {
                return;
            }
            // SAFETY: plain CreateThreadpoolTimer call; callback lives for the process lifetime.
            let timer = unsafe {
                CreateThreadpoolTimer(Some(on_sweep_timer), ptr::null_mut(), ptr::null())
            };
            if timer != 0 {
                SWEEP_TIMER.store(timer, Ordering::Release);
            }
            // SAFETY: plain CreateThreadpoolWait call; `event` lives for the process lifetime.
            let wait = unsafe { CreateThreadpoolWait(Some(on_dll_load_event), event, ptr::null()) };
            if wait == 0 {
                return;
            }
            // SAFETY: `wait` and `event` are valid process-lifetime handles.
            unsafe {
                SetThreadpoolWait(wait, event, ptr::null());
            }
            let mut cookie: *mut c_void = ptr::null_mut();
            // SAFETY: `flags` is 0, `on_dll_load` and `event` live for the process lifetime, and
            // `cookie` receives the registration token.
            let _ = unsafe { register(0, on_dll_load, event, &raw mut cookie) };
        });
    }

    /// Gives every thread of the process the protected thread DACL: the threads running now here,
    /// normal later threads through [`THREAD_CALLBACK`], and `SKIP_THREAD_ATTACH` loader workers
    /// through [`start_thread_watcher`].
    fn protect_threads() -> bool {
        if THREAD_SD.load(Ordering::Acquire).is_null() {
            let Some(sd) = user_limited_descriptor(USER_THREAD_ACCESS) else {
                return false;
            };
            if THREAD_SD
                .compare_exchange(
                    ptr::null_mut(),
                    sd.as_ptr(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                // Published for the process lifetime; keep it allocated.
                let _ = sd.into_raw();
            }
        }
        let sd = THREAD_SD.load(Ordering::Acquire);
        // The linker keeps only what code refers to; an observable volatile load keeps `.CRT$XLP`
        // from being stripped under MSVC `/OPT:REF` + fat LTO (same pattern as Rust std).
        // SAFETY: volatile read of an initialized static.
        let _ = unsafe { ptr::from_ref(&THREAD_CALLBACK).read_volatile() };
        start_thread_watcher();
        // Threads that start normally protect themselves in `on_thread_event`; the sweep below
        // covers threads that already existed, and follow-up sweeps catch any parallel-loader
        // worker threads (`LdrpThreadPool`) still spawning asynchronously from startup.
        let ok = sweep_threads(sd);
        schedule_follow_up_sweeps();
        ok
    }

    /// String form (S-1-5-21-...) of the SID the current process token runs as.
    pub(crate) fn current_user_sid() -> Option<String> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: valid current-process pseudo-handle; `token` receives an owned handle.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if opened == 0 {
            return None;
        }
        // SAFETY: `token` is the handle opened above.
        let token = unsafe { owned_handle(token) }?;
        token_user_sid_string(token.as_raw_handle().cast())
    }

    fn token_user_sid_string(token: HANDLE) -> Option<String> {
        let mut needed = 0u32;
        // SAFETY: size query with a null buffer; only `needed` is written.
        unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut needed) };
        if needed == 0 {
            return None;
        }
        // u64 storage keeps the TOKEN_USER header suitably aligned.
        let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        // SAFETY: `buf` provides at least `needed` writable bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &raw mut needed,
            )
        } != 0;
        if !ok {
            return None;
        }
        // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points inside `buf`.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut wide: *mut u16 = ptr::null_mut();
        // SAFETY: `sid` is valid while `buf` lives; `wide` receives a LocalAlloc'd string.
        if unsafe { ConvertSidToStringSidW(sid, &raw mut wide) } == 0 || wide.is_null() {
            return None;
        }
        // SAFETY: `wide` is a NUL-terminated UTF-16 string from ConvertSidToStringSidW, freed below.
        let s = unsafe { wide_to_string(wide) };
        // SAFETY: `wide` was allocated by ConvertSidToStringSidW.
        unsafe { LocalFree(wide.cast()) };
        Some(s)
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::expect_used)]
mod tests {
    // Only side-effect-free helpers are exercised here: applying mitigations or the DACL would
    // permanently change the test runner process. The full set is covered by the shell's tests.

    #[test]
    fn current_user_sid_resolves() {
        let sid = super::imp::current_user_sid().unwrap_or_default();
        assert!(sid.starts_with("S-1-5-"), "unexpected SID {sid:?}");
    }

    #[test]
    fn system_path_contains_only_windows_directories() {
        let path = super::imp::system_path().unwrap_or_default();
        let entries: Vec<&str> = path.split(';').collect();
        assert_eq!(entries.len(), 3, "{path}");
        let windows = std::env::var("SystemRoot")
            .unwrap_or_default()
            .to_lowercase();
        assert!(!windows.is_empty());
        assert!(
            entries
                .iter()
                .all(|e| e.to_lowercase().starts_with(&windows)),
            "{path}"
        );
    }

    #[test]
    fn empty_request_applies_nothing() {
        assert_eq!(super::harden_process(0), 0);
    }

    /// Changes only what Windows' error reports of this test process would contain.
    #[test]
    fn reports_leave_out_the_heap() {
        use windows_sys::Win32::System::ErrorReporting::{
            WER_FAULT_REPORTING_FLAG_NOHEAP, WerGetFlags,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        assert_eq!(
            super::harden_process(super::NO_HEAP_IN_REPORTS),
            super::NO_HEAP_IN_REPORTS
        );
        let mut flags = 0;
        // SAFETY: reads the current process's error-reporting flags into `flags`.
        let hr = unsafe { WerGetFlags(GetCurrentProcess(), &raw mut flags) };
        assert_eq!(hr, 0);
        assert_ne!(flags & WER_FAULT_REPORTING_FLAG_NOHEAP, 0, "{flags:#x}");
    }

    /// Creates a hardware Direct3D 11 device (what WinUI draws with), which loads the graphics
    /// driver's DLLs into the process; returns the HRESULT.
    fn direct3d_device() -> i32 {
        use std::ffi::c_void;
        use windows::core::{IUnknown, Interface};
        type Create = unsafe extern "system" fn(
            *mut c_void,
            i32,
            *mut c_void,
            u32,
            *const i32,
            u32,
            u32,
            *mut *mut c_void,
            *mut i32,
            *mut *mut c_void,
        ) -> i32;
        let dll = crate::sys::SystemDll::load("d3d11.dll").expect("d3d11.dll didn't load");
        // SAFETY: D3D11CreateDevice matches `Create`; on success `device` is an owned COM pointer.
        unsafe {
            let create: Create = dll.symbol(c"D3D11CreateDevice").expect("export");
            let mut device: *mut c_void = std::ptr::null_mut();
            let mut level = 0i32;
            let hr = create(
                std::ptr::null_mut(),
                1, // D3D_DRIVER_TYPE_HARDWARE
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                0,
                7, // D3D11_SDK_VERSION
                &raw mut device,
                &raw mut level,
                std::ptr::null_mut(),
            );
            if !device.is_null() {
                drop(IUnknown::from_raw(device));
            }
            hr
        }
    }

    /// Starts `cmd.exe /c exit` with `parent` as its parent process, the way the administrator
    /// prompt starts an elevated program for the program that asked. Returns the Windows error, or
    /// 0 when it started.
    fn start_with_parent(parent: u32) -> u32 {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::Threading::{
            CREATE_NO_WINDOW, CreateProcessW, DeleteProcThreadAttributeList,
            EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
            LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
            PROCESS_CREATE_PROCESS, PROCESS_INFORMATION, STARTUPINFOEXW, UpdateProcThreadAttribute,
            WaitForSingleObject,
        };
        let system = super::imp::system_path().unwrap_or_default();
        let cmd = system.split(';').next().unwrap_or_default().to_owned() + "\\cmd.exe";
        let app = crate::sys::wide(&cmd);
        let mut line = crate::sys::wide("cmd.exe /c exit");
        // SAFETY: opens parent process; wrapped in `OwnedHandle` immediately.
        let Some(parent_handle) =
            (unsafe { crate::sys::owned_handle(OpenProcess(PROCESS_CREATE_PROCESS, 0, parent)) })
        else {
            return crate::sys::last_error();
        };
        let mut raw_parent: HANDLE = parent_handle.as_raw_handle().cast();
        // SAFETY: standard extended-startup-info process creation; handles are owned by OwnedHandle
        // and the attribute list is deleted before returning.
        unsafe {
            let mut size = 0usize;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &raw mut size);
            let mut buffer = vec![0u64; size.div_ceil(8)];
            let list: LPPROC_THREAD_ATTRIBUTE_LIST = buffer.as_mut_ptr().cast();
            InitializeProcThreadAttributeList(list, 1, 0, &raw mut size);
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_PARENT_PROCESS as usize,
                (&raw mut raw_parent).cast::<c_void>(),
                size_of::<HANDLE>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            let mut info = STARTUPINFOEXW::default();
            info.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
            info.lpAttributeList = list;
            let mut process = PROCESS_INFORMATION::default();
            let ok = CreateProcessW(
                app.as_ptr(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                std::ptr::null(),
                std::ptr::null(),
                &raw const info.StartupInfo,
                &raw mut process,
            );
            let error = if ok == 0 {
                crate::sys::last_error()
            } else {
                let proc = crate::sys::owned_handle(process.hProcess);
                let _thread = crate::sys::owned_handle(process.hThread);
                if let Some(proc) = proc {
                    WaitForSingleObject(proc.as_raw_handle().cast(), 5000);
                }
                0
            };
            DeleteProcThreadAttributeList(list);
            error
        }
    }

    /// The child-process, redirection and side-channel policies apply at run time, and with the
    /// first on, the process can't start programs. Windows also refuses a process that another
    /// program starts with it as the parent (what the administrator prompt does for elevation), so
    /// Passw0rd's own launches have to go through Explorer ([`crate::shell`]).
    // The child reports through stdout, which the parent reads.
    #[allow(clippy::unwrap_used, clippy::print_stdout)]
    #[test]
    fn child_processes_are_refused() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        let wanted = super::NO_CHILD_PROCESSES | super::REDIRECTION_TRUST | super::SIDE_CHANNEL;
        if std::env::var_os("PASSW0RD_CHILD_POLICY_CHILD").is_some() {
            println!("applied={}", super::harden_process(wanted));
            let spawned = Command::new("cmd.exe").args(["/c", "exit"]).status();
            println!(
                "spawn_error={}",
                spawned.err().and_then(|e| e.raw_os_error()).unwrap_or(0)
            );
            // Explorer still starts programs for us: a hidden cmd writes the marker file.
            if let Some(marker) = std::env::var_os("PASSW0RD_SHELL_MARKER") {
                let cmd = super::imp::system_path()
                    .unwrap_or_default()
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
                    + "\\cmd.exe";
                let args = format!("/c echo ok> \"{}\"", marker.to_string_lossy());
                match crate::shell::execute(&cmd, &args, "open", crate::shell::Show::Hidden) {
                    Ok(()) => println!("shell=ok"),
                    Err(crate::shell::ShellError::NoExplorer(e)) => {
                        println!("shell=no_explorer {e}");
                    }
                    Err(e) => println!("shell=failed {e}"),
                }
            }
            println!("pid={}", std::process::id());
            std::io::stdout().flush().unwrap();
            // Stay alive until the parent has tried to start a process under us.
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).unwrap();
            return;
        }
        let marker =
            std::env::temp_dir().join(format!("passw0rd-shell-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hardening::tests::child_processes_are_refused",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PASSW0RD_CHILD_POLICY_CHILD", "1")
            .env("PASSW0RD_SHELL_MARKER", &marker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut seen = String::new();
        let mut pid = None;
        for _ in 0..50 {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            seen.push_str(&line);
            if let Some(p) = line.trim().strip_prefix("pid=") {
                pid = p.parse::<u32>().ok();
                break;
            }
        }
        let pid = pid.unwrap_or_else(|| panic!("the child didn't report: {seen}"));
        let under_child = start_with_parent(pid);
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let _ = child.wait();
        println!("{seen}under_child={under_child}");
        assert!(seen.contains(&format!("applied={wanted}")), "{seen}");
        // ERROR_CHILD_PROCESS_BLOCKED for both (measured 2026-11-11, build 26300).
        assert!(seen.contains("spawn_error=367"), "{seen}");
        assert_eq!(under_child, 367, "{seen}");
        // Without a desktop (a service or CI runner) there's no Explorer to ask.
        if !seen.contains("shell=no_explorer") {
            assert!(seen.contains("shell=ok"), "{seen}");
            let mut written = false;
            for _ in 0..100 {
                if std::fs::read_to_string(&marker).is_ok_and(|s| s.trim() == "ok") {
                    written = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let _ = std::fs::remove_file(&marker);
            assert!(written, "Explorer didn't start the program: {seen}");
        }
    }

    /// Ids of the threads running in process `pid`.
    fn threads_of(pid: u32) -> Vec<u32> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        };
        let mut ids = Vec::new();
        // SAFETY: a thread snapshot walked with a THREADENTRY32 whose dwSize is set.
        unsafe {
            let snapshot = crate::sys::owned_handle(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0))
                .expect("snapshot");
            let mut entry = THREADENTRY32 {
                dwSize: u32::try_from(size_of::<THREADENTRY32>()).unwrap_or(0),
                ..THREADENTRY32::default()
            };
            let mut more = Thread32First(snapshot.as_raw_handle().cast(), &raw mut entry) != 0;
            while more {
                if entry.th32OwnerProcessID == pid {
                    ids.push(entry.th32ThreadID);
                }
                more = Thread32Next(snapshot.as_raw_handle().cast(), &raw mut entry) != 0;
            }
        }
        ids
    }

    /// Opens thread `tid` with `access` and closes it again: Ok, or the Windows error.
    fn open_thread(tid: u32, access: u32) -> Result<(), u32> {
        use windows_sys::Win32::System::Threading::OpenThread;
        // SAFETY: opens a thread by id; dropped immediately via `OwnedHandle`.
        let handle = unsafe { crate::sys::owned_handle(OpenThread(access, 0, tid)) };
        handle.map(|_| ()).ok_or_else(crate::sys::last_error)
    }

    /// Loads Passw0rd's core DLL at run time, as the app does, and applies `wanted` through its
    /// `p0_harden_process` export; returns the applied mask.
    fn harden_through_core_dll(dll: &std::path::Path, wanted: u32) -> u32 {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        type Harden = unsafe extern "C" fn(u32, *mut u32) -> i32;
        let wide: Vec<u16> = dll
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain([0])
            .collect();
        let mut applied = 0u32;
        // SAFETY: loads the DLL by path; `p0_harden_process` has the `Harden` signature
        // (passw0rd-ffi/src/lib.rs) and writes the mask to the pointer it is given.
        unsafe {
            let module = LoadLibraryW(wide.as_ptr());
            assert!(!module.is_null(), "{} didn't load", dll.display());
            let harden: Harden = std::mem::transmute(
                GetProcAddress(module, c"p0_harden_process".as_ptr().cast()).expect("export"),
            );
            assert_eq!(harden(wanted, &raw mut applied), 0);
        }
        applied
    }

    /// Impersonates a copy of the current process token with all privileges disabled (notably
    /// `SeDebugPrivilege`, which elevated CI runners hold and which bypasses process/thread DACLs),
    /// reverting on drop so probes reflect a non-admin process of the same user.
    struct WithoutPrivileges;

    impl WithoutPrivileges {
        fn enter() -> Self {
            use std::os::windows::io::AsRawHandle;
            use std::ptr;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Security::{
                AdjustTokenPrivileges, DuplicateTokenEx, SecurityImpersonation,
                TOKEN_ADJUST_PRIVILEGES, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY,
                TokenImpersonation,
            };
            use windows_sys::Win32::System::Threading::{
                GetCurrentProcess, OpenProcessToken, SetThreadToken,
            };
            let mut proc_token: HANDLE = ptr::null_mut();
            // SAFETY: valid current-process pseudo-handle; `proc_token` is owned below.
            let opened = unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_DUPLICATE | TOKEN_QUERY,
                    &raw mut proc_token,
                )
            };
            assert_ne!(opened, 0);
            // SAFETY: `proc_token` was opened above.
            let proc_token = unsafe { crate::sys::owned_handle(proc_token) }.expect("proc token");
            let mut imp_token: HANDLE = ptr::null_mut();
            // SAFETY: `proc_token` has TOKEN_DUPLICATE; `imp_token` is owned below.
            let dup = unsafe {
                DuplicateTokenEx(
                    proc_token.as_raw_handle().cast(),
                    TOKEN_IMPERSONATE | TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                    ptr::null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &raw mut imp_token,
                )
            };
            assert_ne!(dup, 0);
            // SAFETY: `imp_token` was duplicated above.
            let imp_token = unsafe { crate::sys::owned_handle(imp_token) }.expect("imp token");
            // SAFETY: `imp_token` has TOKEN_ADJUST_PRIVILEGES; DisableAllPrivileges=1 accepts null.
            let adj = unsafe {
                AdjustTokenPrivileges(
                    imp_token.as_raw_handle().cast(),
                    1,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            assert_ne!(adj, 0);
            // SAFETY: null thread handle targets the current thread; `imp_token` is an impersonation token.
            let set = unsafe { SetThreadToken(ptr::null(), imp_token.as_raw_handle().cast()) };
            assert_ne!(set, 0);
            Self
        }
    }

    impl Drop for WithoutPrivileges {
        fn drop(&mut self) {
            // SAFETY: reverts the impersonation token installed on this thread in `enter`.
            unsafe {
                windows_sys::Win32::Security::RevertToSelf();
            }
        }
    }

    /// With the process and thread DACLs on, another program running as the user can't open the
    /// process to read its memory or debug it, nor any of its threads to suspend them or read or
    /// set their registers: neither the threads that ran when the DACLs went on nor ones started
    /// later, the graphics driver's included. The DACLs can't be taken off again, so the process
    /// under test is a child (this test binary, filtered to this test).
    ///
    /// The child applies them twice over, in two runs: through this crate, and through the core
    /// DLL loaded at run time as the app loads it (when the workspace built it after this test
    /// binary; an older DLL wouldn't have the code under test). A DLL's thread callback is the
    /// part that differs.
    // The child reports through stdout, which the parent reads.
    #[allow(clippy::unwrap_used, clippy::print_stdout)]
    #[test]
    fn threads_are_protected() {
        let exe = std::env::current_exe().unwrap();
        let modified = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        let dll = exe
            .parent()
            .and_then(std::path::Path::parent)
            .map(|d| d.join("passw0rd_core.dll"))
            .filter(|d| modified(d).is_some() && modified(d) >= modified(&exe));
        if let Some(mode) = std::env::var_os("PASSW0RD_THREAD_DACL_CHILD") {
            threads_are_protected_in(mode.to_str(), dll.as_deref());
            return;
        }
        threads_are_protected_in(None, None);
        match &dll {
            Some(_) => threads_are_protected_in(Some("parent-dll"), dll.as_deref()),
            None => println!("passw0rd_core.dll is missing or older than this test: not tested"),
        }
    }

    #[allow(clippy::unwrap_used, clippy::print_stdout)]
    fn threads_are_protected_in(mode: Option<&str>, dll: Option<&std::path::Path>) {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        use windows_sys::Win32::System::Diagnostics::Debug::{
            DebugActiveProcess, DebugActiveProcessStop,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenProcess};
        const SUSPEND_RESUME: u32 = 0x0002;
        const GET_CONTEXT: u32 = 0x0008;
        const SET_CONTEXT: u32 = 0x0010;
        const QUERY_LIMITED: u32 = 0x0800;
        const PROCESS_VM_READ: u32 = 0x0010;
        const ACCESS_DENIED: u32 = 5;
        // A thread that ended between the snapshot and the open.
        const INVALID_PARAMETER: u32 = 87;
        let wanted = super::PROCESS_DACL | super::THREAD_DACL;
        let parked_thread = || {
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                // SAFETY: plain call.
                tx.send(unsafe { GetCurrentThreadId() }).unwrap();
                std::thread::park();
            });
            (thread, rx.recv().unwrap())
        };
        if let Some(mode @ ("crate" | "dll")) = mode {
            let applied = if mode == "dll" {
                harden_through_core_dll(dll.expect("the parent found the DLL"), wanted)
            } else {
                super::harden_process(wanted)
            };
            println!("mode={mode} applied={applied}");
            let (later, id) = parked_thread();
            println!("later={id}");
            println!("direct3d={:#x}", direct3d_device());
            println!("pid={}", std::process::id());
            std::io::stdout().flush().unwrap();
            // Stay alive until the parent has tried everything.
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).unwrap();
            later.thread().unpark();
            later.join().unwrap();
            return;
        }
        // Positive control: a privilege-less same-user token still opens an unprotected thread.
        let (own, own_id) = parked_thread();
        {
            let _guard = WithoutPrivileges::enter();
            assert_eq!(
                open_thread(own_id, SUSPEND_RESUME | GET_CONTEXT | SET_CONTEXT),
                Ok(())
            );
        }
        own.thread().unpark();
        own.join().unwrap();

        let child_mode = if mode == Some("parent-dll") {
            "dll"
        } else {
            "crate"
        };
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hardening::tests::threads_are_protected",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PASSW0RD_THREAD_DACL_CHILD", child_mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut seen = String::new();
        let mut pid = None;
        for _ in 0..50 {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            seen.push_str(&line);
            if let Some(p) = line.trim().strip_prefix("pid=") {
                pid = p.parse::<u32>().ok();
                break;
            }
        }
        let pid = pid.unwrap_or_else(|| panic!("the child didn't report: {seen}"));
        let later = seen
            .lines()
            .find_map(|l| l.strip_prefix("later="))
            .and_then(|v| v.trim().parse::<u32>().ok());

        let threads = threads_of(pid);
        let mut opened = Vec::new();
        let mut checked = 0;
        let (vm_read, debug) = {
            // Drop privileges (e.g. SeDebugPrivilege on elevated CI runners, which bypasses DACLs)
            // so the probe reflects a non-admin process of the same user.
            let _guard = WithoutPrivileges::enter();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            for &tid in &threads {
                // The user may still query a thread: that is what Task Manager shows.
                match open_thread(tid, QUERY_LIMITED) {
                    Ok(()) => checked += 1,
                    Err(INVALID_PARAMETER) => continue,
                    Err(e) => opened.push(format!("thread {tid}: query refused ({e})")),
                }
                // A thread the OS or graphics driver just spawned can appear in the snapshot
                // before it runs `LdrInitializeThunk` (normal threads) or before the DLL-load /
                // follow-up sweep catches a `SKIP_THREAD_ATTACH` parallel-loader worker thread
                // (`LdrpThreadPool`). Wait briefly for that window to close, except for `later`
                // which already ran user code to report its id.
                for (name, access) in [
                    ("suspend", SUSPEND_RESUME),
                    ("get context", GET_CONTEXT),
                    ("set context", SET_CONTEXT),
                ] {
                    let mut result = open_thread(tid, access);
                    while Some(tid) != later
                        && result.is_ok()
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        result = open_thread(tid, access);
                    }
                    match result {
                        Err(ACCESS_DENIED | INVALID_PARAMETER) => {}
                        other => opened.push(format!("thread {tid}: {name} {other:?}")),
                    }
                }
            }
            // SAFETY: opens the child's process object; dropped immediately via `OwnedHandle`.
            let vm_read = unsafe { crate::sys::owned_handle(OpenProcess(PROCESS_VM_READ, 0, pid)) }
                .map_or_else(crate::sys::last_error, |_| 0);
            // SAFETY: tries to attach as a debugger; detaches again at once if that worked.
            let debug = unsafe {
                if DebugActiveProcess(pid) == 0 {
                    crate::sys::last_error()
                } else {
                    DebugActiveProcessStop(pid);
                    0
                }
            };
            (vm_read, debug)
        };
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let _ = child.wait();
        println!(
            "{seen}threads={} checked={checked} vm_read={vm_read} debug={debug}",
            threads.len()
        );
        assert!(
            seen.contains(&format!("mode={child_mode} applied={wanted}")),
            "{seen}"
        );
        let later = later.unwrap_or_else(|| panic!("no later thread: {seen}"));
        assert!(
            threads.contains(&later),
            "thread {later} isn't in {threads:?}"
        );
        assert!(
            checked >= 2,
            "only {checked} of {} threads were checked",
            threads.len()
        );
        assert!(opened.is_empty(), "{}", opened.join("\n"));
        assert_eq!(vm_read, ACCESS_DENIED);
        assert_eq!(debug, ACCESS_DENIED);
    }

    /// The signature policy can't be turned off again, so the check runs in a child process (this
    /// test binary, filtered to this test). With it on, an unsigned DLL (Passw0rd's own core, when
    /// the workspace has built it) is refused, while Direct3D still gets the same device as
    /// without the policy, so the graphics driver's DLLs pass.
    ///
    /// The child starts with Windows' default error mode, as Passw0rd does when started from the
    /// Start menu (a shell or test runner usually passes on one that hides message boxes). The
    /// policy must switch the "Bad Image" message boxes off; the child loads nothing unless it did,
    /// so a failure can't put a message box on the screen.
    // The child reports through stdout, which the parent reads.
    #[allow(clippy::unwrap_used, clippy::print_stdout)]
    #[test]
    fn microsoft_signed_dlls_only() {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Diagnostics::Debug::{
            GetErrorMode, SEM_FAILCRITICALERRORS,
        };
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
        use windows_sys::Win32::System::Threading::CREATE_DEFAULT_ERROR_MODE;
        let unsigned = std::env::current_exe()
            .ok()
            .and_then(|e| Some(e.parent()?.parent()?.join("passw0rd_core.dll")))
            .filter(|p| p.exists());
        if std::env::var_os("PASSW0RD_SIGNATURE_CHILD").is_some() {
            // SAFETY: plain calls.
            let before = unsafe { GetErrorMode() };
            assert_eq!(
                super::harden_process(super::MICROSOFT_SIGNED_DLLS),
                super::MICROSOFT_SIGNED_DLLS
            );
            // SAFETY: plain call.
            let after = unsafe { GetErrorMode() };
            println!("error_mode_before={before:#x} error_mode_after={after:#x}");
            if after & SEM_FAILCRITICALERRORS == 0 {
                return;
            }
            println!("direct3d={}", direct3d_device());
            if let Some(path) = unsigned {
                let wide: Vec<u16> = path
                    .as_os_str()
                    .to_string_lossy()
                    .encode_utf16()
                    .chain([0])
                    .collect();
                // SAFETY: plain DLL load by path; it must fail.
                let module = unsafe { LoadLibraryW(wide.as_ptr()) };
                let error = crate::sys::last_error();
                println!("unsigned={} error={error}", module.is_null());
            }
            return;
        }
        let without = direct3d_device();
        // Event times have 100 ns resolution; allow for clock rounding.
        let started = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
            - 1000;
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hardening::tests::microsoft_signed_dlls_only",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PASSW0RD_SIGNATURE_CHILD", "1")
            .creation_flags(CREATE_DEFAULT_ERROR_MODE)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "child failed: {text}");
        let mode = |name: &str| {
            text.split_whitespace()
                .find_map(|w| w.strip_prefix(name))
                .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        };
        let (before, after) = (mode("error_mode_before="), mode("error_mode_after="));
        assert_eq!(
            before.map(|m| m & SEM_FAILCRITICALERRORS),
            Some(0),
            "the child didn't start with the default error mode: {text}"
        );
        assert_ne!(
            after.map_or(0, |m| m & SEM_FAILCRITICALERRORS),
            0,
            "the policy left Bad Image message boxes on: {text}"
        );
        assert!(
            text.contains(&format!("direct3d={without}")),
            "Direct3D changed under the policy (without it: {without:#x}): {text}"
        );
        if let Some(path) = unsigned {
            // ERROR_INVALID_IMAGE_HASH: the image isn't signed at the level the policy requires.
            assert!(text.contains("unsigned=true error=577"), "{text}");
            // Windows logged the refusal for this executable, and the list shows it as unsigned.
            // The event log service writes it some seconds later (about 5 s on 2026-11-11).
            let path = path.to_string_lossy().into_owned();
            let mut listed = None;
            for _ in 0..300 {
                listed = crate::codeintegrity::refused_dlls()
                    .unwrap()
                    .into_iter()
                    .find(|d| d.path.eq_ignore_ascii_case(&path) && d.last_refused_ms >= started);
                if listed.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let listed = listed.unwrap_or_else(|| panic!("{path} isn't listed as refused"));
            assert!(listed.unsigned && listed.publisher.is_empty(), "{listed:?}");
        }
    }
}
