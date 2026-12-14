//! Opening links and starting programs through Explorer.
//!
//! Passw0rd runs with [`crate::hardening::NO_CHILD_PROCESSES`], so it can't start programs itself,
//! and Windows also refuses a process another program starts with Passw0rd as its parent, which is
//! what the administrator prompt does (measured in `hardening::tests::child_processes_are_refused`).
//! Explorer's shell automation object (`IShellDispatch2::ShellExecute`, reached through the
//! desktop's shell view) starts them instead, as Explorer's own children.
//!
//! Code exploiting a bug in Passw0rd could ask Explorer the same way. The restriction stops the
//! usual payloads, which start programs directly; it isn't a sandbox.

/// How the started program's window shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Show {
    Normal,
    Hidden,
}

#[derive(Debug, thiserror::Error)]
pub enum ShellError {
    #[error("Explorer isn't running, so Passw0rd can't open this ({0})")]
    NoExplorer(String),
    #[error("Explorer couldn't open it ({0})")]
    Failed(String),
}

/// Has Explorer open `file` (a program, a document or a URL) with `verb`: `"open"`, or `"runas"`
/// for the administrator prompt. Returns once Explorer has taken the request; the program runs on
/// its own, and Passw0rd gets no handle to it.
///
/// # Errors
/// Explorer isn't running or refused the request.
pub fn execute(file: &str, parameters: &str, verb: &str, show: Show) -> Result<(), ShellError> {
    imp::execute(file, parameters, verb, show)
}

/// The full path of a program in the Windows system folder (`C:\Windows\System32\reg.exe`), from
/// Windows itself rather than an environment variable a launcher could set.
#[must_use]
pub fn system_program(name: &str) -> Option<String> {
    imp::system_directory().map(|d| format!("{d}\\{name}"))
}

#[cfg(not(windows))]
mod imp {
    use super::{ShellError, Show};

    pub(super) fn execute(_: &str, _: &str, _: &str, _: Show) -> Result<(), ShellError> {
        Err(ShellError::NoExplorer("not Windows".into()))
    }

    pub(super) fn system_directory() -> Option<String> {
        None
    }
}

#[cfg(windows)]
mod imp {
    use super::{ShellError, Show};
    use windows::Win32::System::Com::{
        CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IDispatch, IServiceProvider,
    };
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::UI::Shell::{
        CSIDL_DESKTOP, IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellView,
        IShellWindows, SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH,
        ShellWindows,
    };
    use windows::core::{BSTR, Interface};

    const SW_HIDE: i32 = 0;
    const SW_SHOWNORMAL: i32 = 1;

    pub(super) fn system_directory() -> Option<String> {
        crate::sys::system_directory()
    }

    /// Balances `CoInitializeEx` with `CoUninitialize` on the same thread (`!Send`).
    struct ComGuard(std::marker::PhantomData<*const ()>);

    impl ComGuard {
        fn init() -> Result<Self, ShellError> {
            // SAFETY: paired with `CoUninitialize` in `Drop` on this thread.
            unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
                .ok()
                .map(|()| Self(std::marker::PhantomData))
                .map_err(|e| ShellError::Failed(e.message()))
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            // SAFETY: `CoInitializeEx` succeeded on this thread in `ComGuard::init`.
            unsafe { CoUninitialize() };
        }
    }

    pub(super) fn execute(
        file: &str,
        parameters: &str,
        verb: &str,
        show: Show,
    ) -> Result<(), ShellError> {
        let (file, parameters, verb) = (file.to_owned(), parameters.to_owned(), verb.to_owned());
        // A thread of its own, so the caller's COM apartment doesn't matter.
        std::thread::spawn(move || {
            let _com = ComGuard::init()?;
            run(&file, &parameters, &verb, show)
        })
        .join()
        .unwrap_or_else(|_| Err(ShellError::Failed("the launch thread failed".into())))
    }

    fn desktop_shell() -> windows::core::Result<IShellDispatch2> {
        // SAFETY: COM calls on interfaces this thread created; every out value is owned.
        unsafe {
            let windows: IShellWindows =
                CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)?;
            let location = VARIANT::from(i32::try_from(CSIDL_DESKTOP).unwrap_or(0));
            let root = VARIANT::default();
            let mut hwnd = 0i32;
            let desktop: IDispatch = windows.FindWindowSW(
                &raw const location,
                &raw const root,
                SWC_DESKTOP,
                &raw mut hwnd,
                SWFO_NEEDDISPATCH,
            )?;
            let browser: IShellBrowser = desktop
                .cast::<IServiceProvider>()?
                .QueryService(&SID_STopLevelBrowser)?;
            let view: IShellView = browser.QueryActiveShellView()?;
            let background: IDispatch = view.GetItemObject(SVGIO_BACKGROUND)?;
            background
                .cast::<IShellFolderViewDual>()?
                .Application()?
                .cast::<IShellDispatch2>()
        }
    }

    fn run(file: &str, parameters: &str, verb: &str, show: Show) -> Result<(), ShellError> {
        let shell = desktop_shell().map_err(|e| ShellError::NoExplorer(e.message()))?;
        let show = match show {
            Show::Normal => SW_SHOWNORMAL,
            Show::Hidden => SW_HIDE,
        };
        // SAFETY: plain COM call with owned arguments.
        unsafe {
            shell.ShellExecute(
                &BSTR::from(file),
                &VARIANT::from(parameters),
                &VARIANT::from(""),
                &VARIANT::from(verb),
                &VARIANT::from(show),
            )
        }
        .map_err(|e| ShellError::Failed(e.message()))
    }
}
