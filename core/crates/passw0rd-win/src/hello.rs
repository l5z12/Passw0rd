//! Windows Hello via `KeyCredentialManager` (TPM-backed RSA key, user verification on every use).
//!
//! The vault key is never given to Windows: the user's Hello key signs a random per-vault
//! challenge, and the (deterministic PKCS#1 v1.5) signature is fed into HKDF by the caller. Only
//! someone who passes Hello verification on this device can reproduce it. The signature stays in
//! Rust memory and is wiped after use.

use zeroize::Zeroizing;

/// Name of the Hello key credential owned by this app (one per Windows user).
pub const CREDENTIAL_NAME: &str = "Passw0rd";
/// A second Hello key that only signs browser pairings (docs/BROWSER.md), so approving a pairing
/// never asks the unlock key to sign anything.
pub const PAIRING_CREDENTIAL_NAME: &str = "Passw0rd browser pairing";
/// A third Hello key that only signs security settings (system.proto: SignSettingsRequest).
pub const SETTINGS_CREDENTIAL_NAME: &str = "Passw0rd settings";
/// A fourth Hello key whose signature over a per-device challenge seals the Bitwarden sign-in
/// secrets: "remember me" tokens, trusted-device keys and pending admin requests.
pub const SIGN_IN_CREDENTIAL_NAME: &str = "Passw0rd sign-in";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HelloError {
    #[error("Windows Hello is not set up on this device")]
    NotAvailable,
    #[error("the Windows Hello key on this device is missing")]
    KeyMissing,
    #[error("Windows Hello verification was cancelled")]
    Cancelled,
    #[error("Windows Hello failed: {0}")]
    Failed(String),
}

/// Whether Windows Hello (PIN, face or fingerprint) is configured for this user.
pub fn is_supported() -> Result<bool, HelloError> {
    imp::is_supported()
}

/// Signs `challenge` with the app's Hello key, creating the key on first use. Shows the Windows
/// Hello prompt; blocks until the user completes or cancels it. Call from a worker thread.
///
/// The prompt belongs to Passw0rd's window when one is in the foreground (the user just acted
/// in it), as a dialog over it (Windows 11's `RequestSignForWindowAsync`). Otherwise, or on
/// Windows versions without that call, it opens on its own.
pub fn sign(challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
    imp::sign(CREDENTIAL_NAME, challenge, 0, true)
}

/// Signs `data` (RSASSA-PKCS1-v1_5, SHA-256) with the Hello key credential `name`, creating it
/// on first use. Shows the Windows Hello prompt (owned as [`sign`]'s is); call from a worker thread.
pub fn sign_with(name: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
    imp::sign(name, data, 0, true)
}

/// [`sign_with`], with the prompt owned by `hwnd`: the window whose button asked for it, which
/// need not be in front by then. It must be a window of this process; otherwise (or 0) the prompt
/// is owned as [`sign`]'s is. Windows has no way to set a signing prompt's text, unlike [`confirm`]'s.
pub fn sign_with_window(
    hwnd: u64,
    name: &str,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HelloError> {
    imp::sign(name, data, hwnd, true)
}

/// Like [`sign_with_window`], but requires the Hello key credential `name` to already exist
/// (returns [`HelloError::KeyMissing`] without prompting if it is gone). Used when unlocking a
/// vault, where a newly created key could never unwrap the existing record.
pub fn sign_existing_with_window(
    hwnd: u64,
    name: &str,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HelloError> {
    imp::sign(name, data, hwnd, false)
}

/// The public key (DER PKCS#1 `RSAPublicKey`) of the Hello key credential `name`, without any
/// prompt; `None` if the credential does not exist yet.
pub fn public_key(name: &str) -> Result<Option<Vec<u8>>, HelloError> {
    imp::public_key(name)
}

/// Whether Windows Hello can confirm actions for this user ([`confirm`]), without any prompt.
/// True while Hello is merely busy, so a busy device denies instead of skipping the check.
pub fn consent_available() -> Result<bool, HelloError> {
    imp::consent_available()
}

/// Asks the user to confirm `message` with Windows Hello (face, fingerprint or PIN); `Ok` once
/// they are verified. The prompt shows the message and is owned by `hwnd`, which must be a window
/// of this process; anything else fails without a prompt. Blocks until the user answers, so call
/// it from a worker thread while the window's own thread keeps running.
pub fn confirm(hwnd: u64, message: &str) -> Result<(), HelloError> {
    imp::confirm(hwnd, message)
}

#[cfg(not(windows))]
mod imp {
    use super::HelloError;
    use zeroize::Zeroizing;

    pub(super) fn is_supported() -> Result<bool, HelloError> {
        Ok(false)
    }
    pub(super) fn consent_available() -> Result<bool, HelloError> {
        Ok(false)
    }
    pub(super) fn confirm(_: u64, _: &str) -> Result<(), HelloError> {
        Err(HelloError::NotAvailable)
    }
    pub(super) fn sign(
        _: &str,
        _: &[u8],
        _: u64,
        _: bool,
    ) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        Err(HelloError::NotAvailable)
    }
    pub(super) fn public_key(_: &str) -> Result<Option<Vec<u8>>, HelloError> {
        Err(HelloError::NotAvailable)
    }
}

#[cfg(windows)]
mod imp {
    use super::HelloError;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Security::Credentials::{
        KeyCredential, KeyCredentialCreationOption, KeyCredentialManager,
        KeyCredentialOperationResult, KeyCredentialRetrievalResult, KeyCredentialStatus,
    };
    use windows::Security::Cryptography::Core::CryptographicPublicKeyBlobType;
    use windows::Security::Cryptography::CryptographicBuffer;
    use windows::Storage::Streams::IBuffer;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::WinRT::{
        IUserConsentVerifierInterop, RO_INIT_MULTITHREADED, RoInitialize,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        ASFW_ANY, AllowSetForegroundWindow, FindWindowW, GetForegroundWindow,
        GetWindowThreadProcessId, IsWindow, SetForegroundWindow,
    };
    use windows::core::{
        GUID, HRESULT, HSTRING, IInspectable, IInspectable_Vtbl, IUnknown, Interface, w,
    };
    use windows_future::IAsyncOperation;
    use zeroize::{Zeroize, Zeroizing};

    // Windows 11 (UniversalApiContract 20) lets a desktop app own the Hello prompt. windows-rs
    // 0.62 doesn't project these yet, so they are called through their vtables. IIDs and method
    // order are from Windows.winmd (SDK 10.0.28000): each interface is IInspectable plus one method.

    /// `IKeyCredentialWithWindow`: `RequestSignForWindowAsync(WindowId, IBuffer)`.
    const IID_KEY_CREDENTIAL_WITH_WINDOW: GUID =
        GUID::from_u128(0x050deb3b_b19c_4635_9df6_5650d66c62b1);
    /// `IKeyCredentialManagerCreateWithWindowStatics`:
    /// `RequestCreateForWindowAsync(WindowId, String, KeyCredentialCreationOption)`.
    const IID_KEY_CREDENTIAL_MANAGER_CREATE_WITH_WINDOW: GUID =
        GUID::from_u128(0x30b1b9c9_61ef_43e8_88ac_cc433b38d1a6);

    #[repr(C)]
    struct KeyCredentialWithWindowVtbl {
        base: IInspectable_Vtbl,
        request_sign_for_window_async: unsafe extern "system" fn(
            this: *mut c_void,
            window: u64,
            data: *mut c_void,
            result: *mut *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct KeyCredentialManagerCreateWithWindowVtbl {
        base: IInspectable_Vtbl,
        request_create_for_window_async: unsafe extern "system" fn(
            this: *mut c_void,
            window: u64,
            name: *mut c_void,
            option: i32,
            result: *mut *mut c_void,
        ) -> HRESULT,
    }

    fn failed(e: &windows::core::Error) -> HelloError {
        HelloError::Failed(e.message())
    }

    fn init() {
        // Worker threads may be uninitialized; joining the MTA is idempotent (S_FALSE) and a
        // thread already in an STA keeps working for these calls.
        // SAFETY: plain COM runtime initialization for the calling thread.
        let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
    }

    pub(super) fn is_supported() -> Result<bool, HelloError> {
        init();
        KeyCredentialManager::IsSupportedAsync()
            .and_then(|op| op.join())
            .map_err(|e| failed(&e))
    }

    fn status_error(status: KeyCredentialStatus) -> HelloError {
        match status {
            KeyCredentialStatus::UserCanceled => HelloError::Cancelled,
            KeyCredentialStatus::NotFound | KeyCredentialStatus::SecurityDeviceLocked => {
                HelloError::NotAvailable
            }
            other => HelloError::Failed(format!("status {}", other.0)),
        }
    }

    pub(super) fn public_key(name: &str) -> Result<Option<Vec<u8>>, HelloError> {
        init();
        let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(name))
            .and_then(|op| op.join())
            .map_err(|e| failed(&e))?;
        match opened.Status().map_err(|e| failed(&e))? {
            KeyCredentialStatus::Success => {}
            KeyCredentialStatus::NotFound => return Ok(None),
            other => return Err(status_error(other)),
        }
        let buffer = opened
            .Credential()
            .and_then(|c| {
                c.RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::Pkcs1RsaPublicKey)
            })
            .map_err(|e| failed(&e))?;
        let mut array = windows::core::Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&buffer, &mut array).map_err(|e| failed(&e))?;
        Ok(Some(array.to_vec()))
    }

    fn credential(
        name: &str,
        owner: Option<u64>,
        create_if_missing: bool,
    ) -> Result<KeyCredential, HelloError> {
        let name = HSTRING::from(name);
        let opened = KeyCredentialManager::OpenAsync(&name)
            .and_then(|op| op.join())
            .map_err(|e| failed(&e))?;
        match opened.Status().map_err(|e| failed(&e))? {
            KeyCredentialStatus::Success => opened.Credential().map_err(|e| failed(&e)),
            KeyCredentialStatus::NotFound if !create_if_missing => Err(HelloError::KeyMissing),
            KeyCredentialStatus::NotFound => {
                let created = request_create(&name, owner)
                    .and_then(|op| op.join())
                    .map_err(|e| failed(&e))?;
                match created.Status().map_err(|e| failed(&e))? {
                    KeyCredentialStatus::Success => created.Credential().map_err(|e| failed(&e)),
                    other => Err(status_error(other)),
                }
            }
            other => Err(status_error(other)),
        }
    }

    /// The Hello prompt is hosted by another process; let it take the foreground and nudge it
    /// there, otherwise it can open behind our window.
    fn surface_prompt() {
        // SAFETY: plain call; we are the foreground process when the user starts an unlock.
        let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
        std::thread::spawn(|| {
            for _ in 0..50 {
                // SAFETY: plain window lookup by class name.
                if let Ok(hwnd) = unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), None) }
                    && !hwnd.is_invalid()
                {
                    // SAFETY: plain call on a window handle we just looked up.
                    let _ = unsafe { SetForegroundWindow(hwnd) };
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
    }

    pub(super) fn consent_available() -> Result<bool, HelloError> {
        init();
        let availability = UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.join())
            .map_err(|e| failed(&e))?;
        Ok(matches!(
            availability,
            UserConsentVerifierAvailability::Available
                | UserConsentVerifierAvailability::DeviceBusy
        ))
    }

    /// `hwnd` as a live window of this process, if it is one.
    fn own_window(hwnd: u64) -> Option<HWND> {
        let window = HWND(usize::try_from(hwnd).ok()? as *mut core::ffi::c_void);
        let mut pid = 0u32;
        // SAFETY: plain queries on a window handle; a stale or foreign handle only fails them.
        let alive = unsafe { IsWindow(Some(window)).as_bool() }
            && unsafe { GetWindowThreadProcessId(window, Some(&raw mut pid)) } != 0;
        (alive && pid == std::process::id()).then_some(window)
    }

    /// `Windows.UI.WindowId` of `hwnd`, from windows.ui.dll's `GetWindowIdFromWindow`
    /// (windows.ui.interop.h). It is looked up at run time: Windows 10 lacks it, and a static
    /// import would keep this DLL from loading there.
    pub(super) fn window_id(hwnd: HWND) -> Option<u64> {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        };
        type GetWindowIdFromWindow = unsafe extern "system" fn(HWND, *mut u64) -> HRESULT;
        static LOOKUP: OnceLock<Option<GetWindowIdFromWindow>> = OnceLock::new();
        let get = (*LOOKUP.get_or_init(|| {
            let dll: Vec<u16> = "windows.ui.dll\0".encode_utf16().collect();
            // SAFETY: loads a System32 DLL by name (it stays loaded for the process's lifetime).
            let module = unsafe {
                LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if module.is_null() {
                return None;
            }
            // SAFETY: plain export lookup on the module just loaded.
            let export =
                unsafe { GetProcAddress(module, c"GetWindowIdFromWindow".as_ptr().cast()) }?;
            // SAFETY: the export has this signature (windows.ui.interop.h); WindowId is one UINT64.
            Some(unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, GetWindowIdFromWindow>(
                    export,
                )
            })
        }))?;
        let mut id = 0u64;
        // SAFETY: `get` is GetWindowIdFromWindow; `id` is a valid out parameter.
        unsafe { get(hwnd, &raw mut id) }.is_ok().then_some(id)
    }

    /// The `WindowId` a Hello prompt should belong to: `hwnd` when it is a window of this process
    /// (the one the user answered in), else the foreground window when it is one of ours (the user
    /// just acted in it). `None` when neither: the prompt then opens on its own.
    fn prompt_owner(hwnd: u64) -> Option<u64> {
        let window = own_window(hwnd).or_else(|| {
            // SAFETY: plain call.
            let foreground = unsafe { GetForegroundWindow() };
            own_window(foreground.0 as usize as u64)
        })?;
        window_id(window)
    }

    /// `object` queried for `iid` (released when dropped), or `None` if it doesn't implement it.
    fn query(object: &impl Interface, iid: &GUID) -> Option<IUnknown> {
        let mut raw = ptr::null_mut();
        // SAFETY: plain QueryInterface; on success `raw` holds a reference we now own.
        unsafe { object.query(iid, &raw mut raw) }.ok().ok()?;
        // SAFETY: an owned, non-null interface pointer, released by IUnknown's Drop.
        Some(unsafe { IUnknown::from_raw(raw) })
    }

    /// `cred.RequestSignAsync`, owned by `owner` (a `WindowId`) where Windows can do that.
    fn request_sign(
        cred: &KeyCredential,
        data: &IBuffer,
        owner: Option<u64>,
    ) -> windows::core::Result<IAsyncOperation<KeyCredentialOperationResult>> {
        if let Some(window) = owner
            && let Some(with_window) = query(cred, &IID_KEY_CREDENTIAL_WITH_WINDOW)
        {
            let this = with_window.as_raw();
            // SAFETY: `this` answered QueryInterface for IKeyCredentialWithWindow, whose vtable
            // is IInspectable's followed by RequestSignForWindowAsync.
            let vtbl = unsafe { &**this.cast::<*const KeyCredentialWithWindowVtbl>() };
            let mut op = ptr::null_mut();
            // SAFETY: arguments as the method declares them; `data` stays alive for the call.
            unsafe {
                (vtbl.request_sign_for_window_async)(this, window, data.as_raw(), &raw mut op)
            }
            .ok()?;
            // SAFETY: on success `op` is an owned IAsyncOperation<KeyCredentialOperationResult>.
            return Ok(unsafe { IAsyncOperation::from_raw(op) });
        }
        cred.RequestSignAsync(data)
    }

    /// `KeyCredentialManager.RequestCreateAsync(name, FailIfExists)`, owned like [`request_sign`].
    fn request_create(
        name: &HSTRING,
        owner: Option<u64>,
    ) -> windows::core::Result<IAsyncOperation<KeyCredentialRetrievalResult>> {
        if let Some(window) = owner
            && let Ok(factory) = windows::core::factory::<KeyCredentialManager, IInspectable>()
            && let Some(statics) = query(&factory, &IID_KEY_CREDENTIAL_MANAGER_CREATE_WITH_WINDOW)
        {
            let this = statics.as_raw();
            // SAFETY: `this` answered QueryInterface for
            // IKeyCredentialManagerCreateWithWindowStatics: IInspectable, then this one method.
            let vtbl = unsafe { &**this.cast::<*const KeyCredentialManagerCreateWithWindowVtbl>() };
            let mut op = ptr::null_mut();
            // SAFETY: arguments as the method declares them. The HSTRING is passed by its handle
            // (an in-parameter: the callee doesn't take ownership), as windows-rs passes them.
            unsafe {
                (vtbl.request_create_for_window_async)(
                    this,
                    window,
                    std::mem::transmute_copy::<HSTRING, *mut c_void>(name),
                    KeyCredentialCreationOption::FailIfExists.0,
                    &raw mut op,
                )
            }
            .ok()?;
            // SAFETY: on success `op` is an owned IAsyncOperation<KeyCredentialRetrievalResult>.
            return Ok(unsafe { IAsyncOperation::from_raw(op) });
        }
        KeyCredentialManager::RequestCreateAsync(name, KeyCredentialCreationOption::FailIfExists)
    }

    pub(super) fn confirm(hwnd: u64, message: &str) -> Result<(), HelloError> {
        init();
        let window = own_window(hwnd).ok_or_else(|| {
            HelloError::Failed("there is no Passw0rd window to show the prompt over".into())
        })?;
        let interop = windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
            .map_err(|e| failed(&e))?;
        surface_prompt();
        // SAFETY: `window` is a live window of this process and the message a valid HSTRING; the
        // interop returns the IAsyncOperation that UserConsentVerifier documents.
        let op: IAsyncOperation<UserConsentVerificationResult> =
            unsafe { interop.RequestVerificationForWindowAsync(window, &HSTRING::from(message)) }
                .map_err(|e| failed(&e))?;
        match op.join().map_err(|e| failed(&e))? {
            UserConsentVerificationResult::Verified => Ok(()),
            UserConsentVerificationResult::Canceled => Err(HelloError::Cancelled),
            UserConsentVerificationResult::DeviceNotPresent
            | UserConsentVerificationResult::NotConfiguredForUser
            | UserConsentVerificationResult::DisabledByPolicy => Err(HelloError::NotAvailable),
            UserConsentVerificationResult::DeviceBusy => {
                Err(HelloError::Failed("it is busy with another request".into()))
            }
            UserConsentVerificationResult::RetriesExhausted => {
                Err(HelloError::Failed("too many failed attempts".into()))
            }
            other => Err(HelloError::Failed(format!("result {}", other.0))),
        }
    }

    pub(super) fn sign(
        name: &str,
        challenge: &[u8],
        hwnd: u64,
        create_if_missing: bool,
    ) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        init();
        if !is_supported()? {
            return Err(HelloError::NotAvailable);
        }
        // Chosen once: creating the key shows a prompt of its own, which is in front afterwards.
        let owner = prompt_owner(hwnd);
        let cred = if create_if_missing {
            surface_prompt();
            credential(name, owner, true)?
        } else {
            // Opening an existing credential shows no UI; avoid surfacing if the key is missing.
            let c = credential(name, owner, false)?;
            surface_prompt();
            c
        };
        let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(|e| failed(&e))?;
        let result = request_sign(&cred, &data, owner)
            .and_then(|op| op.join())
            .map_err(|e| failed(&e))?;
        match result.Status().map_err(|e| failed(&e))? {
            KeyCredentialStatus::Success => {}
            KeyCredentialStatus::NotFound => return Err(HelloError::KeyMissing),
            other => return Err(status_error(other)),
        }
        let sig = result.Result().map_err(|e| failed(&e))?;
        let mut array = windows::core::Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&sig, &mut array).map_err(|e| failed(&e))?;
        let out = Zeroizing::new(array.to_vec());
        array.as_mut().zeroize();
        Ok(out)
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::expect_used)]
mod tests {
    /// Querying support never shows UI; it must succeed whether or not Hello is configured.
    #[test]
    fn support_query_succeeds() {
        assert!(super::is_supported().is_ok());
    }

    /// Checking whether Hello can confirm actions never shows UI.
    #[test]
    fn consent_query_succeeds() {
        assert!(super::consent_available().is_ok());
    }

    /// The prompt needs a window of this process; other handles fail before anything is shown.
    #[test]
    fn confirm_refuses_foreign_windows() {
        // SAFETY: plain call.
        let desktop = unsafe { windows::Win32::UI::WindowsAndMessaging::GetDesktopWindow() };
        for hwnd in [0, desktop.0 as usize as u64] {
            assert!(matches!(
                super::confirm(hwnd, "Passw0rd test: this must not be shown"),
                Err(super::HelloError::Failed(_))
            ));
        }
    }

    /// Shows a real Windows Hello prompt with a message, over a window of its own, so it only runs
    /// with PASSW0RD_HELLO_LIVE=1. Confirm it to pass.
    #[test]
    fn live_confirm_shows_the_message() {
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            CW_USEDEFAULT, CreateWindowExW, DispatchMessageW, IsWindow, MSG, PM_REMOVE,
            PeekMessageW, PostMessageW, TranslateMessage, WINDOW_EX_STYLE, WM_CLOSE,
            WS_OVERLAPPEDWINDOW, WS_VISIBLE,
        };
        use windows::core::w;
        if std::env::var_os("PASSW0RD_HELLO_LIVE").is_none()
            || super::consent_available() != Ok(true)
        {
            return;
        }
        restrict_if_asked();
        // The window's thread keeps pumping messages while the prompt is up, as the app's does.
        let (tx, rx) = std::sync::mpsc::channel();
        let pump = std::thread::spawn(move || {
            // SAFETY: creates a plain window of the predefined STATIC class on this thread.
            let hwnd = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("STATIC"),
                    w!("Passw0rd test window"),
                    WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                    CW_USEDEFAULT,
                    CW_USEDEFAULT,
                    480,
                    240,
                    None,
                    None,
                    None,
                    None,
                )
            }
            .expect("test window");
            let _ = tx.send(hwnd.0 as usize);
            let mut msg = MSG::default();
            // SAFETY: the usual message loop for the window created above, on its own thread.
            unsafe {
                while IsWindow(Some(hwnd)).as_bool() {
                    while PeekMessageW(&raw mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                        let _ = TranslateMessage(&raw const msg);
                        DispatchMessageW(&raw const msg);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
            }
        });
        let hwnd = rx.recv().expect("window handle");
        let result = super::confirm(
            hwnd as u64,
            "Passw0rd test: confirm with Windows Hello to pass this test.",
        );
        // SAFETY: posts WM_CLOSE to the test window, which then destroys itself.
        let _ = unsafe {
            PostMessageW(
                Some(HWND(hwnd as *mut core::ffi::c_void)),
                WM_CLOSE,
                WPARAM(0),
                LPARAM(0),
            )
        };
        let _ = pump.join();
        assert_eq!(result, Ok(()));
    }

    /// Prompt ownership needs the `WindowId` of a window of this process (no UI involved). On
    /// Windows 10, which lacks GetWindowIdFromWindow, prompts stay unowned and this is `None`.
    #[test]
    fn own_window_maps_to_a_window_id() {
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WINDOW_STYLE,
        };
        use windows::core::w;
        // SAFETY: creates a hidden window of the predefined STATIC class on this thread.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("Passw0rd test window"),
                WINDOW_STYLE(0),
                0,
                0,
                10,
                10,
                None,
                None,
                None,
                None,
            )
        }
        .expect("test window");
        let id = super::imp::window_id(hwnd);
        // SAFETY: destroys the window created above, on its own thread.
        let _ = unsafe { DestroyWindow(hwnd) };
        // Wherever Windows has the export, a window of ours must map to an id.
        let dll: Vec<u16> = "windows.ui.dll\0".encode_utf16().collect();
        // SAFETY: plain loader calls on a System32 DLL.
        let exported = unsafe {
            use windows_sys::Win32::System::LibraryLoader::{
                GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
            };
            let module = LoadLibraryExW(
                dll.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            !module.is_null()
                && GetProcAddress(module, c"GetWindowIdFromWindow".as_ptr().cast()).is_some()
        };
        if exported {
            assert!(matches!(id, Some(v) if v != 0), "no WindowId: {id:?}");
        } else {
            assert_eq!(id, None);
        }
    }

    /// Opening a credential never shows UI; a missing one has no public key.
    #[test]
    fn missing_credential_has_no_public_key() {
        if super::is_supported() == Ok(true) {
            assert_eq!(
                super::public_key("Passw0rd test: no such credential"),
                Ok(None)
            );
        }
    }

    /// Signing with a missing existing credential returns KeyMissing without prompting.
    #[test]
    fn missing_existing_credential_returns_key_missing() {
        if super::is_supported() == Ok(true) {
            assert_eq!(
                super::sign_existing_with_window(0, "Passw0rd test: no such credential", b"test"),
                Err(super::HelloError::KeyMissing)
            );
        }
    }

    /// `PASSW0RD_LIVE_RESTRICTED=1`: the live tests first take away the process's right to start
    /// programs, as the app does (`hardening::NO_CHILD_PROCESSES`). It can't be undone, so run
    /// only the live tests in that process.
    fn restrict_if_asked() {
        if std::env::var_os("PASSW0RD_LIVE_RESTRICTED").is_some() {
            let restricted = crate::hardening::NO_CHILD_PROCESSES;
            assert_eq!(crate::hardening::harden_process(restricted), restricted);
        }
    }

    /// Shows real Windows Hello prompts (creating a test key, then signing), so it only runs
    /// with PASSW0RD_HELLO_LIVE=1. Checks what browser pairing relies on: Hello signs
    /// RSASSA-PKCS1-v1_5 / SHA-256, and the PKCS#1 public key read without a prompt verifies it.
    /// The test key is deleted afterwards.
    #[test]
    fn live_signature_verifies_with_public_key() {
        if std::env::var_os("PASSW0RD_HELLO_LIVE").is_none() || super::is_supported() != Ok(true) {
            return;
        }
        restrict_if_asked();
        let name = "Passw0rd test: pairing signature";
        let message = b"passw0rd-browser-pairing-v1\0test";
        let sig = super::sign_with(name, message).map(|s| s.to_vec());
        let public = super::public_key(name);
        let _ = windows::Security::Credentials::KeyCredentialManager::DeleteAsync(
            &windows::core::HSTRING::from(name),
        )
        .and_then(|op| op.join());
        let sig = sig.unwrap_or_else(|e| panic!("sign: {e}"));
        let public = public
            .unwrap_or_else(|e| panic!("public key: {e}"))
            .unwrap_or_default();
        let check = |m: &[u8]| {
            aws_lc_rs::signature::UnparsedPublicKey::new(
                &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
                &public,
            )
            .verify(m, &sig)
            .is_ok()
        };
        assert!(
            check(message),
            "signature doesn't verify ({} byte key)",
            public.len()
        );
        assert!(!check(b"something else"));
    }
}
