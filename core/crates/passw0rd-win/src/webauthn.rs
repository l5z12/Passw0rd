//! Security keys and passkeys through the Windows WebAuthn API (webauthn.dll).
//!
//! Windows shows its own dialog (security key PIN and touch, Windows Hello, a phone), owned by
//! the caller's window, and returns the signed answer. The caller supplies the client data, as
//! browsers do. webauthn.dll is loaded from System32 on first use, so a copy planted next to the
//! app is never picked up; on Windows without the API every call reports `NotAvailable`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerification {
    Required,
    Preferred,
    Discouraged,
}

/// Which authenticators Windows offers when creating a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attachment {
    /// Let the user choose.
    Any,
    /// This device (Windows Hello).
    Platform,
    /// A security key or a phone.
    CrossPlatform,
}

/// COSE algorithm: ECDSA P-256 with SHA-256.
pub const COSE_ES256: i32 = -7;
/// COSE algorithm: RSASSA-PKCS1-v1_5 with SHA-256 (older Windows Hello keys).
pub const COSE_RS256: i32 = -257;

/// A credential the relying party accepts, with its transports as `TRANSPORT_*` flags (0: any).
#[derive(Debug, Clone, Copy)]
pub struct Credential<'a> {
    pub id: &'a [u8],
    pub transports: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct GetAssertion<'a> {
    pub rp_id: &'a str,
    /// Signed as SHA-256 by the authenticator.
    pub client_data_json: &'a [u8],
    /// Empty: any credential for the RP (discoverable credentials).
    pub allow_credentials: &'a [Credential<'a>],
    /// The legacy U2F app id (FIDO U2F keys registered under an app id instead of an RP id).
    pub app_id: Option<&'a str>,
    pub user_verification: UserVerification,
    pub timeout_ms: u32,
    /// A PRF input (`prf.eval.first`); Windows turns it into the hmac-secret salt. Ignored before
    /// API version 4 (the assertion then carries no PRF output).
    pub prf: Option<&'a [u8; 32]>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// The user handle, for discoverable credentials (empty otherwise).
    pub user_id: Vec<u8>,
    /// The authenticator signed for `app_id` instead of the RP id.
    pub used_app_id: bool,
    /// The PRF output for [`GetAssertion::prf`], if the authenticator returned one.
    pub prf: Option<zeroize::Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertion")
            .field("credential_id", &self.credential_id)
            .field("user_id", &self.user_id)
            .field("used_app_id", &self.used_app_id)
            .field("prf", &self.prf.as_ref().map(|_| "<secret>"))
            .finish_non_exhaustive()
    }
}

/// The PRF output length (hmac-secret yields 32 bytes per salt).
pub const PRF_OUTPUT_LEN: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct MakeCredential<'a> {
    pub rp_id: &'a str,
    pub rp_name: &'a str,
    /// The user handle (1 to 64 bytes).
    pub user_id: &'a [u8],
    pub user_name: &'a str,
    pub user_display_name: &'a str,
    /// Signed as SHA-256 by the authenticator.
    pub client_data_json: &'a [u8],
    /// COSE algorithms (`COSE_*`), most preferred first.
    pub algorithms: &'a [i32],
    /// The user's existing credentials: an authenticator that holds one of them is refused.
    pub exclude_credentials: &'a [Credential<'a>],
    pub attachment: Attachment,
    /// Store the credential on the authenticator (a discoverable credential, or passkey).
    pub resident_key: bool,
    pub user_verification: UserVerification,
    pub timeout_ms: u32,
    /// Ask for the PRF extension (hmac-secret), so assertions can yield PRF outputs. Needs API
    /// version 4 (Windows 11 22H2+); ignored before.
    pub prf: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub credential_id: Vec<u8>,
    /// Authenticator data, with the attested credential data (AAGUID, id, COSE public key).
    pub authenticator_data: Vec<u8>,
    /// The CBOR attestation object (`fmt`, `attStmt`, `authData`).
    pub attestation_object: Vec<u8>,
    /// The attestation statement format (`none`, `packed`, `tpm`, ...).
    pub format: String,
    /// The transport used, as a `TRANSPORT_*` flag (0 if Windows does not say).
    pub transport: u32,
    /// Whether the credential is discoverable (`None` if Windows does not say).
    pub resident_key: Option<bool>,
}

/// A passkey stored by Windows Hello (or synced to this device).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformCredential {
    pub id: Vec<u8>,
    pub rp_id: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    /// The user may delete it.
    pub removable: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WebAuthnError {
    #[error("security keys are not supported on this version of Windows")]
    NotAvailable,
    #[error("the security key prompt was cancelled")]
    Cancelled,
    #[error("the security key prompt timed out")]
    TimedOut,
    #[error("no security key or passkey registered for this account was found")]
    NotFound,
    #[error("this security key or passkey is already registered")]
    Exists,
    #[error("invalid security key request: {0}")]
    Invalid(&'static str),
    #[error("security key operation failed: {0}")]
    Failed(String),
}

pub const TRANSPORT_USB: u32 = 0x01;
pub const TRANSPORT_NFC: u32 = 0x02;
pub const TRANSPORT_BLE: u32 = 0x04;
pub const TRANSPORT_INTERNAL: u32 = 0x10;
pub const TRANSPORT_HYBRID: u32 = 0x20;

/// Maps WebAuthn transport names to `TRANSPORT_*` flags; unknown names are ignored.
pub fn transport_mask<S: AsRef<str>>(names: &[S]) -> u32 {
    names.iter().fold(0, |mask, n| {
        mask | match n.as_ref() {
            "usb" => TRANSPORT_USB,
            "nfc" => TRANSPORT_NFC,
            "ble" => TRANSPORT_BLE,
            "internal" => TRANSPORT_INTERNAL,
            "hybrid" | "cable" => TRANSPORT_HYBRID,
            _ => 0,
        }
    })
}

/// The webauthn.dll API version, or `None` if the API is missing.
pub fn api_version() -> Option<u32> {
    imp::api_version()
}

/// Whether Windows Hello can create and use passkeys on this device. Never prompts.
pub fn is_platform_authenticator_available() -> bool {
    imp::is_platform_authenticator_available()
}

/// Asks Windows for an assertion. Shows the system dialog owned by `hwnd` and blocks until the
/// user finishes or cancels it: call from a worker thread, never the UI thread.
pub fn get_assertion(hwnd: isize, request: &GetAssertion<'_>) -> Result<Assertion, WebAuthnError> {
    if request.rp_id.is_empty() || request.client_data_json.is_empty() {
        return Err(WebAuthnError::Invalid("missing RP id or client data"));
    }
    imp::get_assertion(hwnd, request)
}

/// Asks Windows to create a credential. Shows the system dialog owned by `hwnd` and blocks until
/// the user finishes or cancels it: call from a worker thread, never the UI thread.
pub fn make_credential(
    hwnd: isize,
    request: &MakeCredential<'_>,
) -> Result<Attestation, WebAuthnError> {
    if request.rp_id.is_empty() || request.client_data_json.is_empty() {
        return Err(WebAuthnError::Invalid("missing RP id or client data"));
    }
    if request.user_id.is_empty() || request.user_id.len() > 64 {
        return Err(WebAuthnError::Invalid("the user id must be 1 to 64 bytes"));
    }
    if request.algorithms.is_empty() {
        return Err(WebAuthnError::Invalid("no algorithm"));
    }
    imp::make_credential(hwnd, request)
}

/// The passkeys Windows holds, for one RP or all of them. Never prompts.
pub fn platform_credentials(rp_id: Option<&str>) -> Result<Vec<PlatformCredential>, WebAuthnError> {
    imp::platform_credentials(rp_id)
}

/// Deletes a passkey held by Windows Hello.
pub fn delete_platform_credential(id: &[u8]) -> Result<(), WebAuthnError> {
    if id.is_empty() {
        return Err(WebAuthnError::Invalid("empty credential id"));
    }
    imp::delete_platform_credential(id)
}

#[cfg(not(windows))]
mod imp {
    use super::{
        Assertion, Attestation, GetAssertion, MakeCredential, PlatformCredential, WebAuthnError,
    };

    pub(super) fn api_version() -> Option<u32> {
        None
    }
    pub(super) fn is_platform_authenticator_available() -> bool {
        false
    }
    pub(super) fn get_assertion(
        _: isize,
        _: &GetAssertion<'_>,
    ) -> Result<Assertion, WebAuthnError> {
        Err(WebAuthnError::NotAvailable)
    }
    pub(super) fn make_credential(
        _: isize,
        _: &MakeCredential<'_>,
    ) -> Result<Attestation, WebAuthnError> {
        Err(WebAuthnError::NotAvailable)
    }
    pub(super) fn platform_credentials(
        _: Option<&str>,
    ) -> Result<Vec<PlatformCredential>, WebAuthnError> {
        Err(WebAuthnError::NotAvailable)
    }
    pub(super) fn delete_platform_credential(_: &[u8]) -> Result<(), WebAuthnError> {
        Err(WebAuthnError::NotAvailable)
    }
}

#[cfg(windows)]
mod imp {
    use std::ptr;
    use std::sync::OnceLock;

    use super::{
        Assertion, Attachment, Attestation, Credential, GetAssertion, MakeCredential,
        PRF_OUTPUT_LEN, PlatformCredential, UserVerification, WebAuthnError,
    };
    use windows_sys::Win32::Foundation::{HWND, NTE_EXISTS, NTE_NOT_FOUND, NTE_USER_CANCELLED};
    use windows_sys::Win32::Networking::WindowsWebServices::{
        WEBAUTHN_ASSERTION, WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY, WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3,
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6, WEBAUTHN_CLIENT_DATA,
        WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETER,
        WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
        WEBAUTHN_CREDENTIAL_ATTESTATION, WEBAUTHN_CREDENTIAL_DETAILS_LIST, WEBAUTHN_CREDENTIAL_EX,
        WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_LIST,
        WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_GET_CREDENTIALS_OPTIONS,
        WEBAUTHN_GET_CREDENTIALS_OPTIONS_VERSION_1, WEBAUTHN_HASH_ALGORITHM_SHA_256,
        WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES,
        WEBAUTHN_RP_ENTITY_INFORMATION, WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        WEBAUTHN_USER_ENTITY_INFORMATION, WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::{BOOL, HRESULT, PCWSTR};

    /// HRESULT_FROM_WIN32(ERROR_TIMEOUT).
    const E_TIMEOUT: HRESULT = 0x8007_05B4_u32.cast_signed();

    type GetApiVersionFn = unsafe extern "system" fn() -> u32;
    type GetAssertionFn = unsafe extern "system" fn(
        HWND,
        PCWSTR,
        *const WEBAUTHN_CLIENT_DATA,
        *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
        *mut *mut WEBAUTHN_ASSERTION,
    ) -> HRESULT;
    type FreeAssertionFn = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);
    type MakeCredentialFn = unsafe extern "system" fn(
        HWND,
        *const WEBAUTHN_RP_ENTITY_INFORMATION,
        *const WEBAUTHN_USER_ENTITY_INFORMATION,
        *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
        *const WEBAUTHN_CLIENT_DATA,
        *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
        *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
    ) -> HRESULT;
    type FreeAttestationFn = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_ATTESTATION);
    type IsPlatformAvailableFn = unsafe extern "system" fn(*mut BOOL) -> HRESULT;
    type GetPlatformCredentialsFn = unsafe extern "system" fn(
        *const WEBAUTHN_GET_CREDENTIALS_OPTIONS,
        *mut *mut WEBAUTHN_CREDENTIAL_DETAILS_LIST,
    ) -> HRESULT;
    type FreePlatformCredentialsFn =
        unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_DETAILS_LIST);
    type DeletePlatformCredentialFn = unsafe extern "system" fn(u32, *const u8) -> HRESULT;
    type GetErrorNameFn = unsafe extern "system" fn(HRESULT) -> PCWSTR;

    struct Api {
        version: u32,
        get_assertion: GetAssertionFn,
        free_assertion: FreeAssertionFn,
        make_credential: Option<(MakeCredentialFn, FreeAttestationFn)>,
        is_platform_available: Option<IsPlatformAvailableFn>,
        /// API version 4 (Windows 11).
        platform_credentials: Option<(GetPlatformCredentialsFn, FreePlatformCredentialsFn)>,
        delete_platform_credential: Option<DeletePlatformCredentialFn>,
        error_name: Option<GetErrorNameFn>,
    }

    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(load).as_ref()
    }

    /// Looks up an export and casts it to the function pointer type the context expects.
    macro_rules! export {
        ($module:expr, $name:literal) => {
            GetProcAddress($module, concat!($name, "\0").as_ptr())
                .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(f))
        };
    }

    fn load() -> Option<Api> {
        let name: Vec<u16> = "webauthn.dll\0".encode_utf16().collect();
        // SAFETY: `name` is NUL-terminated; the search is restricted to System32. The module is
        // never freed, so the cached function pointers stay valid for the process lifetime.
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return None;
        }
        // SAFETY: `module` is a loaded module and the names are NUL-terminated. Each pointer is
        // cast to the documented signature of that export (webauthn.h), named by the field type.
        unsafe {
            let version: GetApiVersionFn = export!(module, "WebAuthNGetApiVersionNumber")?;
            Some(Api {
                version: version(),
                get_assertion: export!(module, "WebAuthNAuthenticatorGetAssertion")?,
                free_assertion: export!(module, "WebAuthNFreeAssertion")?,
                make_credential: export!(module, "WebAuthNAuthenticatorMakeCredential")
                    .zip(export!(module, "WebAuthNFreeCredentialAttestation")),
                is_platform_available: export!(
                    module,
                    "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable"
                ),
                platform_credentials: export!(module, "WebAuthNGetPlatformCredentialList")
                    .zip(export!(module, "WebAuthNFreePlatformCredentialList")),
                delete_platform_credential: export!(module, "WebAuthNDeletePlatformCredential"),
                error_name: export!(module, "WebAuthNGetErrorName"),
            })
        }
    }

    pub(super) fn api_version() -> Option<u32> {
        api().map(|a| a.version)
    }

    fn wide(s: &str) -> Result<Vec<u16>, WebAuthnError> {
        if s.contains('\0') {
            return Err(WebAuthnError::Invalid("NUL in a string"));
        }
        Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
    }

    fn len32(n: usize) -> Result<u32, WebAuthnError> {
        u32::try_from(n).map_err(|_| WebAuthnError::Invalid("too large"))
    }

    /// Copies `n` bytes at `p` (empty for a null pointer).
    ///
    /// # Safety
    /// `p` must be null or valid for reads of `n` bytes.
    unsafe fn bytes(p: *const u8, n: u32) -> Vec<u8> {
        if p.is_null() || n == 0 {
            return Vec::new();
        }
        // SAFETY: guaranteed by the caller.
        unsafe { std::slice::from_raw_parts(p, n as usize) }.to_vec()
    }

    /// Copies a NUL-terminated UTF-16 string (empty for a null pointer).
    ///
    /// # Safety
    /// `p` must be null or point to a NUL-terminated UTF-16 string.
    unsafe fn string(p: PCWSTR) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: `p` is NUL-terminated, so reading up to the terminator is in bounds.
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        // SAFETY: `len` u16s before the terminator are readable.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
    }

    fn error(api: &Api, hr: HRESULT) -> WebAuthnError {
        match hr {
            NTE_USER_CANCELLED => WebAuthnError::Cancelled,
            NTE_NOT_FOUND => WebAuthnError::NotFound,
            NTE_EXISTS => WebAuthnError::Exists,
            E_TIMEOUT => WebAuthnError::TimedOut,
            _ => {
                // SAFETY: WebAuthNGetErrorName returns a static NUL-terminated string (or null).
                let name = api
                    .error_name
                    .map_or_else(String::new, |f| unsafe { string(f(hr)) });
                WebAuthnError::Failed(format!("{name} (0x{:08X})", hr.cast_unsigned()))
            }
        }
    }

    fn user_verification(uv: UserVerification) -> u32 {
        match uv {
            UserVerification::Required => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            UserVerification::Preferred => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            UserVerification::Discouraged => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        }
    }

    /// Client data for a call. The API takes mutable pointers but only reads through them, so
    /// `json` is an owned copy that must outlive the call.
    fn client_data(json: &mut [u8]) -> Result<WEBAUTHN_CLIENT_DATA, WebAuthnError> {
        Ok(WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: len32(json.len())?,
            pbClientDataJSON: json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        })
    }

    /// A `WEBAUTHN_CREDENTIAL_LIST` and the buffers it points into (moving the vectors keeps
    /// their heap buffers in place).
    struct CredentialList {
        _ids: Vec<Vec<u8>>,
        _entries: Vec<WEBAUTHN_CREDENTIAL_EX>,
        _pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX>,
        list: WEBAUTHN_CREDENTIAL_LIST,
    }

    impl CredentialList {
        fn new(credentials: &[Credential<'_>]) -> Result<Self, WebAuthnError> {
            let mut ids: Vec<Vec<u8>> = credentials.iter().map(|c| c.id.to_vec()).collect();
            let mut entries = Vec::with_capacity(ids.len());
            for (id, c) in ids.iter_mut().zip(credentials) {
                entries.push(WEBAUTHN_CREDENTIAL_EX {
                    dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
                    cbId: len32(id.len())?,
                    pbId: id.as_mut_ptr(),
                    pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                    dwTransports: c.transports,
                });
            }
            let mut pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
                entries.iter_mut().map(ptr::from_mut).collect();
            let list = WEBAUTHN_CREDENTIAL_LIST {
                cCredentials: len32(pointers.len())?,
                ppCredentials: pointers.as_mut_ptr(),
            };
            Ok(Self {
                _ids: ids,
                _entries: entries,
                _pointers: pointers,
                list,
            })
        }

        /// The list, or null when it is empty.
        fn as_mut_ptr(&mut self) -> *mut WEBAUTHN_CREDENTIAL_LIST {
            if self.list.cCredentials == 0 {
                ptr::null_mut()
            } else {
                &raw mut self.list
            }
        }
    }

    pub(super) fn is_platform_authenticator_available() -> bool {
        let Some(f) = api().and_then(|a| a.is_platform_available) else {
            return false;
        };
        let mut available: BOOL = 0;
        // SAFETY: `available` is a valid out pointer for the call.
        let hr = unsafe { f(&raw mut available) };
        hr >= 0 && available != 0
    }

    pub(super) fn get_assertion(
        hwnd: isize,
        r: &GetAssertion<'_>,
    ) -> Result<Assertion, WebAuthnError> {
        let api = api().ok_or(WebAuthnError::NotAvailable)?;
        let rp_id = wide(r.rp_id)?;
        let app_id = r.app_id.map(wide).transpose()?;
        let mut client_data_json = r.client_data_json.to_vec();
        let client_data = client_data(&mut client_data_json)?;
        let mut allow = CredentialList::new(r.allow_credentials)?;
        let mut used_app_id: BOOL = 0;
        // PRF needs options version 6 (API version 4). An owned copy: the API takes mutable
        // pointers but only reads through them.
        let mut prf_input = r
            .prf
            .filter(|_| api.version >= 4)
            .map(|p| zeroize::Zeroizing::new(p.to_vec()));
        let mut prf_salt = WEBAUTHN_HMAC_SECRET_SALT::default();
        let mut prf_values = WEBAUTHN_HMAC_SECRET_SALT_VALUES::default();

        // Version 4 (the API's baseline) has everything else needed: U2F app id and the allow
        // list with transports.
        let mut options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
            dwTimeoutMilliseconds: r.timeout_ms,
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
            dwUserVerificationRequirement: user_verification(r.user_verification),
            pAllowCredentialList: allow.as_mut_ptr(),
            ..Default::default()
        };
        if let Some(a) = &app_id {
            options.pwszU2fAppId = a.as_ptr();
            options.pbU2fAppId = &raw mut used_app_id;
        }
        if let Some(first) = prf_input.as_mut() {
            // Without WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG these are PRF inputs, which
            // Windows hashes into hmac-secret salts as the WebAuthn spec says.
            prf_salt.cbFirst = len32(first.len())?;
            prf_salt.pbFirst = first.as_mut_ptr();
            prf_values.pGlobalHmacSalt = &raw mut prf_salt;
            options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6;
            options.pHmacSecretSaltValues = &raw mut prf_values;
        }

        let mut out: *mut WEBAUTHN_ASSERTION = ptr::null_mut();
        // SAFETY: every pointer in `client_data` and `options` refers to a local that outlives
        // the call; `hwnd` is the caller's window handle (only used as the dialog owner).
        let hr = unsafe {
            (api.get_assertion)(
                hwnd as HWND,
                rp_id.as_ptr(),
                &raw const client_data,
                &raw const options,
                &raw mut out,
            )
        };
        if hr < 0 || out.is_null() {
            return Err(error(api, if hr < 0 { hr } else { NTE_NOT_FOUND }));
        }
        // SAFETY: on success `out` points to an assertion owned by webauthn.dll until freed, and
        // each (pointer, length) pair describes a readable buffer. Fields added after version 1
        // (the PRF output, version 3) are read only when the returned version has them.
        let assertion = unsafe {
            let a = &*out;
            let prf = if prf_input.is_some() && a.dwVersion >= 3 && !a.pHmacSecret.is_null() {
                let s = &*a.pHmacSecret;
                Some(zeroize::Zeroizing::new(bytes(s.pbFirst, s.cbFirst)))
                    .filter(|p| p.len() == PRF_OUTPUT_LEN)
            } else {
                None
            };
            Assertion {
                credential_id: bytes(a.Credential.pbId, a.Credential.cbId),
                authenticator_data: bytes(a.pbAuthenticatorData, a.cbAuthenticatorData),
                signature: bytes(a.pbSignature, a.cbSignature),
                user_id: bytes(a.pbUserId, a.cbUserId),
                used_app_id: used_app_id != 0,
                prf,
            }
        };
        // SAFETY: `out` came from WebAuthNAuthenticatorGetAssertion and is freed exactly once.
        unsafe { (api.free_assertion)(out) };
        if assertion.authenticator_data.len() < 37 || assertion.signature.is_empty() {
            return Err(WebAuthnError::Failed(
                "incomplete answer from Windows".into(),
            ));
        }
        Ok(assertion)
    }

    pub(super) fn make_credential(
        hwnd: isize,
        r: &MakeCredential<'_>,
    ) -> Result<Attestation, WebAuthnError> {
        let api = api().ok_or(WebAuthnError::NotAvailable)?;
        let (make, free) = api.make_credential.ok_or(WebAuthnError::NotAvailable)?;
        let rp_id = wide(r.rp_id)?;
        let rp_name = wide(r.rp_name)?;
        let user_name = wide(r.user_name)?;
        let display_name = wide(r.user_display_name)?;
        let mut user_id = r.user_id.to_vec();
        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: rp_id.as_ptr(),
            pwszName: rp_name.as_ptr(),
            pwszIcon: ptr::null(),
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: len32(user_id.len())?,
            pbId: user_id.as_mut_ptr(),
            pwszName: user_name.as_ptr(),
            pwszIcon: ptr::null(),
            pwszDisplayName: display_name.as_ptr(),
        };
        let mut parameters: Vec<WEBAUTHN_COSE_CREDENTIAL_PARAMETER> = r
            .algorithms
            .iter()
            .map(|&alg| WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: alg,
            })
            .collect();
        let algorithms = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: len32(parameters.len())?,
            pCredentialParameters: parameters.as_mut_ptr(),
        };
        let mut client_data_json = r.client_data_json.to_vec();
        let client_data = client_data(&mut client_data_json)?;
        let mut exclude = CredentialList::new(r.exclude_credentials)?;

        // Version 3 adds the exclude list with transports; version 6 adds PRF.
        let mut options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3,
            dwTimeoutMilliseconds: r.timeout_ms,
            dwAuthenticatorAttachment: match r.attachment {
                Attachment::Any => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
                Attachment::Platform => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
                Attachment::CrossPlatform => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            },
            bRequireResidentKey: r.resident_key.into(),
            dwUserVerificationRequirement: user_verification(r.user_verification),
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            pExcludeCredentialList: exclude.as_mut_ptr(),
            ..Default::default()
        };
        if r.prf && api.version >= 4 {
            options.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6;
            options.bEnablePrf = 1;
        }

        let mut out: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = ptr::null_mut();
        // SAFETY: every pointer in the arguments refers to a local that outlives the call;
        // `hwnd` is the caller's window handle (only used as the dialog owner).
        let hr = unsafe {
            make(
                hwnd as HWND,
                &raw const rp,
                &raw const user,
                &raw const algorithms,
                &raw const client_data,
                &raw const options,
                &raw mut out,
            )
        };
        if hr < 0 || out.is_null() {
            return Err(error(api, if hr < 0 { hr } else { NTE_NOT_FOUND }));
        }
        // SAFETY: on success `out` points to an attestation owned by webauthn.dll until freed;
        // each (pointer, length) pair describes a readable buffer, and fields added after
        // version 1 are read only when the returned version has them.
        let attestation = unsafe {
            let a = &*out;
            Attestation {
                credential_id: bytes(a.pbCredentialId, a.cbCredentialId),
                authenticator_data: bytes(a.pbAuthenticatorData, a.cbAuthenticatorData),
                attestation_object: bytes(a.pbAttestationObject, a.cbAttestationObject),
                format: string(a.pwszFormatType),
                transport: if a.dwVersion >= 3 {
                    a.dwUsedTransport
                } else {
                    0
                },
                resident_key: (a.dwVersion >= 4).then_some(a.bResidentKey != 0),
            }
        };
        // SAFETY: `out` came from WebAuthNAuthenticatorMakeCredential and is freed exactly once.
        unsafe { free(out) };
        // RP id hash, flags, counter, then at least the AAGUID and the id length.
        if attestation.credential_id.is_empty() || attestation.authenticator_data.len() < 55 {
            return Err(WebAuthnError::Failed(
                "incomplete answer from Windows".into(),
            ));
        }
        Ok(attestation)
    }

    pub(super) fn platform_credentials(
        rp_id: Option<&str>,
    ) -> Result<Vec<PlatformCredential>, WebAuthnError> {
        let api = api().ok_or(WebAuthnError::NotAvailable)?;
        let (get, free) = api
            .platform_credentials
            .ok_or(WebAuthnError::NotAvailable)?;
        let rp_id = rp_id.map(wide).transpose()?;
        let options = WEBAUTHN_GET_CREDENTIALS_OPTIONS {
            dwVersion: WEBAUTHN_GET_CREDENTIALS_OPTIONS_VERSION_1,
            pwszRpId: rp_id.as_ref().map_or(ptr::null(), |r| r.as_ptr()),
            bBrowserInPrivateMode: 0,
        };
        let mut out: *mut WEBAUTHN_CREDENTIAL_DETAILS_LIST = ptr::null_mut();
        // SAFETY: `options` and `rp_id` outlive the call; `out` is a valid out pointer.
        let hr = unsafe { get(&raw const options, &raw mut out) };
        if hr == NTE_NOT_FOUND {
            return Ok(Vec::new());
        }
        if hr < 0 || out.is_null() {
            return Err(error(api, if hr < 0 { hr } else { NTE_NOT_FOUND }));
        }
        let mut credentials = Vec::new();
        // SAFETY: on success `out` points to a list owned by webauthn.dll until freed, with
        // `cCredentialDetails` entries; null entries and null RP / user pointers are skipped.
        // Only version 1 fields are read.
        unsafe {
            let list = &*out;
            for i in 0..list.cCredentialDetails as usize {
                let d = *list.ppCredentialDetails.add(i);
                if d.is_null() {
                    continue;
                }
                let d = &*d;
                let (user_id, user_name) = match d.pUserInformation.as_ref() {
                    Some(u) => (bytes(u.pbId, u.cbId), string(u.pwszName)),
                    None => (Vec::new(), String::new()),
                };
                credentials.push(PlatformCredential {
                    id: bytes(d.pbCredentialID, d.cbCredentialID),
                    rp_id: d
                        .pRpInformation
                        .as_ref()
                        .map_or_else(String::new, |r| string(r.pwszId)),
                    user_id,
                    user_name,
                    removable: d.bRemovable != 0,
                });
            }
            free(out);
        }
        Ok(credentials)
    }

    pub(super) fn delete_platform_credential(id: &[u8]) -> Result<(), WebAuthnError> {
        let api = api().ok_or(WebAuthnError::NotAvailable)?;
        let delete = api
            .delete_platform_credential
            .ok_or(WebAuthnError::NotAvailable)?;
        // SAFETY: `id` is valid for reads of its length for the duration of the call.
        let hr = unsafe { delete(len32(id.len())?, id.as_ptr()) };
        if hr < 0 {
            return Err(error(api, hr));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn transports() {
        assert_eq!(
            transport_mask(&["usb", "nfc", "bogus"]),
            TRANSPORT_USB | TRANSPORT_NFC
        );
        assert_eq!(transport_mask::<&str>(&[]), 0);
        assert_eq!(
            transport_mask(&["hybrid", "internal"]),
            TRANSPORT_HYBRID | TRANSPORT_INTERNAL
        );
    }

    fn make_request<'a>(
        rp_id: &'a str,
        user_id: &'a [u8],
        algorithms: &'a [i32],
    ) -> MakeCredential<'a> {
        MakeCredential {
            rp_id,
            rp_name: "Test",
            user_id,
            user_name: "user",
            user_display_name: "User",
            client_data_json: b"{}",
            algorithms,
            exclude_credentials: &[],
            attachment: Attachment::Any,
            resident_key: false,
            user_verification: UserVerification::Discouraged,
            timeout_ms: 1000,
            prf: false,
        }
    }

    #[test]
    fn bad_requests_are_refused_without_a_prompt() {
        let r = GetAssertion {
            rp_id: "",
            client_data_json: b"{}",
            allow_credentials: &[],
            app_id: None,
            user_verification: UserVerification::Discouraged,
            timeout_ms: 1000,
            prf: None,
        };
        assert!(matches!(
            get_assertion(0, &r),
            Err(WebAuthnError::Invalid(_))
        ));

        let es256 = [COSE_ES256];
        for bad in [
            make_request("", b"u", &es256),
            make_request("example.com", b"", &es256),
            make_request("example.com", &[0; 65], &es256),
            make_request("example.com", b"u", &[]),
        ] {
            assert!(matches!(
                make_credential(0, &bad),
                Err(WebAuthnError::Invalid(_))
            ));
        }
        assert!(matches!(
            delete_platform_credential(&[]),
            Err(WebAuthnError::Invalid(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn api_is_present() {
        // webauthn.dll ships with every supported Windows version (10 1903+).
        assert!(api_version().unwrap() >= 1);
        // Never prompts; false on machines without Windows Hello.
        let _ = is_platform_authenticator_available();
    }

    #[cfg(windows)]
    #[test]
    fn platform_credentials_list_without_a_prompt() {
        if api_version().unwrap() < 4 {
            return;
        }
        // An RP nobody registers: the list is empty, and no prompt is shown.
        let found = platform_credentials(Some("no-such-rp.passw0rd.invalid")).unwrap();
        assert!(found.is_empty());
    }
}
