//! Windows 11's passkey provider API ("plugin authenticators", `webauthnplugin.h`).
//!
//! A passkey manager registers itself with Windows under a COM class ID; once the user turns it
//! on (Settings › Accounts › Passkeys › Advanced options), Windows offers it next to Windows
//! Hello and sends it the browser's CTAP2 requests, signed with a key only Windows holds. This
//! module wraps the webauthn.dll side: registration and state, the passkey list Windows shows for
//! autofill, Windows Hello user verification for the provider, decoding requests and encoding
//! responses. The COM server itself lives in the app.
//!
//! The functions are looked up in System32's webauthn.dll at run time; on Windows without them
//! every call reports [`PluginError::Unavailable`].

/// Whether the user turned the provider on in Windows' settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Disabled,
    Enabled,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PluginError {
    #[error("this version of Windows has no passkey provider support")]
    Unavailable,
    #[error("Passw0rd is not registered as a passkey provider")]
    NotRegistered,
    #[error("the Windows Hello prompt was cancelled")]
    Cancelled,
    #[error("invalid passkey request: {0}")]
    Invalid(&'static str),
    #[error("{0} failed: 0x{1:08X}")]
    Failed(&'static str, u32),
}

/// What Windows shows about the provider.
#[derive(Debug, Clone, Copy)]
pub struct Details<'a> {
    pub name: &'a str,
    /// The provider's COM class ID.
    pub clsid: u128,
    /// The provider's own relying party ID (for WebAuthn calls the provider itself makes).
    /// Windows refuses a registration without one (NTE_INVALID_PARAMETER).
    pub rp_id: &'a str,
    /// SVG logos, base64-encoded.
    pub light_logo: Option<&'a str>,
    pub dark_logo: Option<&'a str>,
    /// CTAP2 `authenticatorGetInfo` (CBOR).
    pub authenticator_info: &'a [u8],
}

/// A passkey Windows may list for autofill (no secrets: IDs and names only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
}

/// A decoded CTAP2 `authenticatorMakeCredential` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MakeCredentialRequest {
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub client_data_hash: Vec<u8>,
    /// COSE algorithms the relying party accepts, most preferred first.
    pub algorithms: Vec<i32>,
    /// The user's existing credentials: holding one of them refuses the request.
    pub exclude: Vec<Vec<u8>>,
    /// The `rk` option (`None`: not given).
    pub resident_key: Option<bool>,
    /// The `uv` option (`None`: not given).
    pub user_verification: Option<bool>,
}

/// A decoded CTAP2 `authenticatorGetAssertion` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetAssertionRequest {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    /// The credentials the relying party accepts (empty: any discoverable one).
    pub allow: Vec<Vec<u8>>,
    pub user_verification: Option<bool>,
}

/// Whether this Windows has the provider API.
#[must_use]
pub fn available() -> bool {
    imp::available()
}

/// The provider's state, or `None` if it is not registered with Windows.
pub fn state(clsid: u128) -> Result<Option<State>, PluginError> {
    imp::state(clsid)
}

/// Registers the provider (or updates its details when it is registered already). The user
/// still has to turn it on in Windows' settings.
pub fn register(details: &Details<'_>) -> Result<(), PluginError> {
    if details.name.is_empty() || details.rp_id.is_empty() || details.authenticator_info.is_empty()
    {
        return Err(PluginError::Invalid(
            "missing name, RP ID or authenticator info",
        ));
    }
    imp::register(details)
}

/// Removes the provider from Windows.
pub fn unregister(clsid: u128) -> Result<(), PluginError> {
    imp::unregister(clsid)
}

/// The public key (a `BCRYPT_PUBLIC_KEY_BLOB`) Windows signs requests to the provider with.
pub fn operation_signing_key(clsid: u128) -> Result<Vec<u8>, PluginError> {
    imp::operation_signing_key(clsid)
}

/// Replaces the passkeys Windows lists for autofill with `credentials` (empty: none).
pub fn set_credentials(clsid: u128, credentials: &[CredentialInfo]) -> Result<(), PluginError> {
    imp::set_credentials(clsid, credentials)
}

/// Asks the user to verify with Windows Hello for request `transaction_id`, in a prompt owned by
/// `hwnd`. Blocks until the user answers: call from a worker thread.
pub fn verify_user(
    hwnd: isize,
    transaction_id: u128,
    user_name: &str,
    hint: &str,
) -> Result<(), PluginError> {
    imp::verify_user(hwnd, transaction_id, user_name, hint)
}

/// Decodes a make-credential request as Windows sent it.
pub fn decode_make_credential(encoded: &[u8]) -> Result<MakeCredentialRequest, PluginError> {
    imp::decode_make_credential(encoded)
}

/// Decodes a get-assertion request as Windows sent it.
pub fn decode_get_assertion(encoded: &[u8]) -> Result<GetAssertionRequest, PluginError> {
    imp::decode_get_assertion(encoded)
}

/// Encodes the response to a make-credential request: attestation "none" around `auth_data`.
pub fn encode_make_credential_response(
    auth_data: &[u8],
    resident_key: bool,
) -> Result<Vec<u8>, PluginError> {
    imp::encode_make_credential_response(auth_data, resident_key)
}

#[cfg(not(windows))]
mod imp {
    use super::{
        CredentialInfo, Details, GetAssertionRequest, MakeCredentialRequest, PluginError, State,
    };

    pub(super) fn available() -> bool {
        false
    }
    pub(super) fn state(_: u128) -> Result<Option<State>, PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn register(_: &Details<'_>) -> Result<(), PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn unregister(_: u128) -> Result<(), PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn operation_signing_key(_: u128) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn set_credentials(_: u128, _: &[CredentialInfo]) -> Result<(), PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn verify_user(_: isize, _: u128, _: &str, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn decode_make_credential(_: &[u8]) -> Result<MakeCredentialRequest, PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn decode_get_assertion(_: &[u8]) -> Result<GetAssertionRequest, PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn encode_make_credential_response(
        _: &[u8],
        _: bool,
    ) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unavailable)
    }
}

#[cfg(windows)]
#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod imp {
    use std::ptr;
    use std::sync::OnceLock;

    use super::{
        CredentialInfo, Details, GetAssertionRequest, MakeCredentialRequest, PluginError, State,
    };
    use windows_sys::Win32::Foundation::{E_NOTIMPL, HWND, NTE_NOT_FOUND, NTE_USER_CANCELLED};
    use windows_sys::Win32::Networking::WindowsWebServices::{
        WEBAUTHN_ATTESTATION_TYPE_NONE, WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
        WEBAUTHN_CREDENTIAL_LIST, WEBAUTHN_CTAP_TRANSPORT_INTERNAL, WEBAUTHN_EXTENSIONS,
        WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_RP_ENTITY_INFORMATION,
        WEBAUTHN_USER_ENTITY_INFORMATION,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR};

    // ---- webauthnplugin.h (SDK 10.0.26100.7175 and later) ----

    #[repr(C)]
    struct ADD_AUTHENTICATOR_OPTIONS {
        pwszAuthenticatorName: PCWSTR,
        rclsid: *const GUID,
        pwszPluginRpId: PCWSTR,
        pwszLightThemeLogoSvg: PCWSTR,
        pwszDarkThemeLogoSvg: PCWSTR,
        cbAuthenticatorInfo: u32,
        pbAuthenticatorInfo: *const u8,
        cSupportedRpIds: u32,
        ppwszSupportedRpIds: *const PCWSTR,
    }

    #[repr(C)]
    struct ADD_AUTHENTICATOR_RESPONSE {
        cbOpSignPubKey: u32,
        pbOpSignPubKey: *mut u8,
    }

    #[repr(C)]
    struct UPDATE_AUTHENTICATOR_DETAILS {
        pwszAuthenticatorName: PCWSTR,
        rclsid: *const GUID,
        rclsidNew: *const GUID,
        pwszLightThemeLogoSvg: PCWSTR,
        pwszDarkThemeLogoSvg: PCWSTR,
        cbAuthenticatorInfo: u32,
        pbAuthenticatorInfo: *const u8,
        cSupportedRpIds: u32,
        ppwszSupportedRpIds: *const PCWSTR,
    }

    #[repr(C)]
    struct CREDENTIAL_DETAILS {
        cbCredentialId: u32,
        pbCredentialId: *const u8,
        pwszRpId: PCWSTR,
        pwszRpName: PCWSTR,
        cbUserId: u32,
        pbUserId: *const u8,
        pwszUserName: PCWSTR,
        pwszUserDisplayName: PCWSTR,
    }

    #[repr(C)]
    struct USER_VERIFICATION_REQUEST {
        hwnd: HWND,
        rguidTransactionId: *const GUID,
        pwszUsername: PCWSTR,
        pwszDisplayHint: PCWSTR,
    }

    #[repr(C)]
    struct CTAPCBOR_AUTHENTICATOR_OPTIONS {
        dwVersion: u32,
        /// +1 true, 0 not given, -1 false.
        lUp: i32,
        lUv: i32,
        lRequireResidentKey: i32,
    }

    #[repr(C)]
    struct CTAPCBOR_MAKE_CREDENTIAL_REQUEST {
        dwVersion: u32,
        cbRpId: u32,
        pbRpId: *const u8,
        cbClientDataHash: u32,
        pbClientDataHash: *const u8,
        pRpInformation: *const WEBAUTHN_RP_ENTITY_INFORMATION,
        pUserInformation: *const WEBAUTHN_USER_ENTITY_INFORMATION,
        WebAuthNCredentialParameters: WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
        CredentialList: WEBAUTHN_CREDENTIAL_LIST,
        cbCborExtensionsMap: u32,
        pbCborExtensionsMap: *const u8,
        pAuthenticatorOptions: *const CTAPCBOR_AUTHENTICATOR_OPTIONS,
        // Later fields (PIN auth, extensions) are not read.
    }

    #[repr(C)]
    struct CTAPCBOR_GET_ASSERTION_REQUEST {
        dwVersion: u32,
        pwszRpId: PCWSTR,
        cbRpId: u32,
        pbRpId: *const u8,
        cbClientDataHash: u32,
        pbClientDataHash: *const u8,
        CredentialList: WEBAUTHN_CREDENTIAL_LIST,
        cbCborExtensionsMap: u32,
        pbCborExtensionsMap: *const u8,
        pAuthenticatorOptions: *const CTAPCBOR_AUTHENTICATOR_OPTIONS,
        // Later fields (PIN auth, extensions) are not read.
    }

    /// `WEBAUTHN_CREDENTIAL_ATTESTATION` version 8 (webauthn.h, SDK 10.0.28000); the response
    /// encoder refuses older versions.
    #[repr(C)]
    struct CREDENTIAL_ATTESTATION_8 {
        dwVersion: u32,
        pwszFormatType: PCWSTR,
        cbAuthenticatorData: u32,
        pbAuthenticatorData: *const u8,
        cbAttestation: u32,
        pbAttestation: *const u8,
        dwAttestationDecodeType: u32,
        pvAttestationDecode: *const core::ffi::c_void,
        cbAttestationObject: u32,
        pbAttestationObject: *const u8,
        cbCredentialId: u32,
        pbCredentialId: *const u8,
        Extensions: WEBAUTHN_EXTENSIONS,
        dwUsedTransport: u32,
        bEpAtt: BOOL,
        bLargeBlobSupported: BOOL,
        bResidentKey: BOOL,
        bPrfEnabled: BOOL,
        cbUnsignedExtensionOutputs: u32,
        pbUnsignedExtensionOutputs: *const u8,
        pHmacSecret: *const WEBAUTHN_HMAC_SECRET_SALT,
        bThirdPartyPayment: BOOL,
        dwTransports: u32,
        cbClientDataJSON: u32,
        pbClientDataJSON: *const u8,
        cbRegistrationResponseJSON: u32,
        pbRegistrationResponseJSON: *const u8,
    }

    type GetStateFn = unsafe extern "system" fn(*const GUID, *mut i32) -> HRESULT;
    type AddFn = unsafe extern "system" fn(
        *const ADD_AUTHENTICATOR_OPTIONS,
        *mut *mut ADD_AUTHENTICATOR_RESPONSE,
    ) -> HRESULT;
    type FreeAddFn = unsafe extern "system" fn(*mut ADD_AUTHENTICATOR_RESPONSE);
    type UpdateFn = unsafe extern "system" fn(*const UPDATE_AUTHENTICATOR_DETAILS) -> HRESULT;
    type RemoveFn = unsafe extern "system" fn(*const GUID) -> HRESULT;
    type AddCredentialsFn =
        unsafe extern "system" fn(*const GUID, u32, *const CREDENTIAL_DETAILS) -> HRESULT;
    type RemoveAllCredentialsFn = unsafe extern "system" fn(*const GUID) -> HRESULT;
    type GetSigningKeyFn =
        unsafe extern "system" fn(*const GUID, *mut u32, *mut *mut u8) -> HRESULT;
    type FreePublicKeyFn = unsafe extern "system" fn(*mut u8);
    type VerifyUserFn = unsafe extern "system" fn(
        *const USER_VERIFICATION_REQUEST,
        *mut u32,
        *mut *mut u8,
    ) -> HRESULT;
    type FreeVerifyUserFn = unsafe extern "system" fn(*mut u8);
    type DecodeMakeFn = unsafe extern "system" fn(
        u32,
        *const u8,
        *mut *mut CTAPCBOR_MAKE_CREDENTIAL_REQUEST,
    ) -> HRESULT;
    type FreeMakeFn = unsafe extern "system" fn(*mut CTAPCBOR_MAKE_CREDENTIAL_REQUEST);
    type DecodeGetFn = unsafe extern "system" fn(
        u32,
        *const u8,
        *mut *mut CTAPCBOR_GET_ASSERTION_REQUEST,
    ) -> HRESULT;
    type FreeGetFn = unsafe extern "system" fn(*mut CTAPCBOR_GET_ASSERTION_REQUEST);
    type EncodeMakeFn = unsafe extern "system" fn(
        *const CREDENTIAL_ATTESTATION_8,
        *mut u32,
        *mut *mut u8,
    ) -> HRESULT;

    struct Api {
        get_state: GetStateFn,
        add: AddFn,
        free_add: FreeAddFn,
        update: UpdateFn,
        remove: RemoveFn,
        add_credentials: AddCredentialsFn,
        remove_all_credentials: RemoveAllCredentialsFn,
        get_signing_key: GetSigningKeyFn,
        free_public_key: FreePublicKeyFn,
        verify_user: VerifyUserFn,
        free_verify_user: FreeVerifyUserFn,
        decode_make: DecodeMakeFn,
        free_make: FreeMakeFn,
        decode_get: DecodeGetFn,
        free_get: FreeGetFn,
        encode_make: EncodeMakeFn,
    }

    fn api() -> Result<&'static Api, PluginError> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(load)
            .as_ref()
            .ok_or(PluginError::Unavailable)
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
        // cast to the signature of that export in webauthnplugin.h, named by the field type.
        let api = unsafe {
            Api {
                get_state: export!(module, "WebAuthNPluginGetAuthenticatorState")?,
                add: export!(module, "WebAuthNPluginAddAuthenticator")?,
                free_add: export!(module, "WebAuthNPluginFreeAddAuthenticatorResponse")?,
                update: export!(module, "WebAuthNPluginUpdateAuthenticatorDetails")?,
                remove: export!(module, "WebAuthNPluginRemoveAuthenticator")?,
                add_credentials: export!(module, "WebAuthNPluginAuthenticatorAddCredentials")?,
                remove_all_credentials: export!(
                    module,
                    "WebAuthNPluginAuthenticatorRemoveAllCredentials"
                )?,
                get_signing_key: export!(module, "WebAuthNPluginGetOperationSigningPublicKey")?,
                free_public_key: export!(module, "WebAuthNPluginFreePublicKeyResponse")?,
                verify_user: export!(module, "WebAuthNPluginPerformUserVerification")?,
                free_verify_user: export!(module, "WebAuthNPluginFreeUserVerificationResponse")?,
                decode_make: export!(module, "WebAuthNDecodeMakeCredentialRequest")?,
                free_make: export!(module, "WebAuthNFreeDecodedMakeCredentialRequest")?,
                decode_get: export!(module, "WebAuthNDecodeGetAssertionRequest")?,
                free_get: export!(module, "WebAuthNFreeDecodedGetAssertionRequest")?,
                encode_make: export!(module, "WebAuthNEncodeMakeCredentialResponse")?,
            }
        };
        // Some builds (e.g. Windows Server 2025) export the plugin symbols as E_NOTIMPL stubs.
        // Probe read-only/in-memory entry points so `available()` reflects actual OS support.
        let nil = guid(0);
        let mut state = 0i32;
        // SAFETY: `nil` and `state` are valid stack values for the call.
        if unsafe { (api.get_state)(&nil, &mut state) } == E_NOTIMPL {
            return None;
        }
        let empty_cbor = [0xa0u8];
        let mut decoded = ptr::null_mut();
        // SAFETY: `empty_cbor` is a 1-byte buffer and `decoded` is freed if allocated.
        let decode_hr = unsafe { (api.decode_make)(1, empty_cbor.as_ptr(), &mut decoded) };
        if !decoded.is_null() {
            // SAFETY: `decoded` came from WebAuthNDecodeMakeCredentialRequest.
            unsafe { (api.free_make)(decoded) };
        }
        if decode_hr == E_NOTIMPL {
            return None;
        }
        if matches!(
            encode_make_with(&api, &[0u8; 37], false),
            Err(PluginError::Unavailable)
        ) {
            return None;
        }
        Some(api)
    }

    pub(super) fn available() -> bool {
        api().is_ok()
    }

    fn guid(v: u128) -> GUID {
        GUID::from_u128(v)
    }

    fn wide(s: &str) -> Result<Vec<u16>, PluginError> {
        if s.contains('\0') {
            return Err(PluginError::Invalid("NUL in a string"));
        }
        Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
    }

    fn wide_opt(s: Option<&str>) -> Result<Option<Vec<u16>>, PluginError> {
        s.map(wide).transpose()
    }

    fn ptr_of(w: Option<&Vec<u16>>) -> PCWSTR {
        w.map_or(ptr::null(), |w| w.as_ptr())
    }

    fn len32(n: usize) -> Result<u32, PluginError> {
        u32::try_from(n).map_err(|_| PluginError::Invalid("too large"))
    }

    fn check(what: &'static str, hr: HRESULT) -> Result<(), PluginError> {
        if hr >= 0 {
            Ok(())
        } else if hr == E_NOTIMPL {
            Err(PluginError::Unavailable)
        } else {
            Err(PluginError::Failed(what, hr.cast_unsigned()))
        }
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

    /// Reads a CTAP option (+1 true, -1 false, 0 not given).
    fn option(v: i32) -> Option<bool> {
        match v {
            0 => None,
            v => Some(v > 0),
        }
    }

    /// Copies the credential IDs of a credential list.
    ///
    /// # Safety
    /// `list` must come from a decoded request that is still alive.
    unsafe fn credential_ids(list: &WEBAUTHN_CREDENTIAL_LIST) -> Vec<Vec<u8>> {
        if list.ppCredentials.is_null() {
            return Vec::new();
        }
        (0..list.cCredentials as usize)
            .filter_map(|i| {
                // SAFETY: the list holds `cCredentials` pointers, each null or to a credential.
                let c = unsafe { *list.ppCredentials.add(i) };
                // SAFETY: a non-null entry points to a WEBAUTHN_CREDENTIAL_EX of the request.
                let c = unsafe { c.as_ref() }?;
                // SAFETY: `pbId` holds `cbId` bytes.
                Some(unsafe { bytes(c.pbId, c.cbId) }).filter(|id| !id.is_empty())
            })
            .collect()
    }

    pub(super) fn state(clsid: u128) -> Result<Option<State>, PluginError> {
        let api = api()?;
        let id = guid(clsid);
        let mut state = 0i32;
        // SAFETY: `id` and `state` are valid for the call.
        let hr = unsafe { (api.get_state)(&id, &mut state) };
        if hr == E_NOTIMPL {
            return Err(PluginError::Unavailable);
        }
        if hr < 0 {
            // Windows fails the lookup for a provider that is not registered.
            return Ok(None);
        }
        Ok(Some(if state == 1 {
            State::Enabled
        } else {
            State::Disabled
        }))
    }

    pub(super) fn register(d: &Details<'_>) -> Result<(), PluginError> {
        let api = api()?;
        let id = guid(d.clsid);
        let name = wide(d.name)?;
        let rp_id = wide(d.rp_id)?;
        let light = wide_opt(d.light_logo)?;
        let dark = wide_opt(d.dark_logo)?;
        if state(d.clsid)?.is_some() {
            let details = UPDATE_AUTHENTICATOR_DETAILS {
                pwszAuthenticatorName: name.as_ptr(),
                rclsid: &id,
                rclsidNew: &id,
                pwszLightThemeLogoSvg: ptr_of(light.as_ref()),
                pwszDarkThemeLogoSvg: ptr_of(dark.as_ref()),
                cbAuthenticatorInfo: len32(d.authenticator_info.len())?,
                pbAuthenticatorInfo: d.authenticator_info.as_ptr(),
                cSupportedRpIds: 0,
                ppwszSupportedRpIds: ptr::null(),
            };
            // SAFETY: every pointer in `details` outlives the call.
            return check("Updating the passkey provider", unsafe {
                (api.update)(&details)
            });
        }
        let options = ADD_AUTHENTICATOR_OPTIONS {
            pwszAuthenticatorName: name.as_ptr(),
            rclsid: &id,
            pwszPluginRpId: rp_id.as_ptr(),
            pwszLightThemeLogoSvg: ptr_of(light.as_ref()),
            pwszDarkThemeLogoSvg: ptr_of(dark.as_ref()),
            cbAuthenticatorInfo: len32(d.authenticator_info.len())?,
            pbAuthenticatorInfo: d.authenticator_info.as_ptr(),
            cSupportedRpIds: 0,
            ppwszSupportedRpIds: ptr::null(),
        };
        let mut response = ptr::null_mut();
        // SAFETY: every pointer in `options` outlives the call; `response` receives an
        // allocation freed below.
        let hr = unsafe { (api.add)(&options, &mut response) };
        if !response.is_null() {
            // The signing key is fetched when needed (operation_signing_key), not kept.
            // SAFETY: `response` came from WebAuthNPluginAddAuthenticator.
            unsafe { (api.free_add)(response) };
        }
        check("Registering the passkey provider", hr)
    }

    pub(super) fn unregister(clsid: u128) -> Result<(), PluginError> {
        let api = api()?;
        let id = guid(clsid);
        // SAFETY: `id` is valid for the call.
        let hr = unsafe { (api.remove)(&id) };
        if hr == NTE_NOT_FOUND {
            return Ok(());
        }
        check("Removing the passkey provider", hr)
    }

    pub(super) fn operation_signing_key(clsid: u128) -> Result<Vec<u8>, PluginError> {
        let api = api()?;
        let id = guid(clsid);
        let (mut len, mut key) = (0u32, ptr::null_mut());
        // SAFETY: the out pointers are valid; `key` is freed below.
        let hr = unsafe { (api.get_signing_key)(&id, &mut len, &mut key) };
        // SAFETY: on success `key` holds `len` bytes (null otherwise).
        let blob = unsafe { bytes(key, len) };
        if !key.is_null() {
            // SAFETY: `key` came from WebAuthNPluginGetOperationSigningPublicKey.
            unsafe { (api.free_public_key)(key) };
        }
        if hr == NTE_NOT_FOUND {
            return Err(PluginError::NotRegistered);
        }
        check("Reading the request signing key", hr)?;
        if blob.is_empty() {
            return Err(PluginError::NotRegistered);
        }
        Ok(blob)
    }

    pub(super) fn set_credentials(
        clsid: u128,
        creds: &[CredentialInfo],
    ) -> Result<(), PluginError> {
        let api = api()?;
        let id = guid(clsid);
        // SAFETY: `id` is valid for the call.
        let hr = unsafe { (api.remove_all_credentials)(&id) };
        if hr != NTE_NOT_FOUND {
            check("Clearing the autofill passkeys", hr)?;
        }
        if creds.is_empty() {
            return Ok(());
        }
        let strings = creds
            .iter()
            .map(|c| {
                Ok([
                    wide(&c.rp_id)?,
                    wide(if c.rp_name.is_empty() {
                        &c.rp_id
                    } else {
                        &c.rp_name
                    })?,
                    wide(&c.user_name)?,
                    wide(if c.user_display_name.is_empty() {
                        &c.user_name
                    } else {
                        &c.user_display_name
                    })?,
                ])
            })
            .collect::<Result<Vec<_>, PluginError>>()?;
        let details = creds
            .iter()
            .zip(&strings)
            .map(|(c, [rp_id, rp_name, user, display])| {
                Ok(CREDENTIAL_DETAILS {
                    cbCredentialId: len32(c.credential_id.len())?,
                    pbCredentialId: c.credential_id.as_ptr(),
                    pwszRpId: rp_id.as_ptr(),
                    pwszRpName: rp_name.as_ptr(),
                    cbUserId: len32(c.user_id.len())?,
                    pbUserId: c.user_id.as_ptr(),
                    pwszUserName: user.as_ptr(),
                    pwszUserDisplayName: display.as_ptr(),
                })
            })
            .collect::<Result<Vec<_>, PluginError>>()?;
        // SAFETY: `details` and the buffers it points into outlive the call.
        let hr = unsafe { (api.add_credentials)(&id, len32(details.len())?, details.as_ptr()) };
        check("Listing passkeys for autofill", hr)
    }

    pub(super) fn verify_user(
        hwnd: isize,
        transaction_id: u128,
        user_name: &str,
        hint: &str,
    ) -> Result<(), PluginError> {
        let api = api()?;
        let transaction = guid(transaction_id);
        let user = wide(user_name)?;
        let hint = wide(hint)?;
        let request = USER_VERIFICATION_REQUEST {
            hwnd: hwnd as HWND,
            rguidTransactionId: &transaction,
            pwszUsername: user.as_ptr(),
            pwszDisplayHint: hint.as_ptr(),
        };
        let (mut len, mut signature) = (0u32, ptr::null_mut());
        // SAFETY: `request` and the buffers it points to outlive the call; `signature` is freed
        // below.
        let hr = unsafe { (api.verify_user)(&request, &mut len, &mut signature) };
        if !signature.is_null() {
            // SAFETY: `signature` came from WebAuthNPluginPerformUserVerification.
            unsafe { (api.free_verify_user)(signature) };
        }
        if hr == NTE_USER_CANCELLED {
            return Err(PluginError::Cancelled);
        }
        check("Windows Hello", hr)
    }

    pub(super) fn decode_make_credential(
        encoded: &[u8],
    ) -> Result<MakeCredentialRequest, PluginError> {
        let api = api()?;
        let mut decoded = ptr::null_mut();
        // SAFETY: `encoded` is valid for its length; `decoded` is freed below.
        let hr =
            unsafe { (api.decode_make)(len32(encoded.len())?, encoded.as_ptr(), &mut decoded) };
        check("Decoding the passkey request", hr)?;
        // SAFETY: on success `decoded` points to a request Windows allocated.
        let Some(r) = (unsafe { decoded.as_ref() }) else {
            return Err(PluginError::Invalid("empty request"));
        };
        // SAFETY: every pointer read below belongs to `r`, which stays alive until the free.
        let (raw_rp_id, mut out) = unsafe {
            let rp = r.pRpInformation.as_ref();
            let user = r.pUserInformation.as_ref();
            let params = &r.WebAuthNCredentialParameters;
            let algorithms = if params.pCredentialParameters.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts(
                    params.pCredentialParameters,
                    params.cCredentialParameters as usize,
                )
                .iter()
                .map(|p| p.lAlg)
                .collect()
            };
            let options = r.pAuthenticatorOptions.as_ref();
            (
                bytes(r.pbRpId, r.cbRpId),
                MakeCredentialRequest {
                    rp_id: String::new(),
                    rp_name: rp.map(|rp| string(rp.pwszName)).unwrap_or_default(),
                    user_id: user.map(|u| bytes(u.pbId, u.cbId)).unwrap_or_default(),
                    user_name: user.map(|u| string(u.pwszName)).unwrap_or_default(),
                    user_display_name: user.map(|u| string(u.pwszDisplayName)).unwrap_or_default(),
                    client_data_hash: bytes(r.pbClientDataHash, r.cbClientDataHash),
                    algorithms,
                    exclude: credential_ids(&r.CredentialList),
                    resident_key: options.and_then(|o| option(o.lRequireResidentKey)),
                    user_verification: options.and_then(|o| option(o.lUv)),
                },
            )
        };
        // SAFETY: `decoded` came from WebAuthNDecodeMakeCredentialRequest.
        unsafe { (api.free_make)(decoded) };
        // The relying party ID is hashed into the authenticator data byte for byte.
        out.rp_id = String::from_utf8(raw_rp_id)
            .map_err(|_| PluginError::Invalid("relying party ID is not UTF-8"))?;
        Ok(out)
    }

    pub(super) fn decode_get_assertion(encoded: &[u8]) -> Result<GetAssertionRequest, PluginError> {
        let api = api()?;
        let mut decoded = ptr::null_mut();
        // SAFETY: `encoded` is valid for its length; `decoded` is freed below.
        let hr = unsafe { (api.decode_get)(len32(encoded.len())?, encoded.as_ptr(), &mut decoded) };
        check("Decoding the passkey request", hr)?;
        // SAFETY: on success `decoded` points to a request Windows allocated.
        let Some(r) = (unsafe { decoded.as_ref() }) else {
            return Err(PluginError::Invalid("empty request"));
        };
        // SAFETY: every pointer read below belongs to `r`, which stays alive until the free.
        let (raw_rp_id, wide_rp_id, mut out) = unsafe {
            let options = r.pAuthenticatorOptions.as_ref();
            (
                bytes(r.pbRpId, r.cbRpId),
                string(r.pwszRpId),
                GetAssertionRequest {
                    rp_id: String::new(),
                    client_data_hash: bytes(r.pbClientDataHash, r.cbClientDataHash),
                    allow: credential_ids(&r.CredentialList),
                    user_verification: options.and_then(|o| option(o.lUv)),
                },
            )
        };
        // SAFETY: `decoded` came from WebAuthNDecodeGetAssertionRequest.
        unsafe { (api.free_get)(decoded) };
        // The relying party ID is hashed into the authenticator data byte for byte.
        out.rp_id = if raw_rp_id.is_empty() {
            wide_rp_id
        } else {
            String::from_utf8(raw_rp_id)
                .map_err(|_| PluginError::Invalid("relying party ID is not UTF-8"))?
        };
        Ok(out)
    }

    fn encode_make_with(
        api: &Api,
        auth_data: &[u8],
        resident_key: bool,
    ) -> Result<Vec<u8>, PluginError> {
        let attestation = CREDENTIAL_ATTESTATION_8 {
            dwVersion: 8,
            pwszFormatType: WEBAUTHN_ATTESTATION_TYPE_NONE,
            cbAuthenticatorData: len32(auth_data.len())?,
            pbAuthenticatorData: auth_data.as_ptr(),
            cbAttestation: 0,
            pbAttestation: ptr::null(),
            dwAttestationDecodeType: 0,
            pvAttestationDecode: ptr::null(),
            cbAttestationObject: 0,
            pbAttestationObject: ptr::null(),
            cbCredentialId: 0,
            pbCredentialId: ptr::null(),
            Extensions: WEBAUTHN_EXTENSIONS {
                cExtensions: 0,
                pExtensions: ptr::null_mut(),
            },
            dwUsedTransport: WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
            bEpAtt: 0,
            bLargeBlobSupported: 0,
            bResidentKey: BOOL::from(resident_key),
            bPrfEnabled: 0,
            cbUnsignedExtensionOutputs: 0,
            pbUnsignedExtensionOutputs: ptr::null(),
            pHmacSecret: ptr::null(),
            bThirdPartyPayment: 0,
            dwTransports: WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
            cbClientDataJSON: 0,
            pbClientDataJSON: ptr::null(),
            cbRegistrationResponseJSON: 0,
            pbRegistrationResponseJSON: ptr::null(),
        };
        let (mut len, mut out) = (0u32, ptr::null_mut());
        // SAFETY: `attestation` points to `auth_data`, which outlives the call; `out` is a
        // CoTaskMem allocation freed below.
        let hr = unsafe { (api.encode_make)(&attestation, &mut len, &mut out) };
        // SAFETY: on success `out` holds `len` bytes (null otherwise).
        let encoded = unsafe { bytes(out, len) };
        if !out.is_null() {
            // SAFETY: the encoder allocates its output with CoTaskMemAlloc.
            unsafe { CoTaskMemFree(out.cast()) };
        }
        check("Encoding the passkey response", hr)?;
        Ok(encoded)
    }

    pub(super) fn encode_make_credential_response(
        auth_data: &[u8],
        resident_key: bool,
    ) -> Result<Vec<u8>, PluginError> {
        encode_make_with(api()?, auth_data, resident_key)
    }
}
