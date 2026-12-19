//! Windows 11's passkey provider API ("plugin authenticators", `webauthnplugin.h`).
//!
//! A passkey manager registers itself with Windows under a COM class ID; once the user turns it
//! on (Settings › Accounts › Passkeys › Advanced options), Windows offers it next to Windows
//! Hello and sends it the browser's CTAP2 requests, signed with a key only Windows holds. This
//! module wraps the webauthn.dll side: registration and state, the passkey list Windows shows for
//! autofill, and Windows Hello user verification for the provider. Request decoding and response
//! encoding happen in pure Rust in `passw0rd-fido2`. The COM server itself lives in the app.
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
    validate_details(details)?;
    imp::register(details)
}

/// Updates an existing provider registration without registering a new one. Returns `true` if
/// the provider was registered and updated, `false` if it is not registered.
pub fn update_if_registered(details: &Details<'_>) -> Result<bool, PluginError> {
    validate_details(details)?;
    imp::update_if_registered(details)
}

fn validate_details(details: &Details<'_>) -> Result<(), PluginError> {
    if details.name.is_empty() || details.rp_id.is_empty() || details.authenticator_info.is_empty()
    {
        return Err(PluginError::Invalid(
            "missing name, RP ID or authenticator info",
        ));
    }
    Ok(())
}

/// WebAuthn's maximum credential ID, user handle, RP ID, and label lengths (`webauthnplugin.h`).
const MAX_CREDENTIAL_ID_LEN: usize = 1023;
const MAX_USER_ID_LEN: usize = 64;
const MAX_RP_ID_LEN: usize = 253;
const MAX_LABEL_CHARS: usize = 256;

/// A validated, normalized credential ready for `WebAuthNPluginAuthenticatorAddCredentials`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PreparedCredential {
    credential_id: Vec<u8>,
    rp_id: String,
    rp_name: String,
    user_id: Vec<u8>,
    user_name: String,
    user_display_name: String,
}

fn sanitize_label(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_CHARS)
        .collect()
}

/// Filters, normalizes, and deduplicates credentials before touching Windows' cache so a single
/// malformed or legacy entry cannot fail the batch after `remove_all_credentials` or shadow a
/// valid duplicate in another vault.
fn prepare_credentials(creds: &[CredentialInfo]) -> Vec<PreparedCredential> {
    let mut seen = std::collections::HashSet::with_capacity(creds.len());
    let mut out = Vec::with_capacity(creds.len());
    for c in creds {
        if c.credential_id.is_empty() || c.credential_id.len() > MAX_CREDENTIAL_ID_LEN {
            continue;
        }
        if c.rp_id.contains('\0')
            || c.rp_name.contains('\0')
            || c.user_name.contains('\0')
            || c.user_display_name.contains('\0')
        {
            continue;
        }
        let rp_trimmed = c.rp_id.trim();
        let rp_stripped = rp_trimmed.strip_suffix('.').unwrap_or(rp_trimmed);
        if rp_stripped.is_empty()
            || rp_stripped.len() > MAX_RP_ID_LEN
            || rp_stripped.starts_with('.')
            || rp_stripped.ends_with('.')
            || rp_stripped
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            continue;
        }
        let rp_id = rp_stripped.to_ascii_lowercase();
        if !seen.insert((rp_id.clone(), c.credential_id.clone())) {
            continue;
        }
        let rp_name = match sanitize_label(&c.rp_name) {
            s if s.is_empty() => rp_id.clone(),
            s => s,
        };
        let clean_user = sanitize_label(&c.user_name);
        let clean_display = sanitize_label(&c.user_display_name);
        let user_name = if !clean_user.is_empty() {
            clean_user
        } else if !clean_display.is_empty() {
            clean_display.clone()
        } else {
            rp_name.clone()
        };
        let user_display_name = if !clean_display.is_empty() {
            clean_display
        } else {
            user_name.clone()
        };
        let user_id = if c.user_id.is_empty() {
            c.credential_id[..c.credential_id.len().min(MAX_USER_ID_LEN)].to_vec()
        } else {
            c.user_id[..c.user_id.len().min(MAX_USER_ID_LEN)].to_vec()
        };
        out.push(PreparedCredential {
            credential_id: c.credential_id.clone(),
            rp_id,
            rp_name,
            user_id,
            user_name,
            user_display_name,
        });
    }
    out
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

#[cfg(not(windows))]
mod imp {
    use super::{CredentialInfo, Details, PluginError, State};

    pub(super) fn available() -> bool {
        false
    }
    pub(super) fn state(_: u128) -> Result<Option<State>, PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn register(_: &Details<'_>) -> Result<(), PluginError> {
        Err(PluginError::Unavailable)
    }
    pub(super) fn update_if_registered(_: &Details<'_>) -> Result<bool, PluginError> {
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
}

#[cfg(windows)]
#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod imp {
    use std::ptr;
    use std::sync::OnceLock;

    use super::{CredentialInfo, Details, PluginError, State};
    use crate::sys::{OwnedPtr, SystemDll, raw_bytes};
    use windows_sys::Win32::Foundation::{E_NOTIMPL, HWND, NTE_NOT_FOUND, NTE_USER_CANCELLED};
    use windows_sys::core::{GUID, HRESULT, PCWSTR};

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
    }

    fn api() -> Result<&'static Api, PluginError> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(load)
            .as_ref()
            .ok_or(PluginError::Unavailable)
    }

    fn load() -> Option<Api> {
        let dll = SystemDll::load("webauthn.dll")?;
        // SAFETY: each symbol is cast to its documented webauthnplugin.h signature, named by the
        // field type on `Api`.
        let api = unsafe {
            Api {
                get_state: dll.symbol(c"WebAuthNPluginGetAuthenticatorState")?,
                add: dll.symbol(c"WebAuthNPluginAddAuthenticator")?,
                free_add: dll.symbol(c"WebAuthNPluginFreeAddAuthenticatorResponse")?,
                update: dll.symbol(c"WebAuthNPluginUpdateAuthenticatorDetails")?,
                remove: dll.symbol(c"WebAuthNPluginRemoveAuthenticator")?,
                add_credentials: dll.symbol(c"WebAuthNPluginAuthenticatorAddCredentials")?,
                remove_all_credentials: dll
                    .symbol(c"WebAuthNPluginAuthenticatorRemoveAllCredentials")?,
                get_signing_key: dll.symbol(c"WebAuthNPluginGetOperationSigningPublicKey")?,
                free_public_key: dll.symbol(c"WebAuthNPluginFreePublicKeyResponse")?,
                verify_user: dll.symbol(c"WebAuthNPluginPerformUserVerification")?,
                free_verify_user: dll.symbol(c"WebAuthNPluginFreeUserVerificationResponse")?,
            }
        };
        // Some builds (e.g. Windows Server 2025) export the plugin symbols as E_NOTIMPL stubs.
        // Probe read-only entry points with a non-nil sentinel CLSID (so a stub cannot reject
        // GUID_NULL with E_INVALIDARG before returning E_NOTIMPL).
        const PROBE_CLSID: u128 = 0x5f0c_31f6_8e1d_4b8f_a0f3_9f2e_42b1_c7d9;
        let sentinel = guid(PROBE_CLSID);
        let mut state = 0i32;
        // SAFETY: `sentinel` and `state` are valid stack values for the call.
        if unsafe { (api.get_state)(&sentinel, &mut state) } == E_NOTIMPL {
            return None;
        }
        let (mut len, mut key) = (0u32, ptr::null_mut());
        // SAFETY: `sentinel`, `len`, and `key` are valid stack values; `key` is freed if allocated.
        let key_hr = unsafe { (api.get_signing_key)(&sentinel, &mut len, &mut key) };
        let free_public_key = api.free_public_key;
        // SAFETY: if non-null, `key` came from WebAuthNPluginGetOperationSigningPublicKey.
        let _guard = unsafe { OwnedPtr::new(key, move |p| free_public_key(p)) };
        if key_hr == E_NOTIMPL {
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
        Ok(crate::sys::wide(s))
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
        // SAFETY: every pointer in `options` outlives the call; `response` is freed on drop.
        let hr = unsafe { (api.add)(&options, &mut response) };
        // The signing key is fetched when needed (operation_signing_key), not kept.
        // SAFETY: if non-null, `response` came from WebAuthNPluginAddAuthenticator.
        let _guard = unsafe { OwnedPtr::new(response, |p| (api.free_add)(p)) };
        check("Registering the passkey provider", hr)
    }

    pub(super) fn update_if_registered(d: &Details<'_>) -> Result<bool, PluginError> {
        let api = api()?;
        if state(d.clsid)?.is_none() {
            return Ok(false);
        }
        let id = guid(d.clsid);
        let name = wide(d.name)?;
        let light = wide_opt(d.light_logo)?;
        let dark = wide_opt(d.dark_logo)?;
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
        let hr = unsafe { (api.update)(&details) };
        if hr == NTE_NOT_FOUND {
            return Ok(false);
        }
        check("Updating the passkey provider", hr)?;
        Ok(true)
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
        // SAFETY: the out pointers are valid; `key` is freed on drop.
        let hr = unsafe { (api.get_signing_key)(&id, &mut len, &mut key) };
        // SAFETY: if non-null, `key` came from WebAuthNPluginGetOperationSigningPublicKey.
        let guard = unsafe { OwnedPtr::new(key, |p| (api.free_public_key)(p)) };
        if hr == NTE_NOT_FOUND {
            return Err(PluginError::NotRegistered);
        }
        check("Reading the request signing key", hr)?;
        // SAFETY: on success `key` holds `len` bytes.
        let blob = guard.map_or_else(Vec::new, |g| unsafe { raw_bytes(g.as_ptr(), len) });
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
        // Validate and encode everything before clearing Windows' cache so an encoding failure
        // never leaves the cache wiped.
        let prepared = super::prepare_credentials(creds);
        let strings = prepared
            .iter()
            .map(|c| {
                Ok([
                    wide(&c.rp_id)?,
                    wide(&c.rp_name)?,
                    wide(&c.user_name)?,
                    wide(&c.user_display_name)?,
                ])
            })
            .collect::<Result<Vec<_>, PluginError>>()?;
        let details = prepared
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
        let count = len32(details.len())?;
        // SAFETY: `id` is valid for the call.
        let hr = unsafe { (api.remove_all_credentials)(&id) };
        if hr != NTE_NOT_FOUND {
            check("Clearing the autofill passkeys", hr)?;
        }
        if details.is_empty() {
            return Ok(());
        }
        // SAFETY: `details` and the buffers it points into outlive the call.
        let hr = unsafe { (api.add_credentials)(&id, count, details.as_ptr()) };
        if hr < 0 && details.len() > 1 {
            // If a single Windows-rejected entry failed the batch, retry one by one so the
            // remaining passkeys stay registered.
            let mut added_any = false;
            for entry in &details {
                // SAFETY: `entry` and the buffers it points into outlive the call.
                if unsafe { (api.add_credentials)(&id, 1, entry) } >= 0 {
                    added_any = true;
                }
            }
            if added_any {
                return Ok(());
            }
        }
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
        // SAFETY: `request` and the buffers it points to outlive the call; `signature` is freed on drop.
        let hr = unsafe { (api.verify_user)(&request, &mut len, &mut signature) };
        // SAFETY: if non-null, `signature` came from WebAuthNPluginPerformUserVerification.
        let _guard = unsafe { OwnedPtr::new(signature, |p| (api.free_verify_user)(p)) };
        if hr == NTE_USER_CANCELLED {
            return Err(PluginError::Cancelled);
        }
        check("Windows Hello", hr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_credentials_filters_bad_and_normalizes() {
        let long_user = vec![0xab; 100];
        let prepared = prepare_credentials(&[
            // Embedded NUL is skipped so it cannot fail the whole batch.
            CredentialInfo {
                credential_id: vec![1, 2, 3],
                rp_id: "bad\0.example".into(),
                rp_name: String::new(),
                user_id: vec![1],
                user_name: "u".into(),
                user_display_name: String::new(),
            },
            // Empty credential ID and oversized credential ID are skipped.
            CredentialInfo {
                credential_id: Vec::new(),
                rp_id: "empty.example".into(),
                rp_name: String::new(),
                user_id: vec![1],
                user_name: "u".into(),
                user_display_name: String::new(),
            },
            CredentialInfo {
                credential_id: vec![9; MAX_CREDENTIAL_ID_LEN + 1],
                rp_id: "huge.example".into(),
                rp_name: String::new(),
                user_id: vec![1],
                user_name: "u".into(),
                user_display_name: String::new(),
            },
            // Empty user_id falls back to credential_id; empty names fall back to rp_id.
            CredentialInfo {
                credential_id: vec![0x10, 0x20, 0x30],
                rp_id: " WWW.NPMJS.COM. ".into(),
                rp_name: "   ".into(),
                user_id: Vec::new(),
                user_name: "   ".into(),
                user_display_name: String::new(),
            },
            // Overlong user_id is clamped to 64 bytes.
            CredentialInfo {
                credential_id: vec![0x42; 16],
                rp_id: "example.com".into(),
                rp_name: "Example".into(),
                user_id: long_user,
                user_name: "alice".into(),
                user_display_name: String::new(),
            },
            // Invalid entry with NUL in user_name must NOT shadow a valid duplicate after it.
            CredentialInfo {
                credential_id: vec![0x77; 16],
                rp_id: "dup.example".into(),
                rp_name: "Dup".into(),
                user_id: vec![1],
                user_name: "bad\0user".into(),
                user_display_name: String::new(),
            },
            CredentialInfo {
                credential_id: vec![0x77; 16],
                rp_id: "DUP.EXAMPLE".into(),
                rp_name: "Dup".into(),
                user_id: vec![1],
                user_name: "good".into(),
                user_display_name: String::new(),
            },
            // Duplicate of the valid entry above is deduplicated.
            CredentialInfo {
                credential_id: vec![0x77; 16],
                rp_id: "dup.example.".into(),
                rp_name: "Dup2".into(),
                user_id: vec![1],
                user_name: "good2".into(),
                user_display_name: String::new(),
            },
            // Invalid RP ID (whitespace or >253 chars) is dropped.
            CredentialInfo {
                credential_id: vec![0x88; 16],
                rp_id: "bad host.example".into(),
                rp_name: String::new(),
                user_id: vec![1],
                user_name: "u".into(),
                user_display_name: String::new(),
            },
        ]);
        assert_eq!(prepared.len(), 3);
        assert_eq!(prepared[0].rp_id, "www.npmjs.com");
        assert_eq!(prepared[0].rp_name, "www.npmjs.com");
        assert_eq!(prepared[0].user_name, "www.npmjs.com");
        assert_eq!(prepared[0].user_display_name, "www.npmjs.com");
        assert_eq!(prepared[0].user_id, vec![0x10, 0x20, 0x30]);

        assert_eq!(prepared[1].rp_id, "example.com");
        assert_eq!(prepared[1].user_id.len(), MAX_USER_ID_LEN);
        assert_eq!(prepared[1].user_display_name, "alice");

        assert_eq!(prepared[2].rp_id, "dup.example");
        assert_eq!(prepared[2].user_name, "good");
    }
}
