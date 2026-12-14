//! A secret kept by the TPM behind a PIN-derived password (Microsoft Platform Crypto Provider).
//!
//! [`seal`] makes a per-user RSA-2048 TPM key whose use needs `auth` (`PCP_USAGEAUTH`, a 32-byte
//! value derived from the PIN), and encrypts a secret to it. [`unseal`] asks the TPM to decrypt
//! it with a candidate `auth`. The key is subject to the TPM's dictionary-attack protection (the
//! provider's default: `PCP_NO_DA_PROTECTION` is never set), so every wrong value counts towards
//! the TPM's lockout, which Windows Hello PINs share. A copied unlock record is therefore useless
//! for guessing a PIN offline: each guess has to go through this TPM.
//!
//! Every call is silent (`NCRYPT_SILENT_FLAG`): the provider never shows its own UI.

use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TpmError {
    /// No TPM, or the TPM service / provider is not usable.
    #[error("this device has no usable TPM")]
    Unavailable,
    /// The TPM refused the authorization value (a wrong PIN).
    #[error("wrong PIN")]
    WrongAuth,
    /// The TPM is in dictionary-attack lockout after too many wrong values.
    #[error("the TPM is blocking PIN checks after too many wrong attempts")]
    LockedOut,
    /// The TPM key is gone (deleted, or the TPM was cleared).
    #[error("the TPM key was not found")]
    KeyMissing,
    #[error("TPM error 0x{0:08x}")]
    Failed(u32),
}

/// Whether the Platform Crypto Provider can be opened (no UI, no change to the TPM).
#[must_use]
pub fn is_available() -> bool {
    imp::is_available()
}

/// Creates the TPM key `key_name` (current user) guarded by `auth` and returns `secret`
/// encrypted to it. Fails with `AlreadyExists`-style errors if the name is taken; callers use a
/// random name. Key generation in a TPM can take several seconds.
pub fn seal(key_name: &str, auth: &[u8; 32], secret: &[u8]) -> Result<Vec<u8>, TpmError> {
    imp::seal(key_name, auth, secret)
}

/// Decrypts what [`seal`] returned, if `auth` is right. A wrong `auth` counts towards the TPM's
/// dictionary-attack lockout.
pub fn unseal(
    key_name: &str,
    auth: &[u8; 32],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    imp::unseal(key_name, auth, sealed)
}

/// Deletes the TPM key (a missing key is not an error).
pub fn delete(key_name: &str) -> Result<(), TpmError> {
    imp::delete(key_name)
}

/// Sorts a TPM / provider HRESULT into the cases callers act on.
#[must_use]
pub fn classify(hr: u32) -> TpmError {
    const TPM_E_AUTHFAIL: u32 = 0x8028_0001;
    const TPM_E_PCP_AUTHENTICATION_FAILED: u32 = 0x8029_0408;
    // What the Platform Crypto Provider returns for a refused usage authorization (seen live
    // on a TPM 2.0, 2026-11-10).
    const NTE_PERM: u32 = 0x8009_0010;
    const TPM_20_E_LOCKOUT: u32 = 0x8028_0921;
    const TPM_E_DEFEND_LOCK_RUNNING: u32 = 0x8028_0803;
    const TBS_E_TPM_NOT_FOUND: u32 = 0x8028_400F;
    const TBS_E_SERVICE_NOT_RUNNING: u32 = 0x8028_4008;
    const NTE_DEVICE_NOT_FOUND: u32 = 0x8009_0035;
    const TPM_E_PCP_DEVICE_NOT_READY: u32 = 0x8029_0401;
    const NTE_BAD_KEYSET: u32 = 0x8009_0016;
    const NTE_NOT_FOUND: u32 = 0x8009_0011;
    match hr {
        TPM_20_E_LOCKOUT | TPM_E_DEFEND_LOCK_RUNNING => TpmError::LockedOut,
        TPM_E_AUTHFAIL | TPM_E_PCP_AUTHENTICATION_FAILED | NTE_PERM => TpmError::WrongAuth,
        TBS_E_TPM_NOT_FOUND
        | TBS_E_SERVICE_NOT_RUNNING
        | NTE_DEVICE_NOT_FOUND
        | TPM_E_PCP_DEVICE_NOT_READY => TpmError::Unavailable,
        NTE_BAD_KEYSET | NTE_NOT_FOUND => TpmError::KeyMissing,
        // TPM 2.0 "format one" response codes carry the failing handle/session number in bits
        // 6 and 8-11 (TPM_RC_AUTH_FAIL from session 1 arrives as 0x8028098E): compare without it.
        c if c & 0xFFFF_F000 == 0x8028_0000 && c & 0x080 != 0 => match c & 0x0BF {
            // TPM_RC_AUTH_FAIL, TPM_RC_BAD_AUTH
            0x08E | 0x0A2 => TpmError::WrongAuth,
            _ => TpmError::Failed(c),
        },
        c => TpmError::Failed(c),
    }
}

#[cfg(not(windows))]
mod imp {
    use super::TpmError;
    use zeroize::Zeroizing;

    pub(super) fn is_available() -> bool {
        false
    }
    pub(super) fn seal(_: &str, _: &[u8; 32], _: &[u8]) -> Result<Vec<u8>, TpmError> {
        Err(TpmError::Unavailable)
    }
    pub(super) fn unseal(_: &str, _: &[u8; 32], _: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        Err(TpmError::Unavailable)
    }
    pub(super) fn delete(_: &str) -> Result<(), TpmError> {
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::{TpmError, classify};
    use crate::sys::wide;
    use std::marker::PhantomData;
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA1_ALGORITHM,
        BCRYPT_SHA256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ALLOW_DECRYPT_FLAG,
        NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY,
        NCRYPT_PAD_OAEP_FLAG, NCRYPT_PCP_USAGEAUTH_PROPERTY, NCRYPT_PROV_HANDLE,
        NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey,
        NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey,
        NCryptOpenStorageProvider, NCryptSetProperty,
    };
    use windows_sys::core::PCWSTR;
    use zeroize::{Zeroize, Zeroizing};

    /// The first byte of a sealed blob names the padding it was made with.
    const SCHEME_OAEP_SHA256: u8 = 1;
    const SCHEME_OAEP_SHA1: u8 = 2;
    const RSA_BITS: u32 = 2048;
    const RSA_BYTES: usize = 256;

    fn check(hr: i32) -> Result<(), TpmError> {
        if hr >= 0 {
            Ok(())
        } else {
            Err(classify(hr as u32))
        }
    }

    struct Provider(NCRYPT_PROV_HANDLE);

    impl Provider {
        fn open_key(&self, key_name: &str) -> Result<Key<'_>, TpmError> {
            let name = wide(key_name);
            let mut handle: NCRYPT_KEY_HANDLE = 0;
            // SAFETY: provider handle is open; name is a NUL-terminated wide string.
            check(unsafe {
                NCryptOpenKey(
                    self.0,
                    &raw mut handle,
                    name.as_ptr(),
                    0,
                    NCRYPT_SILENT_FLAG,
                )
            })?;
            Ok(Key {
                handle,
                _provider: PhantomData,
            })
        }

        fn create_key(&self, key_name: &str) -> Result<Key<'_>, TpmError> {
            let name = wide(key_name);
            let mut handle: NCRYPT_KEY_HANDLE = 0;
            // SAFETY: provider handle is open; name and algorithm are NUL-terminated wide strings.
            check(unsafe {
                NCryptCreatePersistedKey(
                    self.0,
                    &raw mut handle,
                    BCRYPT_RSA_ALGORITHM,
                    name.as_ptr(),
                    0,
                    NCRYPT_SILENT_FLAG,
                )
            })?;
            Ok(Key {
                handle,
                _provider: PhantomData,
            })
        }
    }

    impl Drop for Provider {
        fn drop(&mut self) {
            // SAFETY: a handle we opened and free exactly once.
            unsafe { NCryptFreeObject(self.0 as NCRYPT_HANDLE) };
        }
    }

    /// A CNG key handle tied to the lifetime of the [`Provider`] that opened it, ensuring
    /// `NCryptFreeObject(hKey)` always runs before `NCryptFreeObject(hProvider)`.
    struct Key<'a> {
        handle: NCRYPT_KEY_HANDLE,
        _provider: PhantomData<&'a Provider>,
    }

    impl Key<'_> {
        /// Deletes the persisted key; NCryptDeleteKey frees the handle when it succeeds. (The
        /// Platform Crypto Provider refuses NCRYPT_SILENT_FLAG here with NTE_BAD_FLAGS.)
        fn delete(self) -> Result<(), TpmError> {
            let handle = self.handle;
            // SAFETY: a valid key handle; on success the handle is freed by the call.
            let hr = unsafe { NCryptDeleteKey(handle, 0) };
            if hr >= 0 {
                std::mem::forget(self);
            }
            check(hr)
        }

        fn set(&self, property: PCWSTR, value: &[u8]) -> Result<(), TpmError> {
            let len = u32::try_from(value.len()).map_err(|_| TpmError::Failed(0))?;
            // SAFETY: `value` is valid for `len` bytes for the duration of the call.
            check(unsafe {
                NCryptSetProperty(
                    self.handle as NCRYPT_HANDLE,
                    property,
                    value.as_ptr(),
                    len,
                    NCRYPT_SILENT_FLAG,
                )
            })
        }
    }

    impl Drop for Key<'_> {
        fn drop(&mut self) {
            // SAFETY: a handle we opened and free exactly once while its provider is still open.
            unsafe { NCryptFreeObject(self.handle as NCRYPT_HANDLE) };
        }
    }

    fn provider() -> Result<Provider, TpmError> {
        let mut handle: NCRYPT_PROV_HANDLE = 0;
        // SAFETY: out-pointer to a local; the provider name is a static wide string.
        let hr =
            unsafe { NCryptOpenStorageProvider(&raw mut handle, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
        if hr < 0 {
            return Err(TpmError::Unavailable);
        }
        Ok(Provider(handle))
    }

    fn padding(scheme: u8) -> Option<BCRYPT_OAEP_PADDING_INFO> {
        let alg = match scheme {
            SCHEME_OAEP_SHA256 => BCRYPT_SHA256_ALGORITHM,
            SCHEME_OAEP_SHA1 => BCRYPT_SHA1_ALGORITHM,
            _ => return None,
        };
        Some(BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: alg,
            pbLabel: std::ptr::null_mut(),
            cbLabel: 0,
        })
    }

    fn encrypt(key: &Key<'_>, scheme: u8, data: &[u8]) -> Result<Vec<u8>, TpmError> {
        let info = padding(scheme).ok_or(TpmError::Failed(0))?;
        let len = u32::try_from(data.len()).map_err(|_| TpmError::Failed(0))?;
        let mut out = vec![0u8; RSA_BYTES];
        let mut written = 0u32;
        // SAFETY: input, padding info and output buffers are valid for the call.
        check(unsafe {
            NCryptEncrypt(
                key.handle,
                data.as_ptr(),
                len,
                (&raw const info).cast(),
                out.as_mut_ptr(),
                RSA_BYTES as u32,
                &raw mut written,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        })?;
        out.truncate(written as usize);
        Ok(out)
    }

    fn decrypt(key: &Key<'_>, scheme: u8, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let info = padding(scheme).ok_or(TpmError::Failed(0))?;
        let len = u32::try_from(data.len()).map_err(|_| TpmError::Failed(0))?;
        let mut out = Zeroizing::new(vec![0u8; RSA_BYTES]);
        let mut written = 0u32;
        // SAFETY: input, padding info and output buffers are valid for the call.
        check(unsafe {
            NCryptDecrypt(
                key.handle,
                data.as_ptr(),
                len,
                (&raw const info).cast(),
                out.as_mut_ptr(),
                RSA_BYTES as u32,
                &raw mut written,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        })?;
        let n = (written as usize).min(RSA_BYTES);
        let plain = Zeroizing::new(out[..n].to_vec());
        out.zeroize();
        Ok(plain)
    }

    pub(super) fn is_available() -> bool {
        provider().is_ok()
    }

    pub(super) fn seal(
        key_name: &str,
        auth: &[u8; 32],
        secret: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        let prov = provider()?;
        let key = prov.create_key(key_name)?;
        key.set(NCRYPT_LENGTH_PROPERTY, &RSA_BITS.to_le_bytes())?;
        key.set(
            NCRYPT_KEY_USAGE_PROPERTY,
            &NCRYPT_ALLOW_DECRYPT_FLAG.to_le_bytes(),
        )?;
        key.set(NCRYPT_PCP_USAGEAUTH_PROPERTY, auth)?;
        // SAFETY: a key handle being created while its provider is open.
        check(unsafe { NCryptFinalizeKey(key.handle, NCRYPT_SILENT_FLAG) })?;

        // Find a padding this TPM decrypts (OAEP with SHA-256 where supported), and prove the
        // round trip before anything depends on it.
        let mut last = TpmError::Failed(0);
        for scheme in [SCHEME_OAEP_SHA256, SCHEME_OAEP_SHA1] {
            let attempt = encrypt(&key, scheme, secret).and_then(|c| {
                key.set(NCRYPT_PCP_USAGEAUTH_PROPERTY, auth)?;
                let back = decrypt(&key, scheme, &c)?;
                if back.as_slice() == secret {
                    Ok(c)
                } else {
                    Err(TpmError::Failed(0))
                }
            });
            match attempt {
                Ok(c) => {
                    let mut sealed = Vec::with_capacity(1 + c.len());
                    sealed.push(scheme);
                    sealed.extend_from_slice(&c);
                    return Ok(sealed);
                }
                Err(e) => last = e,
            }
        }
        let _ = key.delete();
        Err(last)
    }

    pub(super) fn unseal(
        key_name: &str,
        auth: &[u8; 32],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let (&scheme, ciphertext) = sealed.split_first().ok_or(TpmError::Failed(0))?;
        let prov = provider()?;
        let key = prov.open_key(key_name)?;
        key.set(NCRYPT_PCP_USAGEAUTH_PROPERTY, auth)?;
        decrypt(&key, scheme, ciphertext)
    }

    pub(super) fn delete(key_name: &str) -> Result<(), TpmError> {
        let prov = provider()?;
        match prov.open_key(key_name) {
            Ok(key) => key.delete(),
            Err(TpmError::KeyMissing) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{TpmError, classify};

    #[test]
    fn classifies_tpm_results() {
        assert_eq!(classify(0x8028_098E), TpmError::WrongAuth);
        assert_eq!(classify(0x8028_008E), TpmError::WrongAuth);
        assert_eq!(classify(0x8028_01A2), TpmError::WrongAuth);
        assert_eq!(classify(0x8029_0408), TpmError::WrongAuth);
        assert_eq!(classify(0x8009_0010), TpmError::WrongAuth);
        assert_eq!(classify(0x8028_0921), TpmError::LockedOut);
        assert_eq!(classify(0x8028_400F), TpmError::Unavailable);
        assert_eq!(classify(0x8009_0016), TpmError::KeyMissing);
        assert_eq!(classify(0x8028_0084), TpmError::Failed(0x8028_0084));
        assert_eq!(classify(0x8007_0005), TpmError::Failed(0x8007_0005));
    }

    #[cfg(windows)]
    #[test]
    fn provider_query_has_no_side_effects() {
        // Opening the provider creates nothing; it just must not panic either way.
        let _ = super::is_available();
    }

    /// Creates a real TPM key, so it only runs with PASSW0RD_TPM_LIVE=1. It tries ONE wrong
    /// value: that counts once towards the TPM's dictionary-attack lockout (like one mistyped
    /// Windows Hello PIN) and heals over time.
    #[cfg(windows)]
    #[test]
    fn live_seal_unseal_wrong_auth() {
        if std::env::var_os("PASSW0RD_TPM_LIVE").is_none() {
            return;
        }
        let name = format!("Passw0rd test {}", std::process::id());
        let auth = [7u8; 32];
        let secret = [42u8; 32];
        let started = std::time::Instant::now();
        let sealed = match super::seal(&name, &auth, &secret) {
            Ok(s) => s,
            Err(TpmError::Unavailable) => return,
            Err(e) => panic!("seal: {e}"),
        };
        let created = started.elapsed();
        let right = super::unseal(&name, &auth, &sealed).map(|s| s.to_vec());
        let wrong = super::unseal(&name, &[8u8; 32], &sealed).map(|s| s.to_vec());
        let deleted = super::delete(&name);
        let gone = super::unseal(&name, &auth, &sealed).map(|s| s.to_vec());
        let report = format!("scheme {}, key created in {created:?}", sealed[0]);
        assert_eq!(right, Ok(secret.to_vec()), "{report}");
        assert_eq!(wrong, Err(TpmError::WrongAuth), "{report}");
        assert_eq!(deleted, Ok(()), "{report}");
        assert_eq!(gone, Err(TpmError::KeyMissing), "{report}");
    }
}
