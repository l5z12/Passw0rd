//! DPAPI (CryptProtectData, current user scope): seals data to this Windows account on this device.

use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("Windows data protection (DPAPI) failed")]
pub struct DpapiError;

/// Fixed application entropy: other programs calling CryptUnprotectData on our files must also
/// know this value (a speed bump, not a security boundary).
const ENTROPY: &[u8] = b"Passw0rd device-local unlock v1";

pub fn protect(data: &[u8]) -> Result<Vec<u8>, DpapiError> {
    imp::protect(data)
}

pub fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
    imp::unprotect(data)
}

#[cfg(not(windows))]
mod imp {
    use super::DpapiError;
    use zeroize::Zeroizing;

    pub(super) fn protect(_: &[u8]) -> Result<Vec<u8>, DpapiError> {
        Err(DpapiError)
    }
    pub(super) fn unprotect(_: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
        Err(DpapiError)
    }
}

#[cfg(windows)]
mod imp {
    use super::{DpapiError, ENTROPY};
    use std::ptr;
    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize, Zeroizing};

    fn blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, DpapiError> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).map_err(|_| DpapiError)?,
            pbData: data.as_ptr().cast_mut(),
        })
    }

    /// Copies the system-allocated output, wiping and freeing it even on unwind.
    struct DpapiOutput(CRYPT_INTEGER_BLOB);

    impl Drop for DpapiOutput {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
                if self.0.cbData > 0 {
                    // SAFETY: DPAPI returned `cbData` writable bytes at `pbData`.
                    unsafe {
                        std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize)
                    }
                    .zeroize();
                }
                // SAFETY: the buffer was LocalAlloc'd by DPAPI and is freed exactly once.
                unsafe { LocalFree(self.0.pbData as HLOCAL) };
            }
        }
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        let guard = DpapiOutput(out);
        if guard.0.pbData.is_null() || guard.0.cbData == 0 {
            return Zeroizing::new(Vec::new());
        }
        // SAFETY: on success DPAPI returns `cbData` valid bytes at `pbData`.
        let slice = unsafe { std::slice::from_raw_parts(guard.0.pbData, guard.0.cbData as usize) };
        Zeroizing::new(slice.to_vec())
    }

    pub(super) fn protect(data: &[u8]) -> Result<Vec<u8>, DpapiError> {
        let input = blob(data)?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: all blobs point to valid memory for the duration of the call.
        let ok = unsafe {
            CryptProtectData(
                &raw const input,
                ptr::null(),
                &raw const entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        } != 0;
        if !ok {
            return Err(DpapiError);
        }
        Ok(take(out).to_vec())
    }

    pub(super) fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
        let input = blob(data)?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: as above.
        let ok = unsafe {
            CryptUnprotectData(
                &raw const input,
                ptr::null_mut(),
                &raw const entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        } != 0;
        if !ok {
            return Err(DpapiError);
        }
        Ok(take(out))
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn round_trip_and_tamper() {
        let sealed = super::protect(b"device secret").unwrap_or_default();
        assert!(!sealed.is_empty());
        assert_eq!(
            super::unprotect(&sealed)
                .map(|v| v.to_vec())
                .unwrap_or_default(),
            b"device secret"
        );
        let mut bad = sealed.clone();
        let n = bad.len() / 2;
        bad[n] ^= 1;
        assert!(super::unprotect(&bad).is_err());
    }
}
