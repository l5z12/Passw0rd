use std::fmt;

use zeroize::Zeroize;

use crate::LockedBox;

/// A key of `N` bytes (`N` a multiple of 16) kept encrypted in memory with
/// `CryptProtectMemory(CRYPTPROTECTMEMORY_SAME_PROCESS)` except while [`ProtectedKey::expose`] runs.
///
/// The process-bound encryption key lives in the kernel, so a memory dump, the hibernation file or
/// a cold-boot image of this process does not contain usable key bytes.
pub struct ProtectedKey<const N: usize> {
    sealed: LockedBox<N>,
}

impl<const N: usize> ProtectedKey<N> {
    const VALID: () = assert!(
        N > 0 && N.is_multiple_of(16),
        "CryptProtectMemory needs multiples of 16 bytes"
    );

    /// Builds a key by writing the plaintext into locked memory, then sealing it in place.
    #[must_use]
    pub fn from_fn(init: impl FnOnce(&mut [u8; N])) -> Self {
        let () = Self::VALID;
        let mut sealed = LockedBox::<N>::from_fn(init);
        imp::protect(sealed.as_bytes_mut());
        Self { sealed }
    }

    /// Copies `bytes` (exactly `N`) into a new protected key.
    #[must_use]
    pub fn from_slice(bytes: &[u8; N]) -> Self {
        Self::from_fn(|k| k.copy_from_slice(bytes))
    }

    /// Runs `f` with the plaintext key in a locked scratch buffer that is wiped afterwards.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8; N]) -> R) -> R {
        let mut scratch = LockedBox::<N>::from_fn(|s| s.copy_from_slice(self.sealed.as_bytes()));
        imp::unprotect(scratch.as_bytes_mut());
        let result = f(scratch.as_bytes());
        scratch.as_bytes_mut().zeroize();
        result
    }

    /// An independent copy of this key.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        self.expose(Self::from_slice)
    }
}

impl<const N: usize> fmt::Debug for ProtectedKey<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProtectedKey<{N}>(<redacted>)")
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory, CryptUnprotectMemory,
    };

    pub(super) fn protect(buf: &mut [u8]) {
        let len = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` is a valid, writable, 16-byte-multiple region (checked at compile time).
        let ok = unsafe {
            CryptProtectMemory(
                buf.as_mut_ptr().cast(),
                len,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        } != 0;
        // Fail closed: never continue with a key we believe is sealed but is not.
        assert!(ok, "CryptProtectMemory failed");
    }

    pub(super) fn unprotect(buf: &mut [u8]) {
        let len = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: as above.
        let ok = unsafe {
            CryptUnprotectMemory(
                buf.as_mut_ptr().cast(),
                len,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        } != 0;
        assert!(ok, "CryptUnprotectMemory failed");
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn protect(_buf: &mut [u8]) {}
    pub(super) fn unprotect(_buf: &mut [u8]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_bytes_differ_and_expose_restores() {
        let plain = [0x42u8; 32];
        let key = ProtectedKey::<32>::from_slice(&plain);
        #[cfg(windows)]
        assert_ne!(key.sealed.as_bytes(), &plain, "key must be sealed at rest");
        key.expose(|k| assert_eq!(k, &plain));
        let copy = key.duplicate();
        copy.expose(|k| assert_eq!(k, &plain));
    }
}
