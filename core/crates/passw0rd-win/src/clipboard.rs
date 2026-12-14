//! Clipboard access performed entirely in the core, so copied secrets never become .NET strings.
//!
//! Sensitive copies are tagged with the formats Windows and well-behaved clipboard managers honour:
//! `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` (Win+V
//! history) and `CanUploadToCloudClipboard = 0` (cross-device sync).

use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum ClipboardError {
    #[error("the clipboard is in use by another program")]
    Busy,
    #[error("clipboard operation failed")]
    Failed,
    #[error("the clipboard does not contain text")]
    NoText,
}

/// Copies `text` and returns the clipboard sequence number identifying this content.
pub fn copy_text(text: &str, owner_hwnd: u64, sensitive: bool) -> Result<u32, ClipboardError> {
    imp::copy_text(text, owner_hwnd, sensitive)
}

/// Empties the clipboard only if it still holds the content identified by `sequence`.
#[must_use]
pub fn clear_if_unchanged(sequence: u32) -> bool {
    imp::clear_if_unchanged(sequence)
}

/// Reads the clipboard text as UTF-16 into zeroizing memory (used for pasting into SecureInput).
pub fn read_text() -> Result<Zeroizing<Vec<u16>>, ClipboardError> {
    imp::read_text()
}

#[cfg(not(windows))]
mod imp {
    use super::ClipboardError;
    use zeroize::Zeroizing;

    pub(super) fn copy_text(_: &str, _: u64, _: bool) -> Result<u32, ClipboardError> {
        Err(ClipboardError::Failed)
    }
    pub(super) fn clear_if_unchanged(_: u32) -> bool {
        false
    }
    pub(super) fn read_text() -> Result<Zeroizing<Vec<u16>>, ClipboardError> {
        Err(ClipboardError::NoText)
    }
}

#[cfg(windows)]
mod imp {
    use super::ClipboardError;
    use crate::sys::wide;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use zeroize::{Zeroize, Zeroizing};

    /// Holds the clipboard open; closes it on drop.
    struct Open;

    impl Open {
        fn new(owner: u64) -> Result<Self, ClipboardError> {
            // Another process may hold the clipboard briefly; retry for ~200 ms.
            for _ in 0..20 {
                // SAFETY: plain call; the owner window may be null.
                if unsafe { OpenClipboard(owner as usize as *mut c_void) } != 0 {
                    return Ok(Self);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(ClipboardError::Busy)
        }
    }

    impl Drop for Open {
        fn drop(&mut self) {
            // SAFETY: we opened the clipboard in `new`.
            unsafe { CloseClipboard() };
        }
    }

    /// A moveable global memory block owned by us until transferred to the clipboard.
    struct OwnedGlobal(HGLOBAL);

    impl OwnedGlobal {
        fn alloc(len: usize) -> Result<Self, ClipboardError> {
            // SAFETY: plain allocation call.
            let h = unsafe { GlobalAlloc(GMEM_MOVEABLE, len.max(1)) };
            if h.is_null() {
                return Err(ClipboardError::Failed);
            }
            Ok(Self(h))
        }

        fn into_raw(self) -> HGLOBAL {
            let h = self.0;
            std::mem::forget(self);
            h
        }
    }

    impl Drop for OwnedGlobal {
        fn drop(&mut self) {
            // Wipe before freeing in case ownership never transferred on a sensitive copy.
            // SAFETY: still owned by us; lock and zeroize the allocated size before freeing.
            if let Ok(lock) = unsafe { LockedGlobal::lock(self.0) } {
                // SAFETY: `self.0` is a valid owned HGLOBAL.
                let size = unsafe { GlobalSize(self.0) };
                if size > 0 {
                    // SAFETY: `lock.ptr` is writable for `size` bytes while locked.
                    unsafe { std::slice::from_raw_parts_mut(lock.ptr.cast::<u8>(), size) }
                        .zeroize();
                }
            }
            // SAFETY: still owned by us (ownership never transferred to the clipboard).
            unsafe { GlobalFree(self.0) };
        }
    }

    /// RAII lock on an `HGLOBAL`; unlocks on drop.
    struct LockedGlobal {
        handle: HGLOBAL,
        ptr: *mut c_void,
    }

    impl LockedGlobal {
        /// # Safety
        /// `handle` must be a valid `HGLOBAL` that outlives the returned guard.
        unsafe fn lock(handle: HGLOBAL) -> Result<Self, ClipboardError> {
            // SAFETY: guaranteed by caller.
            let ptr = unsafe { GlobalLock(handle) };
            if ptr.is_null() {
                return Err(ClipboardError::Failed);
            }
            Ok(Self { handle, ptr })
        }
    }

    impl Drop for LockedGlobal {
        fn drop(&mut self) {
            // SAFETY: matches the successful `GlobalLock` in `lock`.
            unsafe { GlobalUnlock(self.handle) };
        }
    }

    /// Copies `bytes` into a new moveable global block owned by the caller.
    fn global_from(bytes: &[u8]) -> Result<OwnedGlobal, ClipboardError> {
        let block = OwnedGlobal::alloc(bytes.len())?;
        // SAFETY: `block.0` is a valid owned HGLOBAL of at least `bytes.len()` bytes.
        let lock = unsafe { LockedGlobal::lock(block.0) }?;
        // SAFETY: `lock.ptr` points to at least `bytes.len()` writable bytes.
        let dst = unsafe { std::slice::from_raw_parts_mut(lock.ptr.cast::<u8>(), bytes.len()) };
        dst.copy_from_slice(bytes);
        drop(lock);
        Ok(block)
    }

    fn set(format: u32, bytes: &[u8]) -> Result<(), ClipboardError> {
        let block = global_from(bytes)?;
        // SAFETY: the clipboard is open and emptied by us; on success the system owns the handle.
        if unsafe { SetClipboardData(format, block.0 as HANDLE) }.is_null() {
            return Err(ClipboardError::Failed);
        }
        let _ = block.into_raw();
        Ok(())
    }

    fn register(name: &str) -> u32 {
        let wide = wide(name);
        // SAFETY: NUL-terminated string.
        unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
    }

    pub(super) fn copy_text(
        text: &str,
        owner: u64,
        sensitive: bool,
    ) -> Result<u32, ClipboardError> {
        let mut utf16: Zeroizing<Vec<u16>> =
            Zeroizing::new(text.encode_utf16().chain(std::iter::once(0)).collect());
        let mut bytes: Zeroizing<Vec<u8>> =
            Zeroizing::new(utf16.iter().flat_map(|u| u.to_le_bytes()).collect());
        utf16.zeroize();

        let _open = Open::new(owner)?;
        // SAFETY: the clipboard is open.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(ClipboardError::Failed);
        }
        let result = set(u32::from(CF_UNICODETEXT), &bytes);
        bytes.zeroize();
        result?;
        if sensitive {
            let zero = 0u32.to_le_bytes();
            // Best effort: older Windows builds ignore unknown formats.
            let _ = set(
                register("ExcludeClipboardContentFromMonitorProcessing"),
                &zero,
            );
            let _ = set(register("CanIncludeInClipboardHistory"), &zero);
            let _ = set(register("CanUploadToCloudClipboard"), &zero);
        }
        drop(_open);
        // SAFETY: plain call.
        Ok(unsafe { GetClipboardSequenceNumber() })
    }

    pub(super) fn clear_if_unchanged(sequence: u32) -> bool {
        // SAFETY: plain call.
        if unsafe { GetClipboardSequenceNumber() } != sequence {
            return false;
        }
        let Ok(_open) = Open::new(0) else {
            return false;
        };
        // SAFETY: the clipboard is open.
        unsafe { EmptyClipboard() != 0 }
    }

    pub(super) fn read_text() -> Result<Zeroizing<Vec<u16>>, ClipboardError> {
        let _open = Open::new(0)?;
        // SAFETY: the clipboard is open; the handle stays owned by the system.
        let h = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT)) };
        if h.is_null() {
            return Err(ClipboardError::NoText);
        }
        let global = h as HGLOBAL;
        // SAFETY: CF_UNICODETEXT data is an HGLOBAL.
        let units = unsafe { GlobalSize(global) } / 2;
        // SAFETY: `global` stays valid while `_open` holds the clipboard open.
        let lock = unsafe { LockedGlobal::lock(global) }?;
        // SAFETY: GlobalAlloc blocks are at least 8-byte aligned; `units` u16s fit in GlobalSize.
        let slice = unsafe { std::slice::from_raw_parts(lock.ptr.cast::<u16>(), units) };
        let out = Zeroizing::new(slice.iter().copied().take_while(|&u| u != 0).collect());
        Ok(out)
    }
}
