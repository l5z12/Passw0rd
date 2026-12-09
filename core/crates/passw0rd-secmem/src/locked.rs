use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroize;

static LOCK_FAILED: AtomicBool = AtomicBool::new(false);

/// `false` once any `VirtualLock` failed (the box still works, but may be paged out).
#[must_use]
pub fn memory_locking_available() -> bool {
    !LOCK_FAILED.load(Ordering::Relaxed)
}

/// `N` secret bytes on dedicated pages that are locked in RAM and excluded from crash dumps.
/// The bytes are zeroized when the box is dropped. `Debug` never prints the content.
pub struct LockedBox<const N: usize> {
    region: imp::Region,
}

impl<const N: usize> LockedBox<N> {
    /// A zero-filled box.
    #[must_use]
    pub fn new() -> Self {
        Self {
            region: imp::Region::new(N),
        }
    }

    /// A box filled by `init` (which writes directly into locked memory, avoiding stack copies).
    #[must_use]
    pub fn from_fn(init: impl FnOnce(&mut [u8; N])) -> Self {
        let mut b = Self::new();
        init(b.as_bytes_mut());
        b
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; N] {
        // SAFETY: the region is at least N bytes, page aligned and lives as long as `self`.
        unsafe { &*self.region.ptr().cast::<[u8; N]>() }
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as above; `&mut self` guarantees exclusive access.
        unsafe { &mut *self.region.ptr().cast::<[u8; N]>() }
    }
}

impl<const N: usize> Default for LockedBox<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for LockedBox<N> {
    fn drop(&mut self) {
        self.as_bytes_mut().zeroize();
        // `Region::drop` then unlocks, unregisters and releases the pages.
    }
}

impl<const N: usize> fmt::Debug for LockedBox<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedBox<{N}>(<redacted>)")
    }
}

// SAFETY: the box exclusively owns its pages; shared access only yields `&[u8; N]`.
unsafe impl<const N: usize> Send for LockedBox<N> {}
// SAFETY: see above; mutation requires `&mut self`.
unsafe impl<const N: usize> Sync for LockedBox<N> {}

#[cfg(windows)]
mod imp {
    use super::LOCK_FAILED;
    use std::ffi::c_void;
    use std::sync::Once;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::System::ErrorReporting::{
        WerRegisterExcludedMemoryBlock, WerUnregisterExcludedMemoryBlock,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualLock, VirtualUnlock,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
    };

    const PAGE: usize = 4096;
    /// Extra working-set quota requested once so that VirtualLock has room for all root keys.
    const EXTRA_WORKING_SET: usize = 4 * 1024 * 1024;

    pub(super) struct Region {
        ptr: *mut c_void,
        len: usize,
        locked: bool,
        wer: bool,
    }

    impl Region {
        pub(super) fn new(n: usize) -> Self {
            let len = n.max(1).div_ceil(PAGE) * PAGE;
            // SAFETY: fresh reservation+commit of `len` bytes; no existing memory is touched.
            let ptr = unsafe {
                VirtualAlloc(
                    std::ptr::null(),
                    len,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if ptr.is_null() {
                std::alloc::handle_alloc_error(
                    std::alloc::Layout::from_size_align(len, PAGE)
                        .unwrap_or_else(|_| std::alloc::Layout::new::<u8>()),
                );
            }
            let locked = lock(ptr, len);
            let wer = u32::try_from(len)
                // SAFETY: registers our own committed region; unregistered in Drop.
                .map(|l| unsafe { WerRegisterExcludedMemoryBlock(ptr, l) } >= 0)
                .unwrap_or(false);
            Self {
                ptr,
                len,
                locked,
                wer,
            }
        }

        pub(super) fn ptr(&self) -> *mut u8 {
            self.ptr.cast()
        }
    }

    fn lock(ptr: *mut c_void, len: usize) -> bool {
        // SAFETY: `ptr`/`len` describe a region we just committed.
        if unsafe { VirtualLock(ptr, len) } != 0 {
            return true;
        }
        static GROW: Once = Once::new();
        GROW.call_once(grow_working_set);
        // SAFETY: as above.
        let ok = unsafe { VirtualLock(ptr, len) } != 0;
        if !ok {
            LOCK_FAILED.store(true, Ordering::Relaxed);
        }
        ok
    }

    fn grow_working_set() {
        let (mut min, mut max) = (0usize, 0usize);
        // SAFETY: pseudo-handle of the current process; out-params are valid locals.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: valid handle and out-pointers.
        if unsafe { GetProcessWorkingSetSize(process, &raw mut min, &raw mut max) } != 0 {
            // SAFETY: valid handle; raising our own quota.
            unsafe {
                SetProcessWorkingSetSize(process, min + EXTRA_WORKING_SET, max + EXTRA_WORKING_SET)
            };
        }
    }

    impl Drop for Region {
        fn drop(&mut self) {
            if self.wer {
                // SAFETY: matches the registration in `new`.
                unsafe { WerUnregisterExcludedMemoryBlock(self.ptr) };
            }
            if self.locked {
                // SAFETY: matches the successful VirtualLock in `new`.
                unsafe { VirtualUnlock(self.ptr, self.len) };
            }
            // SAFETY: releases the whole reservation made in `new`, exactly once.
            unsafe { VirtualFree(self.ptr, 0, MEM_RELEASE) };
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) struct Region {
        buf: Box<[u8]>,
    }

    impl Region {
        pub(super) fn new(n: usize) -> Self {
            Self {
                buf: vec![0u8; n.max(1)].into_boxed_slice(),
            }
        }

        pub(super) fn ptr(&self) -> *mut u8 {
            self.buf.as_ptr().cast_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn box_round_trips_and_redacts_debug() {
        let b = LockedBox::<32>::from_fn(|k| k.copy_from_slice(&[7u8; 32]));
        assert_eq!(b.as_bytes(), &[7u8; 32]);
        assert_eq!(format!("{b:?}"), "LockedBox<32>(<redacted>)");
    }

    #[test]
    fn many_boxes_lock() {
        let boxes: Vec<_> = (0..64).map(|_| LockedBox::<64>::new()).collect();
        assert_eq!(boxes.len(), 64);
        assert!(memory_locking_available());
    }
}
