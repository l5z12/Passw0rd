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
    region: imp::Region<N>,
}

impl<const N: usize> LockedBox<N> {
    /// A zero-filled box.
    #[must_use]
    pub fn new() -> Self {
        Self {
            region: imp::Region::new(),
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
        self.region.as_bytes()
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8; N] {
        self.region.as_bytes_mut()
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
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc,
        VirtualFree, VirtualLock, VirtualUnlock,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
    };

    const PAGE: usize = 4096;
    /// Extra working-set quota requested once so that VirtualLock has room for all root keys.
    const EXTRA_WORKING_SET: usize = 4 * 1024 * 1024;

    pub(super) struct Region<const N: usize> {
        /// Base of the 3-part reservation: `[guard | payload | guard]`.
        base: *mut c_void,
        /// Committed, locked payload page(s) at `base + PAGE`.
        payload: *mut c_void,
        len: usize,
        locked: bool,
        wer: bool,
    }

    // SAFETY: the region exclusively owns its pages; shared access only yields `&[u8; N]`.
    unsafe impl<const N: usize> Send for Region<N> {}
    // SAFETY: see above; mutation requires `&mut self`.
    unsafe impl<const N: usize> Sync for Region<N> {}

    impl<const N: usize> Region<N> {
        pub(super) fn new() -> Self {
            let oom = |size: usize| -> ! {
                std::alloc::handle_alloc_error(
                    std::alloc::Layout::from_size_align(size, PAGE)
                        .unwrap_or_else(|_| std::alloc::Layout::new::<u8>()),
                )
            };
            if N > isize::MAX as usize {
                oom(PAGE);
            }
            let Some(len) = N.max(1).div_ceil(PAGE).checked_mul(PAGE) else {
                oom(PAGE);
            };
            let Some(total) = len.checked_add(2 * PAGE) else {
                oom(len);
            };
            // Reserve `[guard | payload | guard]` as PAGE_NOACCESS so linear out-of-bounds
            // accesses from adjacent native memory fault immediately instead of reading or
            // corrupting key pages.
            // SAFETY: fresh address-space reservation; no existing memory is touched.
            let base = unsafe { VirtualAlloc(std::ptr::null(), total, MEM_RESERVE, PAGE_NOACCESS) };
            if base.is_null() {
                oom(total);
            }
            // SAFETY: `total == len + 2 * PAGE`, so `base + PAGE` is inside our reservation.
            let payload = unsafe { base.byte_add(PAGE) };
            // SAFETY: committing only the middle `len` bytes inside our own reservation.
            let committed = unsafe { VirtualAlloc(payload, len, MEM_COMMIT, PAGE_READWRITE) };
            if committed.is_null() {
                // SAFETY: releases the reservation made above after commit failed.
                unsafe { VirtualFree(base, 0, MEM_RELEASE) };
                oom(len);
            }
            let locked = lock(payload, len);
            let wer = u32::try_from(len)
                // SAFETY: registers our own committed payload region; unregistered in Drop.
                .map(|l| unsafe { WerRegisterExcludedMemoryBlock(payload, l) } >= 0)
                .unwrap_or(false);
            Self {
                base,
                payload,
                len,
                locked,
                wer,
            }
        }

        pub(super) fn as_bytes(&self) -> &[u8; N] {
            // SAFETY: `payload` is at least N bytes, page aligned, zero-initialized by
            // VirtualAlloc, and lives as long as `self`.
            unsafe { &*self.payload.cast::<[u8; N]>() }
        }

        pub(super) fn as_bytes_mut(&mut self) -> &mut [u8; N] {
            // SAFETY: as above; `&mut self` guarantees exclusive access.
            unsafe { &mut *self.payload.cast::<[u8; N]>() }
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
                SetProcessWorkingSetSize(
                    process,
                    min.saturating_add(EXTRA_WORKING_SET),
                    max.saturating_add(EXTRA_WORKING_SET),
                )
            };
        }
    }

    impl<const N: usize> Drop for Region<N> {
        fn drop(&mut self) {
            if self.wer {
                // SAFETY: matches the registration in `new`.
                unsafe { WerUnregisterExcludedMemoryBlock(self.payload) };
            }
            if self.locked {
                // SAFETY: matches the successful VirtualLock in `new`.
                unsafe { VirtualUnlock(self.payload, self.len) };
            }
            // SAFETY: releases the whole reservation (guard pages + payload) made in `new`, once.
            unsafe { VirtualFree(self.base, 0, MEM_RELEASE) };
        }
    }
}

#[cfg(not(windows))]
#[forbid(unsafe_code)]
mod imp {
    pub(super) struct Region<const N: usize> {
        buf: Box<[u8; N]>,
    }

    impl<const N: usize> Region<N> {
        pub(super) fn new() -> Self {
            Self {
                buf: Box::new([0u8; N]),
            }
        }

        pub(super) fn as_bytes(&self) -> &[u8; N] {
            &self.buf
        }

        pub(super) fn as_bytes_mut(&mut self) -> &mut [u8; N] {
            &mut self.buf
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

    #[cfg(windows)]
    #[test]
    fn guard_pages_surround_payload() {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_READWRITE, VirtualQuery,
        };
        let b = LockedBox::<32>::from_fn(|k| k.copy_from_slice(&[0x5Au8; 32]));
        let ptr = b.as_bytes().as_ptr();
        let query = |addr: *const u8| {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: VirtualQuery inspects virtual memory metadata without dereferencing `addr`.
            let n = unsafe { VirtualQuery(addr.cast(), &raw mut info, size_of_val(&info)) };
            assert_ne!(n, 0);
            info
        };
        // SAFETY: computing addresses of the adjacent guard pages within our 3-page reservation.
        let before = query(unsafe { ptr.byte_sub(4096) });
        let payload = query(ptr);
        // SAFETY: as above.
        let after = query(unsafe { ptr.byte_add(4096) });

        assert_eq!(before.State, MEM_RESERVE);
        assert_eq!(before.Protect, 0);
        assert_eq!(payload.State, MEM_COMMIT);
        assert_eq!(payload.Protect, PAGE_READWRITE);
        assert_eq!(after.State, MEM_RESERVE);
        assert_eq!(after.Protect, 0);
    }
}
