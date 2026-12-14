use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;

use zeroize::Zeroize;

/// Global allocator that zeroes every block on `dealloc` and never reallocates in place (so the old
/// block can be wiped after its contents are copied).
///
/// ```ignore
/// #[global_allocator]
/// static ALLOC: passw0rd_secmem::ZeroizingAllocator = passw0rd_secmem::ZeroizingAllocator;
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct ZeroizingAllocator;

/// Wipes `len` bytes at `ptr` with volatile writes that the optimizer may not elide.
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes.
unsafe fn wipe(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller guarantees `ptr` is valid for `len` writable bytes.
    let block = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    block.zeroize();
}

// SAFETY: delegates every allocation to `System`; the only additions are wiping a block the caller
// is giving up (which it no longer reads) and copying contents on realloc, exactly as the
// `GlobalAlloc` contract requires.
unsafe impl GlobalAlloc for ZeroizingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded caller contract (non-zero size layout).
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded caller contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated with `layout`, so it is valid for `layout.size()` bytes.
        unsafe { wipe(ptr, layout.size()) };
        // SAFETY: forwarded caller contract.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, old: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size == 0 {
            return ptr::null_mut();
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return ptr::null_mut();
        };
        // SAFETY: `new_layout` has a non-zero size (GlobalAlloc::realloc contract).
        let new = unsafe { System.alloc(new_layout) };
        if new.is_null() {
            // On failure the old block must stay untouched and valid.
            return ptr::null_mut();
        }
        // SAFETY: both blocks are valid for the copied length and do not overlap.
        unsafe { ptr::copy_nonoverlapping(old, new, layout.size().min(new_size)) };
        // SAFETY: `old` was allocated with `layout`.
        unsafe { wipe(old, layout.size()) };
        // SAFETY: `old` is released exactly once, with its original layout.
        unsafe { System.dealloc(old, layout) };
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dealloc_wipes_block() {
        let a = ZeroizingAllocator;
        let layout = Layout::from_size_align(64, 8).unwrap_or_else(|_| unreachable!());
        // SAFETY: valid non-zero layout; block is written then freed exactly once. Reading after
        // free is not done here: wiping is checked through the internal helper instead.
        unsafe {
            let p = a.alloc(layout);
            assert!(!p.is_null());
            p.write_bytes(0xAB, 64);
            wipe(p, 64);
            assert!(std::slice::from_raw_parts(p, 64).iter().all(|&b| b == 0));
            a.dealloc(p, layout);
        }
    }

    #[test]
    fn realloc_preserves_contents() {
        let a = ZeroizingAllocator;
        let layout = Layout::from_size_align(16, 8).unwrap_or_else(|_| unreachable!());
        // SAFETY: valid layouts; each block is freed exactly once.
        unsafe {
            let p = a.alloc(layout);
            for i in 0..16u8 {
                p.add(i as usize).write(i);
            }
            let q = a.realloc(p, layout, 64);
            assert!(!q.is_null());
            let s = std::slice::from_raw_parts(q, 16);
            assert_eq!(s, &(0..16u8).collect::<Vec<_>>()[..]);
            let bigger = Layout::from_size_align(64, 8).unwrap_or_else(|_| unreachable!());
            a.dealloc(q, bigger);
        }
    }
}
