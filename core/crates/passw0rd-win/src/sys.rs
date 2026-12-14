//! Shared low-level Windows RAII wrappers and FFI helpers used across `passw0rd-win`.

use std::ffi::CStr;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, HLOCAL, HMODULE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};

/// Encodes `s` as NUL-terminated UTF-16.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The calling thread's last Win32 error code (safe wrapper over `std::io::Error::last_os_error`).
pub(crate) fn last_error() -> u32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .map_or(0, i32::cast_unsigned)
}

/// Wraps a newly created kernel `HANDLE` in an [`OwnedHandle`] (`None` for null or
/// `INVALID_HANDLE_VALUE`).
///
/// # Safety
/// When non-null and not `INVALID_HANDLE_VALUE`, `h` must be an owned, valid kernel handle that
/// should be closed with `CloseHandle` on drop.
pub(crate) unsafe fn owned_handle(h: HANDLE) -> Option<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: caller guarantees `h` is a valid owned handle.
    Some(unsafe { OwnedHandle::from_raw_handle(h.cast()) })
}

/// A self-relative `SECURITY_DESCRIPTOR` built from SDDL and freed with `LocalFree` on drop.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> Result<Self, u32> {
        let wide = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; on success `sd` receives a LocalAlloc'd descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(last_error());
        }
        Ok(Self(sd))
    }

    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// Consumes the guard without freeing the descriptor (for process-lifetime descriptors).
    pub(crate) fn into_raw(self) -> PSECURITY_DESCRIPTOR {
        let ptr = self.0;
        std::mem::forget(self);
        ptr
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

/// A DLL loaded strictly from `System32` and kept mapped for the lifetime of the process.
pub(crate) struct SystemDll(HMODULE);

impl SystemDll {
    pub(crate) fn load(name: &str) -> Option<Self> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated; search is restricted to System32. The module stays
        // loaded for the process lifetime so resolved function pointers stay valid.
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        (!module.is_null()).then_some(Self(module))
    }

    /// Looks up `name` and reinterprets it as the requested function pointer type `T`.
    ///
    /// # Safety
    /// `T` must be a function pointer type matching the exact ABI and signature of the exported
    /// symbol `name`.
    pub(crate) unsafe fn symbol<T: Copy>(&self, name: &CStr) -> Option<T> {
        const {
            assert!(
                size_of::<T>() == size_of::<unsafe extern "system" fn() -> isize>(),
                "symbol type must be a function pointer"
            );
        }
        // SAFETY: `self.0` is a loaded module and `name` is a NUL-terminated C string.
        let sym = unsafe { GetProcAddress(self.0, name.as_ptr().cast()) }?;
        // SAFETY: size matches (asserted above) and caller guarantees the exact ABI signature.
        Some(unsafe { std::mem::transmute_copy(&sym) })
    }
}

fn read_dir_api(call: impl Fn(*mut u16, u32) -> u32) -> Option<String> {
    let mut buf = [0u16; 512];
    let len = call(buf.as_mut_ptr(), u32::try_from(buf.len()).ok()?) as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    String::from_utf16(&buf[..len]).ok()
}

/// The Windows system directory (`C:\Windows\System32`).
pub(crate) fn system_directory() -> Option<String> {
    read_dir_api(|buf, len| {
        // SAFETY: `buf` holds `len` writable UTF-16 code units.
        unsafe { GetSystemDirectoryW(buf, len) }
    })
}

/// The Windows directory (`C:\Windows`).
pub(crate) fn windows_directory() -> Option<String> {
    read_dir_api(|buf, len| {
        // SAFETY: `buf` holds `len` writable UTF-16 code units.
        unsafe { GetWindowsDirectoryW(buf, len) }
    })
}

/// Copies a NUL-terminated UTF-16 string (empty for a null pointer).
///
/// # Safety
/// `p` must be null or point to a valid NUL-terminated UTF-16 string.
pub(crate) unsafe fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: `p` is NUL-terminated, so scanning up to the first 0 stays in bounds.
    let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    // SAFETY: `len` code units before the terminator are readable.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

/// Copies `len` bytes from `p` (empty when `p` is null or `len` is 0).
///
/// # Safety
/// When `len > 0` and `p` is non-null, `p` must be valid for reads of `len` bytes.
pub(crate) unsafe fn raw_bytes(p: *const u8, len: u32) -> Vec<u8> {
    if p.is_null() || len == 0 {
        return Vec::new();
    }
    // SAFETY: guaranteed by caller.
    unsafe { std::slice::from_raw_parts(p, len as usize) }.to_vec()
}

/// RAII guard for a non-null C-allocated pointer freed by `free` on drop.
pub(crate) struct OwnedPtr<T, F: FnOnce(*mut T)> {
    ptr: *mut T,
    free: Option<F>,
}

impl<T, F: FnOnce(*mut T)> OwnedPtr<T, F> {
    /// # Safety
    /// When non-null, `ptr` must be a valid pointer that `free` may release exactly once.
    pub(crate) unsafe fn new(ptr: *mut T, free: F) -> Option<Self> {
        (!ptr.is_null()).then_some(Self {
            ptr,
            free: Some(free),
        })
    }

    /// # Safety
    /// `self.ptr` must point to a valid, initialized `T` for the lifetime of `&self`.
    pub(crate) unsafe fn as_ref(&self) -> &T {
        // SAFETY: guaranteed by caller; `self.ptr` is non-null.
        unsafe { &*self.ptr }
    }

    pub(crate) fn as_ptr(&self) -> *mut T {
        self.ptr
    }
}

impl<T, F: FnOnce(*mut T)> Drop for OwnedPtr<T, F> {
    fn drop(&mut self) {
        if let Some(free) = self.free.take() {
            free(self.ptr);
        }
    }
}
