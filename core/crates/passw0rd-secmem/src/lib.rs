//! Secret memory primitives.
//!
//! * [`ZeroizingAllocator`]: a global allocator that wipes every block before it is freed or moved
//!   by `realloc`. Installed by the core DLL so that *no* freed heap memory (String/Vec growth,
//!   serde scratch buffers, decrypted documents) retains plaintext.
//! * [`LockedBox`]: fixed-size secret storage on its own committed pages, locked in RAM
//!   (`VirtualLock`, never written to the pagefile) and excluded from crash dumps
//!   (`WerRegisterExcludedMemoryBlock`). Used for root keys.
//! * [`ProtectedKey`]: a [`LockedBox`] whose content is additionally encrypted with
//!   `CryptProtectMemory(SAME_PROCESS)` whenever it is not in use, so a raw memory read of the
//!   process (dump, hibernation file) does not yield the key bytes.

mod alloc;
mod locked;
mod protect;

pub use alloc::ZeroizingAllocator;
pub use locked::{LockedBox, memory_locking_available};
pub use protect::ProtectedKey;
