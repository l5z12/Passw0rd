//! M1 security gate: after the vault is locked, no secret that passed through the core may remain
//! anywhere in the process's readable memory (heap, stacks, image sections), in UTF-8 or UTF-16.
//!
//! The test never holds a plaintext copy of the patterns it looks for: secrets are stored XOR-masked
//! and only unmasked transiently (one UTF-16 unit at a time for typed input, or inside request
//! buffers that are wiped right after use). Otherwise the scan would find the test's own copies.
#![cfg(windows)]
#![allow(
    unsafe_code,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

mod common;

use common::{TempDir, call, init};
use passw0rd_core::{p0_secure_input_free, p0_secure_input_new, p0_secure_input_push};
use passw0rd_proto::v1::item::Data;
use passw0rd_proto::v1::request::Op;
use passw0rd_proto::v1::response::Result as R;
use passw0rd_proto::v1::{
    Card, CreateLocalVaultRequest, FieldKind, FieldRef, GetItemRequest, Item, LockVaultRequest,
    Login, RevealFieldRequest, SaveItemRequest, SecureInputRef, SecureNote, SetPinRequest,
    UnlockVaultRequest, unlock_vault_request,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use zeroize::Zeroize;

const MASK: u8 = 0xA5;

/// A secret known to the test only in masked form.
struct Masked {
    label: &'static str,
    utf8: Vec<u8>,
    utf16: Vec<u8>,
}

impl Masked {
    /// A random printable secret of `len` characters.
    fn random(label: &'static str, len: usize, alphabet: &[u8]) -> Self {
        let mut utf8 = Vec::with_capacity(len);
        for _ in 0..len {
            let i = passw0rd_crypto::random_below(alphabet.len() as u32).unwrap() as usize;
            utf8.push(alphabet[i] ^ MASK);
        }
        Self::from_masked(label, utf8)
    }

    fn from_masked(label: &'static str, utf8: Vec<u8>) -> Self {
        let utf16 = utf8.iter().flat_map(|&b| [b, MASK]).collect();
        Self { label, utf8, utf16 }
    }

    /// Masks a string the test just received, then wipes the plaintext.
    fn adopt(label: &'static str, mut s: String) -> Self {
        let masked = s.bytes().map(|b| b ^ MASK).collect();
        s.zeroize();
        Self::from_masked(label, masked)
    }

    /// Short-lived plaintext for building a request (wiped by the zeroizing allocator on drop).
    fn reveal(&self) -> String {
        self.utf8.iter().map(|&b| char::from(b ^ MASK)).collect()
    }

    /// Types the secret into a SecureInput buffer one unit at a time.
    fn type_into_secure_input(&self) -> u64 {
        let id = p0_secure_input_new();
        for &b in &self.utf8 {
            assert!(p0_secure_input_push(id, u16::from(b ^ MASK)) >= 0);
        }
        id
    }
}

const ALNUM: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
const DIGITS: &[u8] = b"0123456789";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn readable(protect: u32) -> bool {
    protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
        && protect
            & (PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY)
            != 0
}

fn contains_masked(hay: &[u8], masked: &[u8]) -> Option<usize> {
    let first = masked[0] ^ MASK;
    let n = masked.len();
    (0..hay.len().saturating_sub(n - 1)).find(|&i| {
        hay[i] == first
            && hay[i..i + n]
                .iter()
                .zip(masked)
                .all(|(&h, &m)| h ^ MASK == m)
    })
}

/// Scans all committed, readable memory of this process. Returns (label, encoding, address).
fn scan(secrets: &[Masked]) -> (Vec<(String, &'static str, usize)>, usize) {
    const CHUNK: usize = 1 << 20;
    let longest = secrets.iter().map(|s| s.utf16.len()).max().unwrap();
    let mut buf = vec![0u8; CHUNK + longest];
    let mut hits = Vec::new();
    let mut scanned = 0usize;
    let mut addr = 0usize;
    let process = unsafe { GetCurrentProcess() };
    loop {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQuery(
                addr as *const _,
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 {
            break;
        }
        let base = info.BaseAddress as usize;
        let size = info.RegionSize;
        let own_buffer = (buf.as_ptr() as usize) >= base && (buf.as_ptr() as usize) < base + size;
        if info.State == MEM_COMMIT && readable(info.Protect) && !own_buffer {
            let mut offset = 0;
            while offset < size {
                let len = (size - offset).min(CHUNK + longest);
                let mut read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        process,
                        (base + offset) as *const _,
                        buf.as_mut_ptr().cast(),
                        len,
                        &raw mut read,
                    )
                } != 0;
                if ok {
                    scanned += read;
                    for s in secrets {
                        for (enc, pat) in [("utf-8", &s.utf8), ("utf-16", &s.utf16)] {
                            if let Some(i) = contains_masked(&buf[..read], pat) {
                                hits.push((s.label.to_owned(), enc, base + offset + i));
                            }
                        }
                    }
                }
                offset += CHUNK;
            }
        }
        match base.checked_add(size) {
            Some(next) if next > addr => addr = next,
            _ => break,
        }
    }
    buf.zeroize();
    (hits, scanned)
}

#[test]
fn no_secret_survives_locking() {
    let dir = TempDir::new("memscan");
    init(&dir.0.join("data"));

    let master = Masked::random("master password", 28, ALNUM);
    let pin = Masked::random("PIN", 9, DIGITS);
    let item_password = Masked::random("item password", 26, ALNUM);
    let card_number = Masked::random("card number", 19, DIGITS);
    let totp_seed = Masked::random("TOTP seed", 32, BASE32);
    let note = Masked::random("secure note", 40, ALNUM);

    let pw_input = master.type_into_secure_input();
    let R::CreatedVault(created) = call(Op::CreateLocalVault(CreateLocalVaultRequest {
        path: dir.0.join("scan.pw0vault").display().to_string(),
        name: "Scan".into(),
        password: Some(SecureInputRef { id: pw_input }),
        ..Default::default()
    })) else {
        panic!()
    };
    let recovery = Masked::adopt("recovery key", created.recovery_key);
    let vid = created.vault.unwrap().id;

    // Store secrets of several kinds.
    let save = |item: Item| {
        let R::ItemSaved(s) = call(Op::SaveItem(SaveItemRequest {
            vault_id: vid.clone(),
            item: Some(item),
            keep_blank_secrets: false,
        })) else {
            panic!()
        };
        s.item.unwrap().id
    };
    let login_id = save(Item {
        name: "Bank".into(),
        data: Some(Data::Login(Login {
            username: "alice".into(),
            password: item_password.reveal(),
            totp: totp_seed.reveal(),
            ..Login::default()
        })),
        ..Item::default()
    });
    save(Item {
        name: "Visa".into(),
        data: Some(Data::Card(Card {
            number: card_number.reveal(),
            ..Card::default()
        })),
        ..Item::default()
    });
    save(Item {
        name: "Note".into(),
        notes: note.reveal(),
        data: Some(Data::SecureNote(SecureNote::default())),
        ..Item::default()
    });

    // Read secrets back the ways the UI does (edit form, reveal).
    drop(call(Op::GetItem(GetItemRequest {
        vault_id: vid.clone(),
        item_id: login_id.clone(),
        include_secrets: true,
    })));
    drop(call(Op::RevealField(RevealFieldRequest {
        vault_id: vid.clone(),
        item_id: login_id.clone(),
        field: Some(FieldRef {
            kind: FieldKind::Password as i32,
            index: 0,
        }),
    })));

    // PIN set-up, lock, PIN unlock, master-password unlock: every key path.
    let pin_input = pin.type_into_secure_input();
    drop(call(Op::SetPin(SetPinRequest {
        vault_id: vid.clone(),
        pin: Some(SecureInputRef { id: pin_input }),
        persist: true,
    })));
    let lock = || {
        drop(call(Op::LockVault(LockVaultRequest {
            vault_id: String::new(),
        })));
    };
    lock();
    drop(call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::Pin(SecureInputRef {
            id: pin_input,
        })),
        hwnd: 0,
        ..Default::default()
    })));
    lock();
    drop(call(Op::UnlockVault(UnlockVaultRequest {
        vault_id: vid.clone(),
        method: Some(unlock_vault_request::Method::Password(SecureInputRef {
            id: pw_input,
        })),
        hwnd: 0,
        ..Default::default()
    })));

    // Positive control 1: while unlocked, the decrypted document *must* be visible to the scanner.
    let (unlocked_hits, _) = scan(std::slice::from_ref(&item_password));
    assert!(
        !unlocked_hits.is_empty(),
        "scanner failed to see the unlocked document; the gate would be meaningless"
    );

    // The shell's lock sequence: lock all, release the typed inputs.
    lock();
    assert_eq!(p0_secure_input_free(pw_input), 0);
    assert_eq!(p0_secure_input_free(pin_input), 0);

    let secrets = [
        master,
        pin,
        item_password,
        card_number,
        totp_seed,
        note,
        recovery,
    ];
    let (hits, scanned) = scan(&secrets);
    assert!(scanned > 1 << 20, "scan read only {scanned} bytes");
    assert!(
        hits.is_empty(),
        "secrets still in memory after lock ({} MiB scanned): {hits:#x?}",
        scanned >> 20
    );

    // Positive control 2: a planted plaintext copy is found in both encodings.
    let control = Masked::random("control", 24, ALNUM);
    let planted8 = control.reveal();
    let planted16: Vec<u16> = planted8.encode_utf16().collect();
    let (found, _) = scan(std::slice::from_ref(&control));
    assert!(
        found.iter().any(|(_, enc, _)| *enc == "utf-8"),
        "{found:x?}"
    );
    assert!(
        found.iter().any(|(_, enc, _)| *enc == "utf-16"),
        "{found:x?}"
    );
    drop((planted8, planted16));
}
