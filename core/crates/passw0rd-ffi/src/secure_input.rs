//! SecureInput buffers: the shell's password box forwards each keystroke (one UTF-16 code unit) to
//! the core, so master passwords, PINs and recovery keys are never assembled into a .NET string.
//! Requests reference a buffer by id ([`SecureInputRef`]); the text is decoded only while used.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use passw0rd_proto::v1::SecureInputRef;
use zeroize::Zeroizing;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static BUFFERS: Mutex<Option<HashMap<u64, Zeroizing<Vec<u16>>>>> = Mutex::new(None);

/// Upper bound on a buffer (UTF-16 units), so a stuck key cannot exhaust memory.
const MAX_UNITS: usize = 4096;

fn buffers() -> MutexGuard<'static, Option<HashMap<u64, Zeroizing<Vec<u16>>>>> {
    BUFFERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn with<R>(id: u64, f: impl FnOnce(&mut Zeroizing<Vec<u16>>) -> R) -> Option<R> {
    buffers().as_mut().and_then(|m| m.get_mut(&id)).map(f)
}

/// Number of user-perceived characters (code points) for the bullet display.
fn char_count(units: &[u16]) -> i32 {
    let n = char::decode_utf16(units.iter().copied()).count();
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// A buffer holding `units` (from the secure desktop prompt), capped like typed input.
pub fn create_with(mut units: Zeroizing<Vec<u16>>) -> u64 {
    units.truncate(MAX_UNITS);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    buffers().get_or_insert_with(HashMap::new).insert(id, units);
    id
}

pub fn create() -> u64 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    buffers()
        .get_or_insert_with(HashMap::new)
        .insert(id, Zeroizing::new(Vec::new()));
    id
}

/// Appends one UTF-16 code unit. Control characters are ignored. Returns the character count or
/// -1 if the buffer does not exist.
pub fn push(id: u64, unit: u16) -> i32 {
    with(id, |b| {
        let control = unit < 0x20 || unit == 0x7f;
        if !control && b.len() < MAX_UNITS {
            b.push(unit);
        }
        char_count(b)
    })
    .unwrap_or(-1)
}

/// Removes the last character (both halves of a surrogate pair).
pub fn pop(id: u64) -> i32 {
    with(id, |b| {
        if let Some(last) = b.pop()
            && (0xDC00..=0xDFFF).contains(&last)
            && b.last().is_some_and(|u| (0xD800..=0xDBFF).contains(u))
        {
            b.pop();
        }
        char_count(b)
    })
    .unwrap_or(-1)
}

pub fn clear(id: u64) -> i32 {
    with(id, |b| {
        b.clear();
        0
    })
    .unwrap_or(-1)
}

pub fn len(id: u64) -> i32 {
    with(id, |b| char_count(b)).unwrap_or(-1)
}

/// Appends clipboard text (first line only, trailing whitespace from copy-paste trimmed).
pub fn paste(id: u64) -> i32 {
    let Ok(text) = passw0rd_win::clipboard::read_text() else {
        return len(id);
    };
    let end = text
        .iter()
        .position(|&u| u == u16::from(b'\r') || u == u16::from(b'\n'))
        .unwrap_or(text.len());
    with(id, |b| {
        for &u in &text[..end] {
            if b.len() < MAX_UNITS && !(u < 0x20 || u == 0x7f) {
                b.push(u);
            }
        }
        char_count(b)
    })
    .unwrap_or(-1)
}

/// 1 if both buffers hold identical text, 0 if not, -1 if either is missing (constant-time compare).
pub fn equals(a: u64, b: u64) -> i32 {
    let guard = buffers();
    let Some(map) = guard.as_ref() else {
        return -1;
    };
    match (map.get(&a), map.get(&b)) {
        (Some(x), Some(y)) => {
            let xb: Vec<u8> = x.iter().flat_map(|u| u.to_le_bytes()).collect();
            let yb: Vec<u8> = y.iter().flat_map(|u| u.to_le_bytes()).collect();
            i32::from(xb.len() == yb.len() && passw0rd_crypto::ct_eq(&xb, &yb))
        }
        _ => -1,
    }
}

pub fn free(id: u64) -> i32 {
    let removed = buffers().as_mut().and_then(|m| m.remove(&id));
    if removed.is_some() { 0 } else { -1 }
}

/// Decodes a referenced buffer as UTF-8 for use by a request handler.
pub fn text(r: Option<&SecureInputRef>) -> Result<Zeroizing<String>, &'static str> {
    let id = r.map(|r| r.id).ok_or("missing secure input")?;
    with(id, |b| {
        String::from_utf16(b)
            .map(Zeroizing::new)
            .map_err(|_| "the text contains invalid characters")
    })
    .ok_or("the secure input no longer exists")?
}

/// Drops every buffer (core shutdown).
pub fn clear_all() {
    *buffers() = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_editing_and_comparing() {
        let a = create();
        for u in "pa😀s".encode_utf16() {
            push(a, u);
        }
        assert_eq!(len(a), 4);
        assert_eq!(pop(a), 3, "surrogate pair removed as one character");
        assert_eq!(pop(a), 2);
        push(a, 0x0d); // Enter is a control character: ignored.
        assert_eq!(len(a), 2);
        let r = SecureInputRef { id: a };
        assert_eq!(text(Some(&r)).map(|t| t.to_string()), Ok("pa".to_owned()));

        let b = create();
        for u in "pa".encode_utf16() {
            push(b, u);
        }
        assert_eq!(equals(a, b), 1);
        push(b, u16::from(b'x'));
        assert_eq!(equals(a, b), 0);
        assert_eq!(clear(a), 0);
        assert_eq!(free(a), 0);
        assert_eq!(free(a), -1);
        assert_eq!(push(a, 1), -1);
        assert!(text(Some(&r)).is_err());
        free(b);
    }
}
