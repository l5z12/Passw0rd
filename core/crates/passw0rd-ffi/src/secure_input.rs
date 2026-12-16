//! SecureInput buffers: the shell's password and recovery-key inputs forward keystrokes and paste
//! actions to the core, so master passwords, PINs and recovery keys are never assembled into .NET
//! strings. Requests reference a buffer by id ([`SecureInputRef`]); the text is decoded only while
//! used.
//!
//! Buffers created by Passw0rd's isolated secure desktop prompt ([`create_with`]) are tagged as
//! `from_secure_desktop` and cannot be mutated by normal-desktop FFI calls. While a secure desktop
//! prompt is active ([`SecureDesktopGuard`]), all normal-desktop buffers are zeroized and normal-
//! desktop input operations (`create`, `push`, `pop`, `clear`, `paste`, and recovery mutations) are
//! refused atomically under the same state lock.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use passw0rd_proto::v1::SecureInputRef;
use zeroize::{Zeroize, Zeroizing};

/// 13 groups of 4 Crockford base32 characters (52 characters total).
pub const RECOVERY_GROUPS: usize = 13;
pub const RECOVERY_GROUP_LEN: usize = 4;
pub const RECOVERY_TOTAL_LEN: usize = RECOVERY_GROUPS * RECOVERY_GROUP_LEN;

/// Returned when a recovery-key keystroke or paste contains an invalid character.
pub const ERR_INVALID_CHAR: i32 = -2;
/// Returned when a recovery-key group is already full or a pasted string exceeds 52 chars.
pub const ERR_FULL_OR_TOO_LONG: i32 = -3;

#[derive(Default)]
struct RecoveryState {
    groups: [[u8; RECOVERY_GROUP_LEN]; RECOVERY_GROUPS],
    lens: [u8; RECOVERY_GROUPS],
}

impl Zeroize for RecoveryState {
    fn zeroize(&mut self) {
        for g in &mut self.groups {
            g.zeroize();
        }
        self.lens.zeroize();
    }
}

impl RecoveryState {
    fn total_len(&self) -> usize {
        self.lens.iter().map(|&n| usize::from(n)).sum()
    }

    fn insert(&mut self, group: usize, pos: usize, ch: u8) -> Result<(usize, usize), i32> {
        if group >= RECOVERY_GROUPS {
            return Err(-1);
        }
        let len = usize::from(self.lens[group]);
        if len < RECOVERY_GROUP_LEN {
            let at = pos.min(len);
            for i in (at..len).rev() {
                self.groups[group][i + 1] = self.groups[group][i];
            }
            self.groups[group][at] = ch;
            self.lens[group] = (len + 1) as u8;
            let next_pos = at + 1;
            if self.lens[group] as usize == RECOVERY_GROUP_LEN
                && next_pos == RECOVERY_GROUP_LEN
                && group + 1 < RECOVERY_GROUPS
            {
                Ok((group + 1, 0))
            } else {
                Ok((group, next_pos))
            }
        } else if pos >= RECOVERY_GROUP_LEN && group + 1 < RECOVERY_GROUPS {
            let next_len = usize::from(self.lens[group + 1]);
            if next_len < RECOVERY_GROUP_LEN {
                for i in (0..next_len).rev() {
                    self.groups[group + 1][i + 1] = self.groups[group + 1][i];
                }
                self.groups[group + 1][0] = ch;
                self.lens[group + 1] = (next_len + 1) as u8;
                Ok((group + 1, 1))
            } else {
                Err(ERR_FULL_OR_TOO_LONG)
            }
        } else {
            Err(ERR_FULL_OR_TOO_LONG)
        }
    }

    fn delete(&mut self, group: usize, pos: usize, forward: bool) -> Result<(usize, usize), i32> {
        if group >= RECOVERY_GROUPS {
            return Err(-1);
        }
        let len = usize::from(self.lens[group]);
        if forward {
            if pos < len {
                for i in pos..len - 1 {
                    self.groups[group][i] = self.groups[group][i + 1];
                }
                self.groups[group][len - 1].zeroize();
                self.lens[group] = (len - 1) as u8;
            }
            Ok((group, pos.min(usize::from(self.lens[group]))))
        } else if pos > 0 && len > 0 {
            let remove_at = pos.min(len) - 1;
            for i in remove_at..len - 1 {
                self.groups[group][i] = self.groups[group][i + 1];
            }
            self.groups[group][len - 1].zeroize();
            self.lens[group] = (len - 1) as u8;
            Ok((group, remove_at))
        } else if group > 0 {
            let prev = group - 1;
            let prev_len = usize::from(self.lens[prev]);
            if prev_len > 0 {
                self.groups[prev][prev_len - 1].zeroize();
                self.lens[prev] = (prev_len - 1) as u8;
            }
            Ok((prev, usize::from(self.lens[prev])))
        } else {
            Ok((0, 0))
        }
    }

    fn paste_units(&mut self, start_group: usize, raw: &[u16]) -> Result<(usize, usize), i32> {
        if start_group >= RECOVERY_GROUPS {
            return Err(-1);
        }
        let mut normalized = Zeroizing::new(Vec::<u8>::with_capacity(raw.len().min(64)));
        for &u in raw {
            if u == u16::from(b'-')
                || u == u16::from(b' ')
                || u == u16::from(b'\t')
                || u == u16::from(b'\r')
                || u == u16::from(b'\n')
                || u == 0x2010
                || u == 0x2013
                || u == 0x2014
            {
                continue;
            }
            let Some(ch) = normalize_crockford(u) else {
                return Err(ERR_INVALID_CHAR);
            };
            if normalized.len() >= RECOVERY_TOTAL_LEN {
                return Err(ERR_FULL_OR_TOO_LONG);
            }
            normalized.push(ch);
        }
        if normalized.is_empty() {
            let len = usize::from(self.lens[start_group]);
            return Ok((start_group, len));
        }

        // Full or multi-group paste that wouldn't fit from `start_group` fills from group 0.
        let mut target_group = if normalized.len() == RECOVERY_TOTAL_LEN
            || start_group * RECOVERY_GROUP_LEN + normalized.len() > RECOVERY_TOTAL_LEN
        {
            0
        } else {
            start_group
        };
        if target_group == 0 && normalized.len() > RECOVERY_GROUP_LEN {
            self.zeroize();
        }

        let mut offset = 0usize;
        let mut end_group = target_group;
        let mut end_pos = 0usize;
        while offset < normalized.len() && target_group < RECOVERY_GROUPS {
            let take = (normalized.len() - offset).min(RECOVERY_GROUP_LEN);
            self.groups[target_group].zeroize();
            self.groups[target_group][..take].copy_from_slice(&normalized[offset..offset + take]);
            self.lens[target_group] = take as u8;
            end_group = target_group;
            end_pos = take;
            offset += take;
            target_group += 1;
        }
        if end_pos == RECOVERY_GROUP_LEN && end_group + 1 < RECOVERY_GROUPS {
            Ok((end_group + 1, 0))
        } else {
            Ok((end_group, end_pos))
        }
    }

    fn to_utf8(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(self.total_len()));
        for g in 0..RECOVERY_GROUPS {
            let len = usize::from(self.lens[g]);
            for &b in &self.groups[g][..len] {
                out.push(char::from(b));
            }
        }
        out
    }
}

fn normalize_crockford(unit: u16) -> Option<u8> {
    if unit > 0x7f {
        return None;
    }
    let b = (unit as u8).to_ascii_uppercase();
    match b {
        b'0'..=b'9' => Some(b),
        b'O' => Some(b'0'),
        b'I' | b'L' => Some(b'1'),
        b'A'..=b'Z' if b != b'U' => Some(b),
        _ => None,
    }
}

enum BufferKind {
    Text(Zeroizing<Vec<u16>>),
    Recovery(Zeroizing<RecoveryState>),
}

impl BufferKind {
    fn wipe(&mut self) {
        match self {
            Self::Text(v) => wipe_vec(v),
            Self::Recovery(r) => r.zeroize(),
        }
    }

    fn char_len(&self) -> i32 {
        match self {
            Self::Text(v) => char_count(v),
            Self::Recovery(r) => i32::try_from(r.total_len()).unwrap_or(i32::MAX),
        }
    }
}

struct Buffer {
    kind: BufferKind,
    from_secure_desktop: bool,
}

#[derive(Default)]
struct Store {
    buffers: HashMap<u64, Buffer>,
    secure_desktop_depth: usize,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static STORE: Mutex<Option<Store>> = Mutex::new(None);

/// Upper bound on a buffer (UTF-16 units), so a stuck key cannot exhaust memory.
const MAX_UNITS: usize = 4096;

/// Zeroizes all live elements of `v` before clearing it (unlike `Vec::clear`, which leaves secrets
/// in spare capacity until reallocation/drop).
fn wipe_vec(v: &mut Zeroizing<Vec<u16>>) {
    v.as_mut_slice().zeroize();
    v.clear();
}

/// Pops the last element from `v` and immediately zeroes the vacated spare slot.
fn pop_zeroized(v: &mut Zeroizing<Vec<u16>>) -> Option<u16> {
    let popped = v.pop()?;
    if let Some(slot) = v.spare_capacity_mut().first_mut() {
        slot.write(0);
    }
    Some(popped)
}

fn is_high_surrogate(u: u16) -> bool {
    (0xD800..=0xDBFF).contains(&u)
}

fn is_low_surrogate(u: u16) -> bool {
    (0xDC00..=0xDFFF).contains(&u)
}

/// Held while Passw0rd's secure desktop prompt is open: atomically increments the active secure-
/// desktop depth, wipes any in-progress normal-desktop input buffers, and refuses normal-desktop
/// input mutations until every active guard exits.
pub(crate) struct SecureDesktopGuard;

impl SecureDesktopGuard {
    pub(crate) fn enter() -> Self {
        let mut guard = store();
        let s = guard.get_or_insert_with(Store::default);
        s.secure_desktop_depth = s.secure_desktop_depth.saturating_add(1);
        for buf in s.buffers.values_mut() {
            if !buf.from_secure_desktop {
                buf.kind.wipe();
            }
        }
        Self
    }
}

impl Drop for SecureDesktopGuard {
    fn drop(&mut self) {
        let mut guard = store();
        if let Some(s) = guard.as_mut() {
            s.secure_desktop_depth = s.secure_desktop_depth.saturating_sub(1);
        }
    }
}

fn store() -> MutexGuard<'static, Option<Store>> {
    STORE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Number of user-perceived characters (code points) for the bullet display.
fn char_count(units: &[u16]) -> i32 {
    let n = char::decode_utf16(units.iter().copied()).count();
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// A buffer holding `units` from the secure desktop prompt, capped like typed input.
pub fn create_with(mut units: Zeroizing<Vec<u16>>) -> u64 {
    if units.len() > MAX_UNITS {
        units[MAX_UNITS..].zeroize();
        units.truncate(MAX_UNITS);
    }
    if units.last().copied().is_some_and(is_high_surrogate) {
        let _ = pop_zeroized(&mut units);
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut guard = store();
    guard.get_or_insert_with(Store::default).buffers.insert(
        id,
        Buffer {
            kind: BufferKind::Text(units),
            from_secure_desktop: true,
        },
    );
    id
}

pub fn create() -> u64 {
    let mut guard = store();
    let s = guard.get_or_insert_with(Store::default);
    if s.secure_desktop_depth > 0 {
        return 0;
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    s.buffers.insert(
        id,
        Buffer {
            kind: BufferKind::Text(Zeroizing::new(Vec::new())),
            from_secure_desktop: false,
        },
    );
    id
}

/// Creates an empty 13×4 grouped recovery-key buffer (returns 0 while secure desktop is active).
pub fn create_recovery() -> u64 {
    let mut guard = store();
    let s = guard.get_or_insert_with(Store::default);
    if s.secure_desktop_depth > 0 {
        return 0;
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    s.buffers.insert(
        id,
        Buffer {
            kind: BufferKind::Recovery(Zeroizing::new(RecoveryState::default())),
            from_secure_desktop: false,
        },
    );
    id
}

fn push_unit(units: &mut Zeroizing<Vec<u16>>, unit: u16) {
    let control = unit < 0x20 || unit == 0x7f;
    if control {
        return;
    }
    // Never leave an unpaired high surrogate stranded at MAX_UNITS - 1.
    let needed = if is_high_surrogate(unit) { 2 } else { 1 };
    if units.len() + needed <= MAX_UNITS {
        units.push(unit);
    }
}

/// Appends one UTF-16 code unit. Control characters are ignored. Returns the character count or
/// -1 if the buffer does not exist, belongs to the secure desktop, or the secure desktop is active.
pub fn push(id: u64, unit: u16) -> i32 {
    let mut guard = store();
    let Some(s) = guard.as_mut() else {
        return -1;
    };
    if s.secure_desktop_depth > 0 {
        return -1;
    }
    let Some(b) = s.buffers.get_mut(&id) else {
        return -1;
    };
    if b.from_secure_desktop {
        return -1;
    }
    let BufferKind::Text(units) = &mut b.kind else {
        return -1;
    };
    push_unit(units, unit);
    char_count(units)
}

/// Removes the last character (both halves of a surrogate pair), zeroizing vacated slots.
pub fn pop(id: u64) -> i32 {
    let mut guard = store();
    let Some(s) = guard.as_mut() else {
        return -1;
    };
    if s.secure_desktop_depth > 0 {
        return -1;
    }
    let Some(b) = s.buffers.get_mut(&id) else {
        return -1;
    };
    if b.from_secure_desktop {
        return -1;
    }
    let BufferKind::Text(units) = &mut b.kind else {
        return -1;
    };
    if let Some(last) = pop_zeroized(units)
        && is_low_surrogate(last)
        && units.last().copied().is_some_and(is_high_surrogate)
    {
        let _ = pop_zeroized(units);
    }
    char_count(units)
}

pub fn clear(id: u64) -> i32 {
    let mut guard = store();
    let Some(s) = guard.as_mut() else {
        return -1;
    };
    if s.secure_desktop_depth > 0 {
        return -1;
    }
    let Some(b) = s.buffers.get_mut(&id) else {
        return -1;
    };
    if b.from_secure_desktop {
        return -1;
    }
    b.kind.wipe();
    0
}

pub fn len(id: u64) -> i32 {
    let guard = store();
    guard
        .as_ref()
        .and_then(|s| s.buffers.get(&id))
        .map_or(-1, |b| b.kind.char_len())
}

/// Appends clipboard text (first line only). Re-checks secure-desktop state under the mutex after
/// reading the clipboard so a racing `SecureDesktopGuard::enter()` cannot be bypassed.
pub fn paste(id: u64) -> i32 {
    {
        let guard = store();
        let Some(s) = guard.as_ref() else {
            return -1;
        };
        if s.secure_desktop_depth > 0 {
            return -1;
        }
        match s.buffers.get(&id) {
            Some(b) if !b.from_secure_desktop && matches!(b.kind, BufferKind::Text(_)) => {}
            _ => return -1,
        }
    }
    let Ok(text) = passw0rd_win::clipboard::read_text() else {
        return len(id);
    };
    let end = text
        .iter()
        .position(|&u| u == u16::from(b'\r') || u == u16::from(b'\n'))
        .unwrap_or(text.len());
    let mut guard = store();
    let Some(s) = guard.as_mut() else {
        return -1;
    };
    if s.secure_desktop_depth > 0 {
        return -1;
    }
    let Some(b) = s.buffers.get_mut(&id) else {
        return -1;
    };
    if b.from_secure_desktop {
        return -1;
    }
    let BufferKind::Text(units) = &mut b.kind else {
        return -1;
    };
    for &u in &text[..end] {
        push_unit(units, u);
    }
    char_count(units)
}

fn pack_cursor(group: usize, pos: usize) -> i32 {
    ((group as i32) << 8) | (pos as i32)
}

/// Inserts one Crockford base32 character into a recovery-key buffer at `(group, pos)`.
/// Returns packed `(new_group << 8) | new_pos` on success, `-2` on invalid character, `-3` when
/// the group is full, or `-1` if unavailable / secure desktop is active.
pub fn recovery_insert(id: u64, group: u32, pos: u32, unit: u16) -> i32 {
    let Some(ch) = normalize_crockford(unit) else {
        return ERR_INVALID_CHAR;
    };
    let mut guard = store();
    let Some(s) = guard.as_mut() else {
        return -1;
    };
    if s.secure_desktop_depth > 0 {
        return -1;
    }
    let Some(b) = s.buffers.get_mut(&id) else {
        return -1;
    };
    if b.from_secure_desktop {
        return -1;
    }
    let BufferKind::Recovery(rec) = &mut b.kind else {
        return -1;
    };
    match rec.insert(group as usize, pos as usize, ch) {
        Ok((g, p)) => pack_cursor(g, p),
        Err(code) => code,
    }
}

/// Deletes one character from a recovery-key buffer (`forward == false` for Backspace, `true` for
/// Delete), zeroizing the vacated slot. Returns packed `(new_group << 8) | new_pos` or `-1`.
pub fn recovery_delete(id: u64, group: u32, pos: u32, forward: bool) -> i32 {
    let mut guard = store();
    let Some(s) = guard.as_mut() else {
        return -1;
    };
    if s.secure_desktop_depth > 0 {
        return -1;
    }
    let Some(b) = s.buffers.get_mut(&id) else {
        return -1;
    };
    if b.from_secure_desktop {
        return -1;
    }
    let BufferKind::Recovery(rec) = &mut b.kind else {
        return -1;
    };
    match rec.delete(group as usize, pos as usize, forward) {
        Ok((g, p)) => pack_cursor(g, p),
        Err(code) => code,
    }
}

/// Reads the clipboard inside the core and pastes normalized Crockford base32 characters into the
/// recovery-key buffer starting at `start_group` (or group 0 for full/overflowing keys).
/// Returns packed `(end_group << 8) | end_pos`, `-2` on invalid chars, `-3` if > 52 chars, or `-1`.
pub fn recovery_paste(id: u64, start_group: u32) -> i32 {
    {
        let guard = store();
        let Some(s) = guard.as_ref() else {
            return -1;
        };
        if s.secure_desktop_depth > 0 {
            return -1;
        }
        match s.buffers.get(&id) {
            Some(b) if !b.from_secure_desktop && matches!(b.kind, BufferKind::Recovery(_)) => {}
            _ => return -1,
        }
    }
    let Ok(text) = passw0rd_win::clipboard::read_text() else {
        return pack_cursor(start_group.min((RECOVERY_GROUPS - 1) as u32) as usize, 0);
    };
    let mut guard = store();
    let Some(s) = guard.as_mut() else {
        return -1;
    };
    if s.secure_desktop_depth > 0 {
        return -1;
    }
    let Some(b) = s.buffers.get_mut(&id) else {
        return -1;
    };
    if b.from_secure_desktop {
        return -1;
    }
    let BufferKind::Recovery(rec) = &mut b.kind else {
        return -1;
    };
    match rec.paste_units(start_group as usize, &text) {
        Ok((g, p)) => pack_cursor(g, p),
        Err(code) => code,
    }
}

/// Reads a recovery-key group's length (`0..=4`), or `-1` on error. When `reveal` is `true` and
/// `out` is provided, writes the group's ASCII UTF-16 code units into `out`; when `reveal` is
/// `false`, no secret characters cross the FFI boundary.
pub fn recovery_group(id: u64, group: u32, reveal: bool, out: Option<&mut [u16; 4]>) -> i32 {
    if (group as usize) >= RECOVERY_GROUPS {
        return -1;
    }
    let guard = store();
    let Some(s) = guard.as_ref() else {
        return -1;
    };
    let Some(b) = s.buffers.get(&id) else {
        return -1;
    };
    let BufferKind::Recovery(rec) = &b.kind else {
        return -1;
    };
    let len = usize::from(rec.lens[group as usize]);
    if reveal && let Some(dst) = out {
        dst.zeroize();
        for (i, &ch) in rec.groups[group as usize][..len].iter().enumerate() {
            dst[i] = u16::from(ch);
        }
    }
    len as i32
}

/// 1 if both buffers hold identical text, 0 if not, -1 if either is missing (constant-time compare).
pub fn equals(a: u64, b: u64) -> i32 {
    let guard = store();
    let Some(s) = guard.as_ref() else {
        return -1;
    };
    match (s.buffers.get(&a), s.buffers.get(&b)) {
        (Some(x), Some(y)) => match (&x.kind, &y.kind) {
            (BufferKind::Text(xu), BufferKind::Text(yu)) => {
                let xb: Zeroizing<Vec<u8>> =
                    Zeroizing::new(xu.iter().flat_map(|u| u.to_le_bytes()).collect());
                let yb: Zeroizing<Vec<u8>> =
                    Zeroizing::new(yu.iter().flat_map(|u| u.to_le_bytes()).collect());
                i32::from(xb.len() == yb.len() && passw0rd_crypto::ct_eq(&xb, &yb))
            }
            _ => -1,
        },
        _ => -1,
    }
}

pub fn free(id: u64) -> i32 {
    let removed = store().as_mut().and_then(|s| s.buffers.remove(&id));
    if removed.is_some() { 0 } else { -1 }
}

/// Whether the referenced buffer was produced by Passw0rd's isolated secure desktop prompt.
pub(crate) fn is_from_secure_desktop(r: Option<&SecureInputRef>) -> bool {
    let Some(id) = r.map(|r| r.id) else {
        return false;
    };
    store()
        .as_ref()
        .and_then(|s| s.buffers.get(&id))
        .is_some_and(|b| b.from_secure_desktop)
}

/// Decodes a referenced buffer as UTF-8 for use by a request handler.
pub fn text(r: Option<&SecureInputRef>) -> Result<Zeroizing<String>, &'static str> {
    let id = r.map(|r| r.id).ok_or("missing secure input")?;
    let guard = store();
    let Some(b) = guard.as_ref().and_then(|s| s.buffers.get(&id)) else {
        return Err("the secure input no longer exists");
    };
    match &b.kind {
        BufferKind::Text(units) => String::from_utf16(units)
            .map(Zeroizing::new)
            .map_err(|_| "the text contains invalid characters"),
        BufferKind::Recovery(rec) => Ok(rec.to_utf8()),
    }
}

/// Drops every buffer (core shutdown), preserving any active `secure_desktop_depth` in case a
/// detached prompt thread is still unwinding.
pub fn clear_all() {
    let mut guard = store();
    if let Some(s) = guard.as_mut() {
        for buf in s.buffers.values_mut() {
            buf.kind.wipe();
        }
        s.buffers.clear();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Unit tests share the process-wide `STORE` singleton (including `SecureDesktopGuard`),
    /// so serialize them so the guard test doesn't wipe sibling tests' buffers in parallel.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn typing_editing_and_comparing() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        assert!(!is_from_secure_desktop(Some(&r)));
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

    #[test]
    fn secure_desktop_guard_wipes_and_blocks_normal_input() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let normal = create();
        assert_ne!(normal, 0);
        assert_eq!(push(normal, u16::from(b'a')), 1);
        let rec = create_recovery();
        assert_ne!(rec, 0);
        assert!(recovery_insert(rec, 0, 0, u16::from(b'a')) >= 0);
        assert_eq!(len(rec), 1);

        let guard1 = SecureDesktopGuard::enter();
        assert_eq!(
            len(normal),
            0,
            "normal buffer wiped on entering secure desktop"
        );
        assert_eq!(
            len(rec),
            0,
            "recovery buffer wiped on entering secure desktop"
        );
        assert_eq!(
            create(),
            0,
            "normal create blocked while secure desktop active"
        );
        assert_eq!(
            create_recovery(),
            0,
            "recovery create blocked while secure desktop active"
        );
        assert_eq!(push(normal, u16::from(b'b')), -1);
        assert_eq!(pop(normal), -1);
        assert_eq!(clear(normal), -1);
        assert_eq!(paste(normal), -1);
        assert_eq!(recovery_insert(rec, 0, 0, u16::from(b'a')), -1);
        assert_eq!(recovery_delete(rec, 0, 0, false), -1);

        // Nested guard keeps secure desktop active until the last guard drops.
        let guard2 = SecureDesktopGuard::enter();
        let sd = create_with(Zeroizing::new("secret".encode_utf16().collect()));
        assert!(is_from_secure_desktop(Some(&SecureInputRef { id: sd })));
        drop(guard1);
        assert_eq!(push(normal, u16::from(b'b')), -1);
        drop(guard2);

        // Secure-desktop buffers can never be mutated by normal-desktop calls even afterwards.
        assert_eq!(push(sd, u16::from(b'x')), -1);
        assert_eq!(pop(sd), -1);
        assert_eq!(clear(sd), -1);
        assert_eq!(paste(sd), -1);
        assert_eq!(
            text(Some(&SecureInputRef { id: sd })).map(|s| s.to_string()),
            Ok("secret".to_owned())
        );
        // Normal-desktop input works again once all guards drop.
        assert_eq!(push(normal, u16::from(b'c')), 1);
        assert!(recovery_insert(rec, 0, 0, u16::from(b'z')) >= 0);
        free(normal);
        free(rec);
        free(sd);
    }

    #[test]
    fn recovery_buffer_normalizes_edits_and_pastes() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = create_recovery();
        assert_ne!(id, 0);
        // Invalid character 'U' rejected.
        assert_eq!(recovery_insert(id, 0, 0, u16::from(b'u')), ERR_INVALID_CHAR);
        // Crockford normalization: o -> 0, i/l -> 1, lowercase -> UPPER.
        assert_eq!(recovery_insert(id, 0, 0, u16::from(b'o')), 0x0001);
        assert_eq!(recovery_insert(id, 0, 1, u16::from(b'i')), 0x0002);
        assert_eq!(recovery_insert(id, 0, 2, u16::from(b'l')), 0x0003);
        // 4th char advances to group 1, pos 0.
        assert_eq!(recovery_insert(id, 0, 3, u16::from(b'a')), 0x0100);

        let mut masked_out = [0xFFFFu16; 4];
        assert_eq!(recovery_group(id, 0, false, Some(&mut masked_out)), 4);
        assert_eq!(masked_out, [0xFFFF; 4], "masked read never exposes chars");

        let mut revealed = [0u16; 4];
        assert_eq!(recovery_group(id, 0, true, Some(&mut revealed)), 4);
        assert_eq!(
            revealed,
            [b'0' as u16, b'1' as u16, b'1' as u16, b'A' as u16]
        );

        // Backspace at (1, 0) deletes last char of group 0.
        assert_eq!(recovery_delete(id, 1, 0, false), 0x0003);
        assert_eq!(len(id), 3);

        // Full 52-char paste with dashes fills all 13 groups.
        let mut full = Vec::new();
        for g in 0..13 {
            if g > 0 {
                full.push(u16::from(b'-'));
            }
            for _ in 0..4 {
                full.push(u16::from(b'a'));
            }
        }
        {
            let mut guard = store();
            let BufferKind::Recovery(rec) =
                &mut guard.as_mut().unwrap().buffers.get_mut(&id).unwrap().kind
            else {
                panic!()
            };
            assert!(rec.paste_units(5, &full).is_ok());
            // >52 chars rejected instead of silently truncated.
            let mut too_long = full.clone();
            too_long.push(u16::from(b'b'));
            assert_eq!(rec.paste_units(0, &too_long), Err(ERR_FULL_OR_TOO_LONG));
        }
        assert_eq!(len(id), 52);
        assert_eq!(
            text(Some(&SecureInputRef { id })).map(|s| s.to_string()),
            Ok("A".repeat(52))
        );
        free(id);
    }

    #[test]
    fn high_surrogate_cannot_strand_at_max_units() {
        let _lock = TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut raw = vec![u16::from(b'a'); MAX_UNITS - 1];
        raw.push(0xD83D); // high half of 😀
        raw.push(0xDE00);
        let sd = create_with(Zeroizing::new(raw));
        assert_eq!(len(sd), (MAX_UNITS - 1) as i32);
        assert!(text(Some(&SecureInputRef { id: sd })).is_ok());
        free(sd);

        let id = create();
        for _ in 0..(MAX_UNITS - 1) {
            push(id, u16::from(b'a'));
        }
        push(id, 0xD83D); // must not be pushed without room for low surrogate
        assert_eq!(len(id), (MAX_UNITS - 1) as i32);
        assert!(text(Some(&SecureInputRef { id })).is_ok());
        free(id);
    }
}
