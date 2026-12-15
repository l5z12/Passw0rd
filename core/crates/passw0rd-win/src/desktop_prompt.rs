//! The master password typed on a desktop of Passw0rd's own.
//!
//! Passw0rd creates a separate desktop, switches the screen to it and shows its own password
//! window there (the approach KeePass calls "secure desktop"). Per Microsoft's documentation,
//! keyboard hooks, low-level ones included, only see "all threads in the same desktop as the
//! calling thread" (`SetWindowsHookEx`), and `GetAsyncKeyState` returns 0 when "the current
//! desktop is not the active desktop". So keyloggers on the user's normal desktop don't see what
//! is typed here.
//!
//! A keylogger that targets this desktop has to get onto it first: with any handle to the desktop
//! a thread can move there, then register a hidden window for raw keyboard input or attach to the
//! prompt's input queue and read its key state. Both need no hook rights (**measured** 2026-11-11
//! with a test keylogger against a desktop that granted the user everything but hooks: it saw
//! every key). So the desktop's DACL grants nothing to anybody but SYSTEM, and an `OWNER RIGHTS`
//! entry without rights takes away the owner's implicit ones, so no program running as the user
//! can open it at all, nor grant itself access (an administrator can). Passw0rd's own handle comes
//! from creating the desktop, which grants the creator what it asks for regardless of the DACL.
//! The same test keylogger then sees nothing (`live_prompt_survives_keyloggers`).
//!
//! Not covered: administrators and SYSTEM, a program that switches the screen back to the normal
//! desktop and shows a look-alike there (the prompt cancels itself when the screen leaves it, so
//! the real one isn't left waiting), and code inside Passw0rd's own process.
//!
//! Windows' own secure-desktop credential prompt (`CREDUIWIN_SECURE_PROMPT`) can't be used: it
//! returns the password encrypted with `CredTrustedProtection`, which "can only be decrypted by a
//! trusted component", so applications get `ERROR_NOT_CAPABLE` (documented, and measured
//! 2026-11-11); only `CREDUIWIN_GENERIC` returns plain text, and it can't be combined with the
//! secure prompt.

use zeroize::Zeroizing;

/// Upper bound on the password (UTF-16 units), as for typed input in the core.
pub const MAX_UNITS: usize = 4096;
/// Passw0rd recovery keys are 13 groups of 4 Crockford base32 characters (52 characters total).
pub(crate) const RECOVERY_GROUPS: usize = 13;
pub(crate) const RECOVERY_GROUP_LEN: usize = 4;
pub(crate) const RECOVERY_LEN: usize = RECOVERY_GROUPS * RECOVERY_GROUP_LEN;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PromptError {
    #[error("cancelled")]
    Cancelled,
    #[error("Passw0rd couldn't switch to its password screen ({0})")]
    Failed(String),
}

/// What the prompt shows.
#[derive(Debug, Clone)]
pub struct PromptText {
    pub title: String,
    pub message: String,
    pub dark: bool,
    /// BitLocker-style 13×4 Crockford base32 recovery-key input instead of a password field.
    pub recovery_key: bool,
    /// Primary button label (empty = "Unlock").
    pub confirm_label: String,
}

/// Switches to Passw0rd's own desktop, asks for the password and switches back. Returns what was
/// typed (UTF-16, no terminator). Blocks until the user answers, or cancels after two minutes
/// without typing so the screen never stays switched.
///
/// # Errors
/// Cancelled, or the desktop couldn't be created or switched to (for example while Windows is
/// locked).
pub fn prompt(text: &PromptText) -> Result<Zeroizing<Vec<u16>>, PromptError> {
    imp::prompt(text)
}

/// What a typed character does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Continue,
    Submit,
    Cancel,
}

/// The text typed so far, kept only in zeroized memory.
pub(crate) struct Entry {
    /// Password mode: UTF-16 code units + cursor index (at code-point boundaries).
    text: Zeroizing<Vec<u16>>,
    cursor: usize,
    /// Recovery-key mode: 13 four-character Crockford base32 groups + active group & caret index.
    recovery_key: bool,
    groups: [Zeroizing<Vec<u16>>; RECOVERY_GROUPS],
    active_group: usize,
    group_cursor: usize,
    invalid_hint: bool,
}

impl Default for Entry {
    fn default() -> Self {
        Self::new(false)
    }
}

/// Crockford base32 character normalization matching `passw0rd-vault::recovery` (O→0, I/L→1, U rejected).
fn normalize_recovery_char(unit: u16) -> Option<u16> {
    let b = u8::try_from(unit).ok()?;
    let upper = b.to_ascii_uppercase();
    match upper {
        b'0'..=b'9' => Some(u16::from(upper)),
        b'O' => Some(u16::from(b'0')),
        b'I' | b'L' => Some(u16::from(b'1')),
        b'A'..=b'Z' if upper != b'U' => Some(u16::from(upper)),
        _ => None,
    }
}

fn is_high_surrogate(u: u16) -> bool {
    (0xD800..=0xDBFF).contains(&u)
}

fn is_low_surrogate(u: u16) -> bool {
    (0xDC00..=0xDFFF).contains(&u)
}

impl Entry {
    pub(crate) fn new(recovery_key: bool) -> Self {
        Self {
            text: Zeroizing::new(Vec::new()),
            cursor: 0,
            recovery_key,
            groups: std::array::from_fn(|_| Zeroizing::new(Vec::new())),
            active_group: 0,
            group_cursor: 0,
            invalid_hint: false,
        }
    }

    fn prev_unit_index(&self, pos: usize) -> usize {
        if pos == 0 {
            return 0;
        }
        let mut i = pos - 1;
        if i > 0 && is_low_surrogate(self.text[i]) && is_high_surrogate(self.text[i - 1]) {
            i -= 1;
        }
        i
    }

    fn next_unit_index(&self, pos: usize) -> usize {
        if pos >= self.text.len() {
            return self.text.len();
        }
        let mut i = pos + 1;
        if i < self.text.len()
            && is_high_surrogate(self.text[pos])
            && is_low_surrogate(self.text[i])
        {
            i += 1;
        }
        i
    }

    fn wipe_vec(v: &mut Zeroizing<Vec<u16>>) {
        zeroize::Zeroize::zeroize(v.as_mut_slice());
        v.clear();
    }

    fn drain_zeroized(v: &mut Zeroizing<Vec<u16>>, start: usize, end: usize) {
        if start >= end || end > v.len() {
            return;
        }
        let old_len = v.len();
        v.drain(start..end);
        let new_len = v.len();
        let tail = old_len - new_len;
        for slot in v.spare_capacity_mut().iter_mut().take(tail) {
            slot.write(0);
        }
    }

    fn remove_zeroized(v: &mut Zeroizing<Vec<u16>>, index: usize) {
        if index < v.len() {
            v.remove(index);
            if let Some(slot) = v.spare_capacity_mut().first_mut() {
                slot.write(0);
            }
        }
    }

    fn pop_zeroized(v: &mut Zeroizing<Vec<u16>>) {
        if v.pop().is_some()
            && let Some(slot) = v.spare_capacity_mut().first_mut()
        {
            slot.write(0);
        }
    }

    /// One `WM_CHAR` unit: printable ones are inserted at the cursor; Backspace removes before
    /// the cursor (both halves of a surrogate pair), Ctrl+Backspace clears; Enter submits, Escape
    /// cancels. Other control characters (Ctrl+V among them: no paste) are ignored.
    pub(crate) fn char(&mut self, unit: u16) -> Outcome {
        if self.recovery_key {
            return self.recovery_char(unit);
        }
        match unit {
            0x0D => return Outcome::Submit,
            0x1B => return Outcome::Cancel,
            0x08 => {
                if self.cursor > 0 {
                    let prev = self.prev_unit_index(self.cursor);
                    Self::drain_zeroized(&mut self.text, prev, self.cursor);
                    self.cursor = prev;
                }
            }
            0x7F => {
                Self::wipe_vec(&mut self.text);
                self.cursor = 0;
            }
            u if u >= 0x20 => {
                let needed = if (0xD800..=0xDBFF).contains(&u) { 2 } else { 1 };
                if self.text.len() + needed <= MAX_UNITS {
                    self.text.insert(self.cursor, u);
                    self.cursor += 1;
                }
            }
            _ => {}
        }
        Outcome::Continue
    }

    fn recovery_char(&mut self, unit: u16) -> Outcome {
        match unit {
            0x0D => {
                if self.count() == RECOVERY_LEN {
                    return Outcome::Submit;
                }
            }
            0x1B => return Outcome::Cancel,
            0x08 => {
                self.invalid_hint = false;
                if self.group_cursor > 0 {
                    self.group_cursor -= 1;
                    Self::remove_zeroized(&mut self.groups[self.active_group], self.group_cursor);
                } else if self.active_group > 0 {
                    self.active_group -= 1;
                    let g = &mut self.groups[self.active_group];
                    Self::pop_zeroized(g);
                    self.group_cursor = g.len();
                }
            }
            0x7F => {
                for g in &mut self.groups {
                    Self::wipe_vec(g);
                }
                self.active_group = 0;
                self.group_cursor = 0;
                self.invalid_hint = false;
            }
            u if u == u16::from(b'-') || u == u16::from(b' ') => {
                self.invalid_hint = false;
                if self.groups[self.active_group].len() == RECOVERY_GROUP_LEN
                    && self.active_group + 1 < RECOVERY_GROUPS
                {
                    self.active_group += 1;
                    self.group_cursor = self.groups[self.active_group].len();
                }
            }
            u if u >= 0x20 => {
                if let Some(norm) = normalize_recovery_char(u) {
                    self.invalid_hint = false;
                    if self.groups[self.active_group].len() < RECOVERY_GROUP_LEN {
                        self.groups[self.active_group].insert(self.group_cursor, norm);
                        self.group_cursor += 1;
                        if self.groups[self.active_group].len() == RECOVERY_GROUP_LEN
                            && self.group_cursor == RECOVERY_GROUP_LEN
                            && self.active_group + 1 < RECOVERY_GROUPS
                        {
                            self.active_group += 1;
                            self.group_cursor = self.groups[self.active_group].len();
                        }
                    } else if self.group_cursor == RECOVERY_GROUP_LEN
                        && self.active_group + 1 < RECOVERY_GROUPS
                    {
                        self.active_group += 1;
                        if self.groups[self.active_group].len() < RECOVERY_GROUP_LEN {
                            self.groups[self.active_group].insert(0, norm);
                            self.group_cursor = 1;
                        } else {
                            self.group_cursor = 0;
                        }
                    }
                } else {
                    self.invalid_hint = true;
                }
            }
            _ => {}
        }
        Outcome::Continue
    }

    pub(crate) fn delete(&mut self) -> bool {
        if self.recovery_key {
            self.invalid_hint = false;
            let g = &mut self.groups[self.active_group];
            if self.group_cursor < g.len() {
                Self::remove_zeroized(g, self.group_cursor);
                return true;
            }
            return false;
        }
        if self.cursor < self.text.len() {
            let next = self.next_unit_index(self.cursor);
            Self::drain_zeroized(&mut self.text, self.cursor, next);
            return true;
        }
        false
    }

    pub(crate) fn move_left(&mut self) -> bool {
        if self.recovery_key {
            if self.group_cursor > 0 {
                self.group_cursor -= 1;
                return true;
            }
            if self.active_group > 0 {
                self.active_group -= 1;
                self.group_cursor = self.groups[self.active_group].len();
                return true;
            }
            return false;
        }
        let prev = self.prev_unit_index(self.cursor);
        if prev != self.cursor {
            self.cursor = prev;
            return true;
        }
        false
    }

    pub(crate) fn move_right(&mut self) -> bool {
        if self.recovery_key {
            let len = self.groups[self.active_group].len();
            if self.group_cursor < len {
                self.group_cursor += 1;
                return true;
            }
            if self.active_group + 1 < RECOVERY_GROUPS {
                self.active_group += 1;
                self.group_cursor = 0;
                return true;
            }
            return false;
        }
        let next = self.next_unit_index(self.cursor);
        if next != self.cursor {
            self.cursor = next;
            return true;
        }
        false
    }

    pub(crate) fn move_home(&mut self) -> bool {
        if self.recovery_key {
            let changed = self.active_group != 0 || self.group_cursor != 0;
            self.active_group = 0;
            self.group_cursor = 0;
            return changed;
        }
        let changed = self.cursor != 0;
        self.cursor = 0;
        changed
    }

    pub(crate) fn move_end(&mut self) -> bool {
        if self.recovery_key {
            let target_group = self.groups.iter().rposition(|g| !g.is_empty()).unwrap_or(0);
            let target_cursor = self.groups[target_group].len();
            let changed = self.active_group != target_group || self.group_cursor != target_cursor;
            self.active_group = target_group;
            self.group_cursor = target_cursor;
            return changed;
        }
        let end = self.text.len();
        let changed = self.cursor != end;
        self.cursor = end;
        changed
    }

    pub(crate) fn select_recovery_group(&mut self, group: usize, at_end: bool) {
        if self.recovery_key && group < RECOVERY_GROUPS {
            self.active_group = group;
            self.group_cursor = if at_end { self.groups[group].len() } else { 0 };
        }
    }

    pub(crate) fn active_recovery_group(&self) -> (usize, usize) {
        (self.active_group, self.group_cursor)
    }

    pub(crate) fn is_submittable(&self) -> bool {
        !self.recovery_key || self.count() == RECOVERY_LEN
    }

    pub(crate) fn invalid_hint(&self) -> bool {
        self.invalid_hint
    }

    /// The 0–4 normalized uppercase ASCII characters in recovery-key group `group` (`0..13`).
    pub(crate) fn recovery_group(&self, group: usize) -> Zeroizing<String> {
        Zeroizing::new(String::from_utf16_lossy(&self.groups[group]))
    }

    /// Password mode: current plain text and cursor position in code points.
    pub(crate) fn password_snapshot(&self) -> (Zeroizing<String>, usize) {
        let prefix_chars = self.password_cursor_chars();
        (
            Zeroizing::new(String::from_utf16_lossy(&self.text)),
            prefix_chars,
        )
    }

    /// Cursor position in characters (code points) without copying the password text.
    pub(crate) fn password_cursor_chars(&self) -> usize {
        char::decode_utf16(self.text[..self.cursor].iter().copied()).count()
    }

    /// Characters (code points), for the bullets or recovery-key counter.
    pub(crate) fn count(&self) -> usize {
        if self.recovery_key {
            self.groups.iter().map(|g| g.len()).sum()
        } else {
            char::decode_utf16(self.text.iter().copied()).count()
        }
    }

    pub(crate) fn take(&mut self) -> Zeroizing<Vec<u16>> {
        if self.recovery_key {
            let mut out = Zeroizing::new(Vec::with_capacity(RECOVERY_LEN));
            for g in &mut self.groups {
                out.extend_from_slice(g);
                Self::wipe_vec(g);
            }
            self.active_group = 0;
            self.group_cursor = 0;
            out
        } else {
            self.cursor = 0;
            std::mem::take(&mut self.text)
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{PromptError, PromptText};
    use zeroize::Zeroizing;

    pub(crate) const IDLE_TIMEOUT_MS: u32 = 0;

    pub(super) fn prompt(_: &PromptText) -> Result<Zeroizing<Vec<u16>>, PromptError> {
        Err(PromptError::Failed("not Windows".into()))
    }
}

#[cfg(windows)]
mod imp {
    use super::{Entry, Outcome, PromptError, PromptText, RECOVERY_GROUPS, RECOVERY_LEN};
    use crate::sys::{SecurityDescriptor, last_error, wide};
    use std::cell::RefCell;
    use windows_sys::Win32::Foundation::{
        ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, RECT, SIZE, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, BitBlt, CLEARTYPE_QUALITY, CreateCompatibleBitmap, CreateCompatibleDC,
        CreateFontW, CreatePen, CreateSolidBrush, DEFAULT_CHARSET, DT_CENTER, DT_END_ELLIPSIS,
        DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteDC,
        DeleteObject, DrawTextW, EndPaint, FW_NORMAL, FW_SEMIBOLD, FillRect, GetTextExtentPoint32W,
        HDC, HFONT, HGDIOBJ, InvalidateRect, PAINTSTRUCT, PS_SOLID, RoundRect, SRCCOPY,
        SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, CreateDesktopW, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP, GetThreadDesktop,
        GetUserObjectInformationW, HDESK, OpenInputDesktop, SetThreadDesktop, SwitchDesktop,
        UOI_NAME,
    };
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetThreadDpiAwarenessContext,
    };
    use windows_sys::Win32::UI::Input::Ime::ImmDisableIME;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, SetFocus, VK_DELETE, VK_END, VK_F4, VK_HOME, VK_INSERT, VK_LEFT, VK_MENU,
        VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetClientRect, GetMessageW, GetSystemMetrics, IDC_ARROW, IsWindow, KillTimer, LoadCursorW,
        MSG, PostQuitMessage, RegisterClassExW, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, SWP_NOACTIVATE,
        SWP_NOZORDER, SetForegroundWindow, SetTimer, SetWindowDisplayAffinity, SetWindowPos,
        ShowWindow, TranslateMessage, WDA_EXCLUDEFROMCAPTURE, WM_CHAR, WM_CLOSE, WM_DESTROY,
        WM_DPICHANGED, WM_ERASEBKGND, WM_KEYDOWN, WM_KEYUP, WM_KILLFOCUS, WM_LBUTTONUP,
        WM_MOUSEMOVE, WM_PAINT, WM_SYSCHAR, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_TIMER, WNDCLASSEXW,
        WS_EX_TOPMOST, WS_POPUP,
    };
    use zeroize::Zeroizing;

    /// Nothing typed for this long: cancelled, and the normal desktop is back.
    pub(crate) const IDLE_TIMEOUT_MS: u32 = 2 * 60 * 1000;
    const TIMER_CARET: usize = 1;
    const TIMER_IDLE: usize = 2;

    /// What Passw0rd's own handle (the one creating the desktop returns) may do: create windows
    /// and menus, read, write and enumerate objects, switch to it. Not `DESKTOP_HOOKCONTROL`
    /// (0x08), `DESKTOP_JOURNALRECORD` (0x10), `DESKTOP_JOURNALPLAYBACK` (0x20) or any DACL
    /// rights. Nobody else gets anything (see [`desktop_descriptor`]).
    pub(crate) const OWN_ACCESS: u32 = 0x01 | 0x02 | 0x04 | 0x40 | 0x80 | 0x100;
    /// Tests type into the prompt with `SendInput`, which needs `DESKTOP_JOURNALPLAYBACK` on the
    /// thread's desktop handle. Only Passw0rd's own handle gets it, and only in tests.
    #[cfg(test)]
    const TEST_ACCESS: u32 = 0x20;
    #[cfg(not(test))]
    const TEST_ACCESS: u32 = 0;

    fn failed(what: &str) -> PromptError {
        PromptError::Failed(format!("{what}, error {}", last_error()))
    }

    /// The desktop's security descriptor: SYSTEM full control, nobody else anything. The
    /// `OWNER RIGHTS` entry grants no rights, which takes away the owner's implicit ones (reading
    /// and changing the DACL): any handle at all would let a program move a thread onto the
    /// desktop and read keys there.
    fn desktop_descriptor() -> Result<SecurityDescriptor, PromptError> {
        SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)(A;;0x0;;;OW)")
            .map_err(|e| PromptError::Failed(format!("security descriptor, error {e}")))
    }

    /// A desktop handle closed on drop.
    pub(crate) struct Desktop(pub(crate) HDESK);

    impl Drop for Desktop {
        fn drop(&mut self) {
            // SAFETY: opened or created here; no thread of ours still uses it.
            unsafe { CloseDesktop(self.0) };
        }
    }

    /// Creates the prompt's desktop (not shown yet) under an unpredictable 128-bit random name,
    /// refusing pre-existing desktops (`ERROR_ALREADY_EXISTS`) so an attacker cannot pre-create
    /// the desktop with a weaker DACL.
    pub(crate) fn create_desktop() -> Result<(Desktop, String), PromptError> {
        let descriptor = desktop_descriptor()?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        for _ in 0..4 {
            let mut rnd = [0u8; 16];
            // SAFETY: valid 16-byte buffer and system-preferred RNG flag.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    rnd.as_mut_ptr(),
                    u32::try_from(rnd.len()).unwrap_or(16),
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(PromptError::Failed(format!(
                    "generating desktop name failed (0x{status:08x})"
                )));
            }
            let suffix = u128::from_le_bytes(rnd);
            let name = format!("Passw0rd-{}-{suffix:032x}", std::process::id());
            let wide_name = wide(&name);
            // SAFETY: the name, descriptor and attributes outlive the call.
            let desktop = unsafe {
                CreateDesktopW(
                    wide_name.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    OWN_ACCESS | TEST_ACCESS,
                    &raw const attributes,
                )
            };
            if desktop.is_null() {
                return Err(failed("creating the desktop"));
            }
            let desktop = Desktop(desktop);
            // SAFETY: immediately reads last error set by CreateDesktopW.
            if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                drop(desktop);
                continue;
            }
            return Ok((desktop, name));
        }
        Err(PromptError::Failed(
            "a desktop with the generated name already existed".into(),
        ))
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    enum Focus {
        #[default]
        Field,
        Cancel,
        Confirm,
    }

    #[derive(Default)]
    struct Window {
        entry: Entry,
        text: Option<PromptText>,
        /// The name of our desktop.
        desktop: String,
        outcome: Option<Outcome>,
        hover: Option<Button>,
        focus: Focus,
        caret: bool,
        dpi: u32,
        /// Normally hidden (bullets); Insert / Alt+S / Alt+H toggles showing the typed text.
        revealed: bool,
        /// Alt is currently held: show `(C)` / `(U)` / `(V)` shortcut hints on buttons.
        alt_held: bool,
        /// Set when a button consumed Space/Enter in WM_KEYDOWN so the paired WM_CHAR is ignored.
        suppress_next_char: bool,
    }

    /// Picks a single-letter shortcut for the primary button that never collides with Cancel
    /// (`C`) or Show/Hide (`S`/`H`).
    pub(crate) fn confirm_mnemonic(label: &str) -> char {
        label
            .chars()
            .filter_map(|c| {
                let u = c.to_ascii_uppercase();
                (u.is_ascii_alphabetic() && !matches!(u, 'C' | 'S' | 'H')).then_some(u)
            })
            .next()
            .unwrap_or('U')
    }

    /// Decodes a `WM_SYSKEYDOWN` letter shortcut strictly from Win32 `A`–`Z` virtual-key codes
    /// (`0x41..=0x5A`) when the Alt context bit (bit 29 of `lparam`) is set — never aliasing
    /// Numpad (`0x61..=0x69`) or Function (`0x70..=0x7A`) keys onto letters.
    pub(crate) fn decode_alt_shortcut(wparam: WPARAM, lparam: LPARAM) -> Option<char> {
        const ALT_CONTEXT_BIT: LPARAM = 1 << 29;
        if (lparam & ALT_CONTEXT_BIT) == 0 {
            return None;
        }
        if (0x41..=0x5A).contains(&wparam) {
            u8::try_from(wparam).ok().map(char::from)
        } else {
            None
        }
    }

    /// Unconditionally switches back to the user's desktop and returns this thread to its home
    /// desktop on drop, even if `show_window` unwinds via a panic.
    struct SwitchBackGuard<'a> {
        original: &'a Desktop,
        home: HDESK,
    }

    impl Drop for SwitchBackGuard<'_> {
        fn drop(&mut self) {
            #[cfg(test)]
            test_hooks::switched(false);
            // SAFETY: back to the user's desktop first, then the thread leaves ours so it can close.
            unsafe {
                SwitchDesktop(self.original.0);
                SetThreadDesktop(self.home);
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Button {
        Unlock,
        Cancel,
    }

    thread_local! {
        static WINDOW: RefCell<Window> = RefCell::new(Window::default());
    }

    pub(super) fn prompt(text: &PromptText) -> Result<Zeroizing<Vec<u16>>, PromptError> {
        let text = text.clone();
        // A thread of its own: only a thread without windows can move to another desktop.
        std::thread::spawn(move || run(text))
            .join()
            .unwrap_or_else(|_| Err(PromptError::Failed("the prompt thread failed".into())))
    }

    fn run(text: PromptText) -> Result<Zeroizing<Vec<u16>>, PromptError> {
        // Draw crisply on high-DPI monitors. This thread would otherwise inherit whatever DPI
        // context the host loaded the DLL with (a DPI-unaware host makes Windows bitmap-stretch the
        // whole window, which looks soft); per-monitor-v2 also makes `GetSystemMetrics` and
        // `GetDpiForWindow` return real pixels for the layout. The thread ends after the prompt, so
        // there is nothing to restore.
        // SAFETY: plain call; affects only this short-lived thread.
        unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        // No input method for this thread, as for password boxes: no text service is loaded into
        // the process to see the keys. Must come before the thread's first window.
        // SAFETY: plain call for this thread.
        unsafe { ImmDisableIME(GetCurrentThreadId()) };
        // SAFETY: plain calls; the input desktop handle is closed by its guard.
        let original = unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP) };
        if original.is_null() {
            return Err(failed("finding the current desktop (is Windows locked?)"));
        }
        let original = Desktop(original);
        // SAFETY: plain call; the thread's own desktop handle belongs to the system.
        let home = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
        let (desktop, name) = create_desktop()?;
        // SAFETY: this new thread has no windows or hooks yet.
        if unsafe { SetThreadDesktop(desktop.0) } == 0 {
            return Err(failed("moving to the desktop"));
        }
        // SAFETY: we hold DESKTOP_SWITCHDESKTOP on our desktop.
        if unsafe { SwitchDesktop(desktop.0) } == 0 {
            // SAFETY: back to where the thread started.
            unsafe { SetThreadDesktop(home) };
            return Err(failed("showing the desktop"));
        }
        #[cfg(test)]
        test_hooks::switched(true);
        // Guard drops before `desktop` (reverse declaration order), ensuring SwitchDesktop and
        // SetThreadDesktop run even on unwind.
        let _switch_back = SwitchBackGuard {
            original: &original,
            home,
        };
        let result = show_window(text, name);
        drop(_switch_back);
        drop(desktop);
        result
    }

    /// Whether the screen shows another desktop that this user can open: something switched away
    /// from the prompt. Ours can't be opened, and neither can the lock screen, so locking Windows
    /// doesn't count.
    fn switched_away(ours: &str) -> bool {
        // SAFETY: plain call; the handle is closed by its guard.
        let input = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
        if input.is_null() {
            return false;
        }
        let input = Desktop(input);
        let mut buf = [0u16; 256];
        let mut needed = 0u32;
        // SAFETY: the buffer and its size in bytes match.
        let ok = unsafe {
            GetUserObjectInformationW(
                input.0,
                UOI_NAME,
                buf.as_mut_ptr().cast(),
                u32::try_from(size_of_val(&buf)).unwrap_or(0),
                &raw mut needed,
            )
        };
        let len = buf.iter().position(|&u| u == 0).unwrap_or(0);
        ok == 0 || String::from_utf16_lossy(&buf[..len]) != ours
    }

    fn show_window(text: PromptText, desktop: String) -> Result<Zeroizing<Vec<u16>>, PromptError> {
        let class = wide("Passw0rdDesktopPrompt");
        let recovery_key = text.recovery_key;
        WINDOW.with(|w| {
            *w.borrow_mut() = Window {
                text: Some(text),
                entry: Entry::new(recovery_key),
                desktop,
                caret: true,
                dpi: 96,
                ..Window::default()
            };
        });
        // SAFETY: registers a window class of this module (again: an existing one is fine) and
        // creates a full-screen popup window on this thread's desktop; the message loop runs
        // until the window is destroyed.
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let wc = WNDCLASSEXW {
                cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0),
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(window_proc),
                hInstance: instance,
                hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
                lpszClassName: class.as_ptr(),
                ..WNDCLASSEXW::default()
            };
            RegisterClassExW(&raw const wc);
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST,
                class.as_ptr(),
                wide("Passw0rd").as_ptr(),
                WS_POPUP,
                0,
                0,
                GetSystemMetrics(SM_CXSCREEN),
                GetSystemMetrics(SM_CYSCREEN),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return Err(failed("creating the window"));
            }
            // Keep even this screen (the bullets, the layout) out of screen capture and recording,
            // as every other Passw0rd window is. Harmless if the OS build lacks the flag.
            SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
            let dpi = GetDpiForWindow(hwnd);
            WINDOW.with(|w| w.borrow_mut().dpi = if dpi == 0 { 96 } else { dpi });
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            SetFocus(hwnd);
            SetTimer(hwnd, TIMER_CARET, 530, None);
            SetTimer(hwnd, TIMER_IDLE, IDLE_TIMEOUT_MS, None);
            #[cfg(test)]
            test_hooks::shown(hwnd);
            let mut msg = MSG::default();
            while GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
            // If GetMessageW returned -1 (error), destroy our window so SetThreadDesktop can succeed.
            if IsWindow(hwnd) != 0 {
                DestroyWindow(hwnd);
            }
        }
        WINDOW.with(|w| {
            let mut w = w.borrow_mut();
            let password = w.entry.take();
            let outcome = w.outcome;
            *w = Window::default();
            match outcome {
                Some(Outcome::Submit) => Ok(password),
                _ => Err(PromptError::Cancelled),
            }
        })
    }

    /// Ends the prompt with `outcome`.
    fn finish(hwnd: HWND, outcome: Outcome) {
        WINDOW.with(|w| w.borrow_mut().outcome = Some(outcome));
        // SAFETY: our window, on this thread.
        unsafe { DestroyWindow(hwnd) };
    }

    struct Layout {
        card: RECT,
        icon: RECT,
        title: RECT,
        message: RECT,
        field: RECT,
        recovery_boxes: [RECT; RECOVERY_GROUPS],
        recovery_dashes: [RECT; RECOVERY_GROUPS - 1],
        recovery_dash_count: usize,
        recovery_hint: RECT,
        recovery_counter: RECT,
        unlock: RECT,
        cancel: RECT,
        note: RECT,
    }

    fn rect(left: i32, top: i32, width: i32, height: i32) -> RECT {
        RECT {
            left,
            top,
            right: left + width,
            bottom: top + height,
        }
    }

    fn layout(client: &RECT, dpi: u32, recovery_key: bool) -> Layout {
        let s = |v: i32| v * i32::try_from(dpi).unwrap_or(96) / 96;
        let pad = s(32);
        let button = (s(120), s(36));

        let mut recovery_boxes = [RECT::default(); RECOVERY_GROUPS];
        let mut recovery_dashes = [RECT::default(); RECOVERY_GROUPS - 1];
        let mut recovery_dash_count = 0usize;

        if !recovery_key {
            let (width, height) = (s(480), s(350));
            let left = (client.right - width) / 2;
            let top = (client.bottom - height) / 2;
            let inner = width - 2 * pad;
            return Layout {
                card: rect(left, top, width, height),
                icon: rect(left + pad, top + pad, s(32), s(32)),
                title: rect(left + pad + s(44), top + pad, inner - s(44), s(32)),
                message: rect(left + pad, top + pad + s(48), inner, s(48)),
                field: rect(left + pad, top + pad + s(108), inner, s(40)),
                recovery_boxes,
                recovery_dashes,
                recovery_dash_count,
                recovery_hint: rect(left + pad, top + pad + s(156), inner, s(20)),
                recovery_counter: RECT::default(),
                unlock: rect(
                    left + width - pad - button.0,
                    top + pad + s(192),
                    button.0,
                    button.1,
                ),
                cancel: rect(
                    left + width - pad - 2 * button.0 - s(8),
                    top + pad + s(192),
                    button.0,
                    button.1,
                ),
                note: rect(left + pad, top + height - pad - s(18), inner, s(20)),
            };
        }

        // Auto-size to a single row of all 13 boxes when the screen has room (860 DIPs wide);
        // wrap to balanced 7+6 or 5+5+3 rows only on narrow screens.
        let (box_w, box_h, dash_w, row_step) = (s(52), s(34), s(10), s(44));
        let row_w = |n: usize| {
            i32::try_from(n).unwrap_or(1) * box_w
                + i32::try_from(n.saturating_sub(1)).unwrap_or(0) * dash_w
        };
        let max_inner = (client.right - 2 * s(32) - 2 * pad).max(row_w(5));
        let rows: &[usize] = if row_w(RECOVERY_GROUPS) <= max_inner {
            &[RECOVERY_GROUPS]
        } else if row_w(7) <= max_inner {
            &[7, 6]
        } else {
            &[5, 5, 3]
        };

        let inner = row_w(rows[0]).max(s(416));
        let width = inner + 2 * pad;
        let num_rows = i32::try_from(rows.len()).unwrap_or(1);
        let grid_h = (num_rows - 1) * row_step + box_h;
        let msg_h = if rows.len() == 1 { s(28) } else { s(44) };
        let grid_offset = s(48) + msg_h + s(16);
        let hint_offset = grid_offset + grid_h + s(10);
        let button_offset = hint_offset + s(36);
        let height = pad + button_offset + button.1 + s(34) + s(18) + pad;

        let left = (client.right - width) / 2;
        let top = (client.bottom - height) / 2;
        let grid_top = top + pad + grid_offset;

        let mut g = 0usize;
        for (row_idx, &count) in rows.iter().enumerate() {
            let y = grid_top + i32::try_from(row_idx).unwrap_or(0) * row_step;
            for col in 0..count {
                let x = left + pad + i32::try_from(col).unwrap_or(0) * (box_w + dash_w);
                if col > 0 && recovery_dash_count < recovery_dashes.len() {
                    recovery_dashes[recovery_dash_count] = rect(x - dash_w, y, dash_w, box_h);
                    recovery_dash_count += 1;
                }
                if g < recovery_boxes.len() {
                    recovery_boxes[g] = rect(x, y, box_w, box_h);
                    g += 1;
                }
            }
        }

        let hint_top = top + pad + hint_offset;
        let button_top = top + pad + button_offset;
        let counter_w = s(64);
        Layout {
            card: rect(left, top, width, height),
            icon: rect(left + pad, top + pad, s(32), s(32)),
            title: rect(left + pad + s(44), top + pad, inner - s(44), s(32)),
            message: rect(left + pad, top + pad + s(48), inner, msg_h),
            field: RECT::default(),
            recovery_boxes,
            recovery_dashes,
            recovery_dash_count,
            recovery_hint: rect(left + pad, hint_top, inner - counter_w - s(8), s(20)),
            recovery_counter: rect(left + pad + inner - counter_w, hint_top, counter_w, s(20)),
            unlock: rect(
                left + width - pad - button.0,
                button_top,
                button.0,
                button.1,
            ),
            cancel: rect(
                left + width - pad - 2 * button.0 - s(8),
                button_top,
                button.0,
                button.1,
            ),
            note: rect(left + pad, top + height - pad - s(18), inner, s(20)),
        }
    }

    fn inside(r: &RECT, x: i32, y: i32) -> bool {
        x >= r.left && x < r.right && y >= r.top && y < r.bottom
    }

    enum HitTarget {
        Button(Button),
        Field,
        RecoveryGroup(usize),
    }

    fn hit_target(hwnd: HWND, lparam: LPARAM) -> Option<HitTarget> {
        let x = i32::from(lparam as u16 as i16);
        let y = i32::from((lparam >> 16) as u16 as i16);
        let mut client = RECT::default();
        // SAFETY: our window.
        unsafe { GetClientRect(hwnd, &raw mut client) };
        let (dpi, recovery_key, submittable) = WINDOW.with(|w| {
            let w = w.borrow();
            (
                w.dpi,
                w.text.as_ref().is_some_and(|t| t.recovery_key),
                w.entry.is_submittable(),
            )
        });
        let l = layout(&client, dpi, recovery_key);
        if inside(&l.unlock, x, y) && submittable {
            Some(HitTarget::Button(Button::Unlock))
        } else if inside(&l.cancel, x, y) {
            Some(HitTarget::Button(Button::Cancel))
        } else if recovery_key {
            l.recovery_boxes
                .iter()
                .position(|r| inside(r, x, y))
                .map(HitTarget::RecoveryGroup)
        } else if inside(&l.field, x, y) {
            Some(HitTarget::Field)
        } else {
            None
        }
    }

    fn hit(hwnd: HWND, lparam: LPARAM) -> Option<Button> {
        match hit_target(hwnd, lparam) {
            Some(HitTarget::Button(b)) => Some(b),
            _ => None,
        }
    }

    const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    struct Palette {
        backdrop: u32,
        card: u32,
        border: u32,
        text: u32,
        secondary: u32,
        tertiary: u32,
        field: u32,
        accent: u32,
        accent_hover: u32,
        on_accent: u32,
        neutral: u32,
        neutral_hover: u32,
        good: u32,
        caution: u32,
    }

    fn palette(dark: bool) -> Palette {
        if dark {
            Palette {
                backdrop: rgb(17, 17, 20),
                card: rgb(43, 43, 46),
                border: rgb(64, 64, 68),
                text: rgb(255, 255, 255),
                secondary: rgb(205, 205, 210),
                tertiary: rgb(150, 150, 156),
                field: rgb(30, 30, 33),
                accent: rgb(96, 205, 255),
                accent_hover: rgb(130, 216, 255),
                on_accent: rgb(0, 0, 0),
                neutral: rgb(58, 58, 62),
                neutral_hover: rgb(70, 70, 75),
                good: rgb(108, 203, 95),
                caution: rgb(252, 225, 0),
            }
        } else {
            Palette {
                backdrop: rgb(225, 227, 232),
                card: rgb(251, 251, 252),
                border: rgb(218, 218, 222),
                text: rgb(26, 26, 26),
                secondary: rgb(80, 80, 86),
                tertiary: rgb(125, 125, 130),
                field: rgb(255, 255, 255),
                accent: rgb(0, 103, 192),
                accent_hover: rgb(25, 117, 197),
                on_accent: rgb(255, 255, 255),
                neutral: rgb(236, 236, 239),
                neutral_hover: rgb(226, 226, 230),
                good: rgb(15, 123, 15),
                caution: rgb(157, 93, 0),
            }
        }
    }

    /// An owned GDI font deleted on drop.
    struct Font(HFONT);

    impl Font {
        fn new(px: i32, weight: u32, face: &str) -> Self {
            let face = wide(face);
            // SAFETY: plain font creation; deleted in Drop.
            Self(unsafe {
                CreateFontW(
                    -px,
                    0,
                    0,
                    0,
                    i32::try_from(weight).unwrap_or(400),
                    0,
                    0,
                    0,
                    u32::from(DEFAULT_CHARSET),
                    0,
                    0,
                    u32::from(CLEARTYPE_QUALITY),
                    0,
                    face.as_ptr(),
                )
            })
        }
    }

    impl Drop for Font {
        fn drop(&mut self) {
            // SAFETY: font created in `Font::new` and not selected into any DC.
            unsafe { DeleteObject(self.0 as HGDIOBJ) };
        }
    }

    /// Safe drawing wrapper around a valid device context (`HDC`).
    struct Canvas(HDC);

    impl Canvas {
        /// # Safety
        /// `dc` must remain valid for the lifetime of this `Canvas`.
        unsafe fn new(dc: HDC) -> Self {
            Self(dc)
        }

        fn transparent_bg(&self) {
            // SAFETY: `self.0` is a valid DC.
            unsafe { SetBkMode(self.0, TRANSPARENT as i32) };
        }

        fn fill_rect(&self, r: &RECT, color: u32) {
            // SAFETY: `self.0` is a valid DC; the brush is created and deleted here.
            unsafe {
                let brush = CreateSolidBrush(color);
                FillRect(self.0, r, brush);
                DeleteObject(brush as HGDIOBJ);
            }
        }

        fn rounded(&self, r: &RECT, radius: i32, fill: u32, outline: u32) {
            // SAFETY: `self.0` is a valid DC; GDI objects are selected, restored, and deleted here.
            unsafe {
                let brush = CreateSolidBrush(fill);
                let pen = CreatePen(PS_SOLID, 1, outline);
                let old_brush = SelectObject(self.0, brush as HGDIOBJ);
                let old_pen = SelectObject(self.0, pen as HGDIOBJ);
                RoundRect(self.0, r.left, r.top, r.right, r.bottom, radius, radius);
                SelectObject(self.0, old_brush);
                SelectObject(self.0, old_pen);
                DeleteObject(brush as HGDIOBJ);
                DeleteObject(pen as HGDIOBJ);
            }
        }

        fn text_in(&self, s: &str, r: &RECT, font: &Font, color: u32, format: u32) {
            let w: Vec<u16> = s.encode_utf16().collect();
            let mut r = *r;
            // SAFETY: `self.0` is a valid DC; the font is selected only for the call and restored.
            unsafe {
                let old = SelectObject(self.0, font.0 as HGDIOBJ);
                SetTextColor(self.0, color);
                DrawTextW(
                    self.0,
                    w.as_ptr(),
                    i32::try_from(w.len()).unwrap_or(0),
                    &raw mut r,
                    format | DT_NOPREFIX,
                );
                SelectObject(self.0, old);
            }
        }

        fn char_width(&self, ch: u16, font: &Font) -> i32 {
            let unit = [ch];
            let mut size = SIZE::default();
            // SAFETY: `self.0` is a valid DC; the font is restored before returning.
            unsafe {
                let old = SelectObject(self.0, font.0 as HGDIOBJ);
                GetTextExtentPoint32W(self.0, unit.as_ptr(), 1, &raw mut size);
                SelectObject(self.0, old);
            }
            size.cx
        }

        fn text_width(&self, s: &str, font: &Font) -> i32 {
            let w: Vec<u16> = s.encode_utf16().collect();
            if w.is_empty() {
                return 0;
            }
            let mut size = SIZE::default();
            // SAFETY: `self.0` is a valid DC; the font is restored before returning.
            unsafe {
                let old = SelectObject(self.0, font.0 as HGDIOBJ);
                GetTextExtentPoint32W(
                    self.0,
                    w.as_ptr(),
                    i32::try_from(w.len()).unwrap_or(0),
                    &raw mut size,
                );
                SelectObject(self.0, old);
            }
            size.cx
        }
    }

    fn paint(hwnd: HWND) {
        // SAFETY: standard double-buffered painting of our own window; the bitmap and DC made
        // here are deleted before returning.
        unsafe {
            let mut ps = PAINTSTRUCT::default();
            let screen = BeginPaint(hwnd, &raw mut ps);
            let mut client = RECT::default();
            GetClientRect(hwnd, &raw mut client);
            if !screen.is_null() && client.right > 0 && client.bottom > 0 {
                let dc = CreateCompatibleDC(screen);
                if !dc.is_null() {
                    let bitmap = CreateCompatibleBitmap(screen, client.right, client.bottom);
                    if !bitmap.is_null() {
                        let old_bitmap = SelectObject(dc, bitmap as HGDIOBJ);
                        let canvas = Canvas::new(dc);
                        draw(&canvas, &client);
                        BitBlt(screen, 0, 0, client.right, client.bottom, dc, 0, 0, SRCCOPY);
                        SelectObject(dc, old_bitmap);
                        DeleteObject(bitmap as HGDIOBJ);
                    }
                    DeleteDC(dc);
                }
            }
            EndPaint(hwnd, &raw const ps);
        }
    }

    /// Draws the prompt as this thread's [`WINDOW`] state says, filling `client`.
    fn draw(canvas: &Canvas, client: &RECT) {
        let (
            t,
            count,
            submittable,
            invalid_hint,
            groups,
            (active_group, group_cursor),
            (pw_plain, pw_cursor),
            hover,
            focus,
            caret,
            dpi,
            revealed,
            alt_held,
        ) = WINDOW.with(|w| {
            let w = w.borrow();
            let t = w.text.clone().unwrap_or(PromptText {
                title: String::new(),
                message: String::new(),
                dark: true,
                recovery_key: false,
                confirm_label: String::new(),
            });
            let groups: [zeroize::Zeroizing<String>; RECOVERY_GROUPS] = if t.recovery_key {
                std::array::from_fn(|i| w.entry.recovery_group(i))
            } else {
                std::array::from_fn(|_| zeroize::Zeroizing::new(String::new()))
            };
            let pw = if !t.recovery_key && w.revealed {
                w.entry.password_snapshot()
            } else {
                (
                    zeroize::Zeroizing::new(String::new()),
                    w.entry.password_cursor_chars(),
                )
            };
            (
                t,
                w.entry.count(),
                w.entry.is_submittable(),
                w.entry.invalid_hint(),
                groups,
                w.entry.active_recovery_group(),
                pw,
                w.hover,
                w.focus,
                w.caret,
                w.dpi,
                w.revealed,
                w.alt_held,
            )
        });
        let p = palette(t.dark);
        let s = |v: i32| v * i32::try_from(dpi).unwrap_or(96) / 96;
        canvas.transparent_bg();
        canvas.fill_rect(client, p.backdrop);

        let l = layout(client, dpi, t.recovery_key);
        canvas.rounded(&l.card, s(16), p.card, p.border);

        let icon_font = Font::new(s(28), FW_NORMAL, "Segoe Fluent Icons");
        let title_font = Font::new(s(22), FW_SEMIBOLD, "Segoe UI Variable Display");
        let body_font = Font::new(s(14), FW_NORMAL, "Segoe UI Variable Text");
        let small_font = Font::new(s(12), FW_NORMAL, "Segoe UI Variable Text");
        let bullet_font = Font::new(s(16), FW_NORMAL, "Segoe UI");
        let mono_font = Font::new(s(14), FW_NORMAL, "Consolas");

        // U+E72E lock for passwords; U+E777 key for recovery keys.
        canvas.text_in(
            if t.recovery_key {
                "\u{E777}"
            } else {
                "\u{E72E}"
            },
            &l.icon,
            &icon_font,
            p.accent,
            DT_SINGLELINE | DT_VCENTER,
        );
        canvas.text_in(
            &t.title,
            &l.title,
            &title_font,
            p.text,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
        canvas.text_in(
            &t.message,
            &l.message,
            &body_font,
            p.secondary,
            DT_WORDBREAK,
        );

        if t.recovery_key {
            for dash in &l.recovery_dashes[..l.recovery_dash_count] {
                canvas.text_in(
                    "-",
                    dash,
                    &body_font,
                    p.secondary,
                    DT_SINGLELINE | DT_VCENTER | DT_CENTER,
                );
            }
            for (i, box_rect) in l.recovery_boxes.iter().enumerate() {
                let is_active = focus == Focus::Field && i == active_group;
                let outline = if is_active { p.accent } else { p.border };
                canvas.rounded(box_rect, s(6), p.field, outline);
                let raw = &groups[i];
                let masked: String = if !revealed {
                    "\u{25CF}".repeat(raw.len())
                } else {
                    String::new()
                };
                let shown: &str = if revealed { raw.as_str() } else { &masked };
                let shown_font = if revealed { &mono_font } else { &bullet_font };
                if !shown.is_empty() {
                    canvas.text_in(
                        shown,
                        box_rect,
                        shown_font,
                        p.text,
                        DT_SINGLELINE | DT_VCENTER | DT_CENTER,
                    );
                }
                if caret && is_active {
                    let center = (box_rect.left + box_rect.right) / 2;
                    let total_w = canvas.text_width(shown, shown_font);
                    let prefix =
                        Zeroizing::new(shown.chars().take(group_cursor).collect::<String>());
                    let prefix_w = canvas.text_width(&prefix, shown_font);
                    let x = if total_w == 0 {
                        center
                    } else {
                        (center - total_w / 2 + prefix_w)
                            .clamp(box_rect.left + s(4), box_rect.right - s(4))
                    };
                    let bar = rect(
                        x,
                        box_rect.top + s(8),
                        s(1).max(1),
                        box_rect.bottom - box_rect.top - s(16),
                    );
                    canvas.fill_rect(&bar, p.text);
                }
            }
            let (hint_text, hint_color) = if invalid_hint {
                (
                    "Only 0\u{2013}9 and A\u{2013}Z (except U) are used in recovery keys.",
                    p.caution,
                )
            } else if revealed {
                (
                    if alt_held {
                        "Press Insert or Alt+H to hide recovery key. Dashes and case don't matter."
                    } else {
                        "Press Insert to hide recovery key. Dashes and case don't matter."
                    },
                    p.tertiary,
                )
            } else {
                (
                    if alt_held {
                        "Press Insert or Alt+S to show recovery key. Dashes and case don't matter."
                    } else {
                        "Press Insert to show recovery key. Dashes and case don't matter."
                    },
                    p.tertiary,
                )
            };
            canvas.text_in(
                hint_text,
                &l.recovery_hint,
                &small_font,
                hint_color,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
            let counter = format!("{count} / {RECOVERY_LEN}");
            let counter_color = if count == RECOVERY_LEN {
                p.good
            } else {
                p.secondary
            };
            canvas.text_in(
                &counter,
                &l.recovery_counter,
                &small_font,
                counter_color,
                DT_SINGLELINE | DT_VCENTER | DT_RIGHT,
            );
        } else {
            let field_outline = if focus == Focus::Field {
                p.accent
            } else {
                p.border
            };
            canvas.rounded(&l.field, s(8), p.field, field_outline);
            let mut inner = l.field;
            inner.left += s(14);
            inner.right -= s(14);
            let inner_w = (inner.right - inner.left - s(4)).max(0);
            if count == 0 {
                canvas.text_in(
                    "Master password",
                    &inner,
                    &body_font,
                    p.tertiary,
                    DT_SINGLELINE | DT_VCENTER | DT_LEFT,
                );
                if caret && focus == Focus::Field {
                    let bar = rect(
                        inner.left + s(1),
                        l.field.top + s(10),
                        s(1).max(1),
                        l.field.bottom - l.field.top - s(20),
                    );
                    canvas.fill_rect(&bar, p.text);
                }
            } else if revealed {
                // Keep the cursor visible inside the field when scrolling long revealed passwords
                // (O(log N) binary searches instead of O(N²) linear measurement per blink).
                let offsets: Vec<usize> = pw_plain
                    .char_indices()
                    .map(|(i, _)| i)
                    .chain(std::iter::once(pw_plain.len()))
                    .collect();
                let char_len = offsets.len() - 1;
                let cur = pw_cursor.min(char_len);
                let cur_byte = offsets[cur];

                // Smallest `start <= cur` whose slice `pw_plain[start..cur]` fits in `inner_w`.
                let mut lo = 0usize;
                let mut hi = cur;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if canvas.text_width(&pw_plain[offsets[mid]..cur_byte], &body_font) <= inner_w {
                        hi = mid;
                    } else {
                        lo = mid + 1;
                    }
                }
                let start = lo;
                let start_byte = offsets[start];

                // Largest `end >= cur` whose slice `pw_plain[start..end]` fits in `inner_w`.
                let mut lo = cur;
                let mut hi = char_len;
                while lo < hi {
                    let mid = lo + (hi - lo).div_ceil(2);
                    if canvas.text_width(&pw_plain[start_byte..offsets[mid]], &body_font) <= inner_w
                    {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                let end = lo;

                canvas.text_in(
                    &pw_plain[start_byte..offsets[end]],
                    &inner,
                    &body_font,
                    p.text,
                    DT_SINGLELINE | DT_VCENTER | DT_LEFT,
                );
                if caret && focus == Focus::Field {
                    let advance = canvas.text_width(&pw_plain[start_byte..cur_byte], &body_font);
                    let x = (inner.left + advance + s(1)).min(inner.right);
                    let bar = rect(
                        x,
                        l.field.top + s(10),
                        s(1).max(1),
                        l.field.bottom - l.field.top - s(20),
                    );
                    canvas.fill_rect(&bar, p.text);
                }
            } else {
                // Long passwords: keep the cursor visible inside the fitted window of bullets.
                let bullet_width = canvas.char_width(0x25CF, &bullet_font);
                let fit = if bullet_width > 0 {
                    usize::try_from(inner_w / bullet_width).unwrap_or(0)
                } else {
                    0
                };
                let cur = pw_cursor.min(count);
                let start = cur.saturating_sub(fit);
                let visible = (count - start).min(fit);
                let bullets: String = "\u{25CF}".repeat(visible);
                canvas.text_in(
                    &bullets,
                    &inner,
                    &bullet_font,
                    p.text,
                    DT_SINGLELINE | DT_VCENTER | DT_LEFT,
                );
                if caret && focus == Focus::Field {
                    let cur_in_view = (cur - start).min(visible);
                    let advance = bullet_width * i32::try_from(cur_in_view).unwrap_or(0);
                    let x = (inner.left + advance + s(1)).min(inner.right);
                    let bar = rect(
                        x,
                        l.field.top + s(10),
                        s(1).max(1),
                        l.field.bottom - l.field.top - s(20),
                    );
                    canvas.fill_rect(&bar, p.text);
                }
            }
            let pw_hint = if revealed {
                if alt_held {
                    "Press Insert or Alt+H to hide password."
                } else {
                    "Press Insert to hide password."
                }
            } else if alt_held {
                "Press Insert or Alt+S to show password."
            } else {
                "Press Insert to show password."
            };
            canvas.text_in(
                pw_hint,
                &l.recovery_hint,
                &small_font,
                p.tertiary,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
        }

        let cancel_fill = if hover == Some(Button::Cancel) {
            p.neutral_hover
        } else {
            p.neutral
        };
        let cancel_outline = if focus == Focus::Cancel {
            p.accent
        } else {
            p.border
        };
        let cancel_label = if alt_held { "Cancel (C)" } else { "Cancel" };
        canvas.rounded(&l.cancel, s(8), cancel_fill, cancel_outline);
        canvas.text_in(
            cancel_label,
            &l.cancel,
            &body_font,
            p.text,
            DT_SINGLELINE | DT_VCENTER | DT_CENTER,
        );
        let (unlock_fill, unlock_outline, unlock_text) = if !submittable {
            (p.neutral, p.border, p.tertiary)
        } else if hover == Some(Button::Unlock) {
            (p.accent_hover, p.accent_hover, p.on_accent)
        } else {
            (p.accent, p.accent, p.on_accent)
        };
        let confirm_base = if t.confirm_label.is_empty() {
            "Unlock"
        } else {
            &t.confirm_label
        };
        let confirm_alt = format!("{confirm_base} ({})", confirm_mnemonic(confirm_base));
        let confirm = if alt_held {
            confirm_alt.as_str()
        } else {
            confirm_base
        };
        if focus == Focus::Confirm && submittable {
            let ring = rect(
                l.unlock.left - s(2),
                l.unlock.top - s(2),
                l.unlock.right - l.unlock.left + s(4),
                l.unlock.bottom - l.unlock.top + s(4),
            );
            canvas.rounded(&ring, s(10), p.card, p.text);
        }
        canvas.rounded(&l.unlock, s(8), unlock_fill, unlock_outline);
        canvas.text_in(
            confirm,
            &l.unlock,
            &body_font,
            unlock_text,
            DT_SINGLELINE | DT_VCENTER | DT_CENTER,
        );
        canvas.text_in(
            "Other programs on your desktop can't see this screen or what you type.",
            &l.note,
            &small_font,
            p.tertiary,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
    }

    fn redraw(hwnd: HWND) {
        // SAFETY: our window.
        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
    }

    unsafe extern "system" fn window_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_PAINT => {
                paint(hwnd);
                0
            }
            WM_ERASEBKGND => 1,
            WM_KEYDOWN => {
                // SAFETY: plain key-state query & timer reset for our window.
                let shift = unsafe { GetKeyState(i32::from(VK_SHIFT)) < 0 };
                let reset_idle = || {
                    // SAFETY: our window and timer.
                    unsafe { SetTimer(hwnd, TIMER_IDLE, IDLE_TIMEOUT_MS, None) };
                };
                match wparam {
                    k if k == usize::from(VK_INSERT) => {
                        WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.revealed = !w.revealed;
                            w.caret = true;
                        });
                        reset_idle();
                        redraw(hwnd);
                        return 0;
                    }
                    k if k == usize::from(VK_TAB) => {
                        WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            let recovery = w.text.as_ref().is_some_and(|t| t.recovery_key);
                            let submittable = w.entry.is_submittable();
                            w.caret = true;
                            if recovery {
                                let (g, _) = w.entry.active_recovery_group();
                                if !shift {
                                    match w.focus {
                                        Focus::Field if g + 1 < RECOVERY_GROUPS => {
                                            w.entry.select_recovery_group(g + 1, true);
                                        }
                                        Focus::Field => w.focus = Focus::Cancel,
                                        Focus::Cancel => {
                                            if submittable {
                                                w.focus = Focus::Confirm;
                                            } else {
                                                w.focus = Focus::Field;
                                                w.entry.select_recovery_group(0, true);
                                            }
                                        }
                                        Focus::Confirm => {
                                            w.focus = Focus::Field;
                                            w.entry.select_recovery_group(0, true);
                                        }
                                    }
                                } else {
                                    match w.focus {
                                        Focus::Field if g > 0 => {
                                            w.entry.select_recovery_group(g - 1, true);
                                        }
                                        Focus::Field => {
                                            w.focus = if submittable {
                                                Focus::Confirm
                                            } else {
                                                Focus::Cancel
                                            };
                                        }
                                        Focus::Cancel => {
                                            w.focus = Focus::Field;
                                            w.entry
                                                .select_recovery_group(RECOVERY_GROUPS - 1, true);
                                        }
                                        Focus::Confirm => w.focus = Focus::Cancel,
                                    }
                                }
                            } else if !shift {
                                w.focus = match w.focus {
                                    Focus::Field => Focus::Cancel,
                                    Focus::Cancel => {
                                        if submittable {
                                            Focus::Confirm
                                        } else {
                                            Focus::Field
                                        }
                                    }
                                    Focus::Confirm => Focus::Field,
                                };
                            } else {
                                w.focus = match w.focus {
                                    Focus::Field => {
                                        if submittable {
                                            Focus::Confirm
                                        } else {
                                            Focus::Cancel
                                        }
                                    }
                                    Focus::Cancel => Focus::Field,
                                    Focus::Confirm => Focus::Cancel,
                                };
                            }
                        });
                        reset_idle();
                        redraw(hwnd);
                        return 0;
                    }
                    k if k == usize::from(VK_LEFT) => {
                        let changed = WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.caret = true;
                            match w.focus {
                                Focus::Field => w.entry.move_left(),
                                Focus::Confirm => {
                                    w.focus = Focus::Cancel;
                                    true
                                }
                                Focus::Cancel => false,
                            }
                        });
                        reset_idle();
                        if changed {
                            redraw(hwnd);
                        }
                        return 0;
                    }
                    k if k == usize::from(VK_RIGHT) => {
                        let changed = WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.caret = true;
                            match w.focus {
                                Focus::Field => w.entry.move_right(),
                                Focus::Cancel if w.entry.is_submittable() => {
                                    w.focus = Focus::Confirm;
                                    true
                                }
                                _ => false,
                            }
                        });
                        reset_idle();
                        if changed {
                            redraw(hwnd);
                        }
                        return 0;
                    }
                    k if k == usize::from(VK_HOME) => {
                        let changed = WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.caret = true;
                            let focus_changed = w.focus != Focus::Field;
                            w.focus = Focus::Field;
                            focus_changed | w.entry.move_home()
                        });
                        reset_idle();
                        if changed {
                            redraw(hwnd);
                        }
                        return 0;
                    }
                    k if k == usize::from(VK_END) => {
                        let changed = WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.caret = true;
                            let focus_changed = w.focus != Focus::Field;
                            w.focus = Focus::Field;
                            focus_changed | w.entry.move_end()
                        });
                        reset_idle();
                        if changed {
                            redraw(hwnd);
                        }
                        return 0;
                    }
                    k if k == usize::from(VK_DELETE) => {
                        let changed = WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.caret = true;
                            if w.focus == Focus::Field {
                                w.entry.delete()
                            } else {
                                false
                            }
                        });
                        reset_idle();
                        if changed {
                            redraw(hwnd);
                        }
                        return 0;
                    }
                    k if k == usize::from(VK_SPACE) || k == usize::from(VK_RETURN) => {
                        let button_action = WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            match w.focus {
                                Focus::Cancel => {
                                    w.suppress_next_char = true;
                                    Some(Outcome::Cancel)
                                }
                                Focus::Confirm if w.entry.is_submittable() => {
                                    w.suppress_next_char = true;
                                    Some(Outcome::Submit)
                                }
                                Focus::Confirm => {
                                    w.suppress_next_char = true;
                                    Some(Outcome::Continue)
                                }
                                Focus::Field => None,
                            }
                        });
                        if let Some(outcome) = button_action {
                            match outcome {
                                Outcome::Continue => {}
                                done => finish(hwnd, done),
                            }
                            return 0;
                        }
                    }
                    _ => {}
                }
                // SAFETY: default handling so TranslateMessage still emits WM_CHAR.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_SYSKEYDOWN => {
                // SAFETY: our window and timer.
                unsafe { SetTimer(hwnd, TIMER_IDLE, IDLE_TIMEOUT_MS, None) };
                if wparam == usize::from(VK_F4) {
                    finish(hwnd, Outcome::Cancel);
                    return 0;
                }
                if wparam == usize::from(VK_MENU) {
                    let changed = WINDOW.with(|w| {
                        let mut w = w.borrow_mut();
                        let prev = w.alt_held;
                        w.alt_held = true;
                        !prev
                    });
                    if changed {
                        redraw(hwnd);
                    }
                    return 0;
                }
                let Some(key) = decode_alt_shortcut(wparam, lparam) else {
                    return 0;
                };
                if key == 'C' {
                    finish(hwnd, Outcome::Cancel);
                    return 0;
                }
                let action = WINDOW.with(|w| {
                    let mut w = w.borrow_mut();
                    let label = w
                        .text
                        .as_ref()
                        .map(|t| t.confirm_label.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Unlock");
                    if key == confirm_mnemonic(label) {
                        return if w.entry.is_submittable() { 1 } else { 0 };
                    }
                    if (key == 'S' && !w.revealed) || (key == 'H' && w.revealed) {
                        w.revealed = !w.revealed;
                        return 2;
                    }
                    0
                });
                match action {
                    1 => finish(hwnd, Outcome::Submit),
                    2 => redraw(hwnd),
                    _ => {}
                }
                0
            }
            WM_SYSCHAR => 0,
            WM_KEYUP | WM_SYSKEYUP => {
                if wparam == usize::from(VK_MENU) {
                    let changed = WINDOW.with(|w| {
                        let mut w = w.borrow_mut();
                        let prev = w.alt_held;
                        w.alt_held = false;
                        prev
                    });
                    if changed {
                        redraw(hwnd);
                    }
                    return 0;
                }
                // SAFETY: default window procedure.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_KILLFOCUS => {
                let changed = WINDOW.with(|w| {
                    let mut w = w.borrow_mut();
                    let prev = w.alt_held;
                    w.alt_held = false;
                    prev
                });
                if changed {
                    redraw(hwnd);
                }
                0
            }
            WM_CHAR => {
                let unit = wparam as u16;
                // Ignore Tab here (already handled in WM_KEYDOWN).
                if unit == 0x09 {
                    return 0;
                }
                let outcome = WINDOW.with(|w| {
                    let mut w = w.borrow_mut();
                    if w.suppress_next_char {
                        w.suppress_next_char = false;
                        return None;
                    }
                    // Escape always cancels regardless of which control is focused.
                    if unit == 0x1B {
                        return Some(Outcome::Cancel);
                    }
                    // Backspace / Ctrl+Backspace should not silently mutate the field while a
                    // button has focus.
                    if w.focus != Focus::Field && (unit == 0x08 || unit == 0x7F) {
                        return None;
                    }
                    // Typing a printable character while a button has focus returns focus to the field.
                    if w.focus != Focus::Field && unit >= 0x20 {
                        w.focus = Focus::Field;
                    }
                    w.caret = true;
                    Some(w.entry.char(unit))
                });
                // Typing keeps the prompt open.
                // SAFETY: our window and timer.
                unsafe { SetTimer(hwnd, TIMER_IDLE, IDLE_TIMEOUT_MS, None) };
                if let Some(outcome) = outcome {
                    match outcome {
                        Outcome::Continue => redraw(hwnd),
                        done => finish(hwnd, done),
                    }
                }
                0
            }
            WM_MOUSEMOVE => {
                let over = hit(hwnd, lparam);
                let changed = WINDOW.with(|w| {
                    let mut w = w.borrow_mut();
                    let changed = w.hover != over;
                    w.hover = over;
                    changed
                });
                if changed {
                    redraw(hwnd);
                }
                0
            }
            WM_LBUTTONUP => {
                // Mouse activity keeps the prompt open.
                // SAFETY: our window and timer.
                unsafe { SetTimer(hwnd, TIMER_IDLE, IDLE_TIMEOUT_MS, None) };
                match hit_target(hwnd, lparam) {
                    Some(HitTarget::Button(Button::Unlock)) => finish(hwnd, Outcome::Submit),
                    Some(HitTarget::Button(Button::Cancel)) => finish(hwnd, Outcome::Cancel),
                    Some(HitTarget::Field) => {
                        WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.focus = Focus::Field;
                            w.caret = true;
                        });
                        redraw(hwnd);
                    }
                    Some(HitTarget::RecoveryGroup(g)) => {
                        WINDOW.with(|w| {
                            let mut w = w.borrow_mut();
                            w.focus = Focus::Field;
                            w.caret = true;
                            w.entry.select_recovery_group(g, true);
                        });
                        redraw(hwnd);
                    }
                    None => {}
                }
                0
            }
            WM_TIMER => {
                #[cfg(test)]
                if wparam == test_hooks::TIMER_AUTOTYPE {
                    test_hooks::autotype(hwnd);
                    return 0;
                }
                if wparam == TIMER_IDLE
                    || switched_away(&WINDOW.with(|w| w.borrow().desktop.clone()))
                {
                    finish(hwnd, Outcome::Cancel);
                } else {
                    WINDOW.with(|w| {
                        let mut w = w.borrow_mut();
                        w.caret = !w.caret;
                    });
                    redraw(hwnd);
                }
                0
            }
            WM_CLOSE => {
                finish(hwnd, Outcome::Cancel);
                0
            }
            WM_DPICHANGED => {
                // The display's scale changed: still the whole screen, laid out for the new DPI.
                let dpi = u32::try_from(wparam & 0xFFFF).unwrap_or(96);
                let dpi = if dpi == 0 { 96 } else { dpi };
                WINDOW.with(|w| w.borrow_mut().dpi = dpi);
                // SAFETY: our window.
                unsafe {
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        0,
                        0,
                        GetSystemMetrics(SM_CXSCREEN),
                        GetSystemMetrics(SM_CYSCREEN),
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    )
                };
                redraw(hwnd);
                0
            }
            WM_DESTROY => {
                // SAFETY: our window and timers, on this thread.
                unsafe {
                    KillTimer(hwnd, TIMER_CARET);
                    KillTimer(hwnd, TIMER_IDLE);
                    PostQuitMessage(0);
                }
                0
            }
            // SAFETY: the default handling for everything else.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    /// Test-only: what the live test needs to see from inside the prompt, and typing into it
    /// without a person (`SendInput`, as a real keyboard would: virtual keys with Shift).
    #[cfg(test)]
    pub(crate) mod test_hooks {
        use std::sync::Mutex;
        use windows_sys::Win32::Foundation::{HWND, RECT};
        use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
            INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, MAPVK_VK_TO_VSC,
            MapVirtualKeyW, SendInput, VK_RETURN, VK_SHIFT, VkKeyScanW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetClientRect, KillTimer, SetTimer};

        pub(crate) const TIMER_AUTOTYPE: usize = 3;
        /// Typed (then Enter) 1.5 s after the prompt shows.
        pub(crate) static AUTOTYPE: Mutex<Option<String>> = Mutex::new(None);
        /// The window's DPI and client size, in pixels.
        pub(crate) static SHOWN: Mutex<Option<(u32, i32, i32)>> = Mutex::new(None);
        /// What `SendInput` reported (events injected, out of how many).
        pub(crate) static TYPED: Mutex<Option<(u32, usize, u32)>> = Mutex::new(None);
        /// When the screen switched to the prompt, and when it started switching back (ms since
        /// 1970).
        pub(crate) static SWITCHED: Mutex<(u128, u128)> = Mutex::new((0, 0));

        pub(crate) fn now_ms() -> u128 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        }

        /// The prompt drawn off screen as a 32-bit BMP file: `typed` characters entered, the
        /// caret shown, the pointer over Unlock.
        pub(crate) fn render(
            dark: bool,
            typed: usize,
            dpi: u32,
            width: i32,
            height: i32,
        ) -> Vec<u8> {
            use super::{Button, PromptText, WINDOW, Window};
            use windows_sys::Win32::Graphics::Gdi::{
                BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection,
                DIB_RGB_COLORS, DeleteDC, DeleteObject, HGDIOBJ, SelectObject,
            };
            WINDOW.with(|w| {
                let mut w = w.borrow_mut();
                *w = Window {
                    text: Some(PromptText {
                        title: "Unlock Personal".into(),
                        message: "Enter the master password for \u{201c}Personal\u{201d}. \
                                  D:\\Vaults\\Personal.pw0vault"
                            .into(),
                        dark,
                        recovery_key: false,
                        confirm_label: String::new(),
                    }),
                    caret: true,
                    hover: Some(Button::Unlock),
                    dpi,
                    ..Window::default()
                };
                for _ in 0..typed {
                    w.entry.char(u16::from(b'x'));
                }
            });
            let header = BITMAPINFOHEADER {
                biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or(0),
                biWidth: width,
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..BITMAPINFOHEADER::default()
            };
            let info = BITMAPINFO {
                bmiHeader: header,
                ..BITMAPINFO::default()
            };
            let len = usize::try_from(width * height * 4).unwrap_or(0);
            let mut pixels = vec![0u8; len];
            // SAFETY: a memory DC with a DIB section of the stated size; the pixels are copied
            // out before both are deleted.
            unsafe {
                let dc = CreateCompatibleDC(std::ptr::null_mut());
                let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
                let dib = CreateDIBSection(
                    dc,
                    &raw const info,
                    DIB_RGB_COLORS,
                    &raw mut bits,
                    std::ptr::null_mut(),
                    0,
                );
                assert!(!dib.is_null() && !bits.is_null(), "no DIB section");
                let old = SelectObject(dc, dib as HGDIOBJ);
                let client = RECT {
                    left: 0,
                    top: 0,
                    right: width,
                    bottom: height,
                };
                let canvas = super::Canvas::new(dc);
                super::draw(&canvas, &client);
                std::ptr::copy_nonoverlapping(bits.cast::<u8>(), pixels.as_mut_ptr(), len);
                SelectObject(dc, old);
                DeleteObject(dib as HGDIOBJ);
                DeleteDC(dc);
            }
            let mut file = Vec::with_capacity(54 + len);
            file.extend_from_slice(b"BM");
            file.extend_from_slice(&u32::try_from(54 + len).unwrap_or(0).to_le_bytes());
            file.extend_from_slice(&0u32.to_le_bytes());
            file.extend_from_slice(&54u32.to_le_bytes());
            file.extend_from_slice(&40u32.to_le_bytes());
            file.extend_from_slice(&width.to_le_bytes());
            file.extend_from_slice(&(-height).to_le_bytes());
            file.extend_from_slice(&1u16.to_le_bytes());
            file.extend_from_slice(&32u16.to_le_bytes());
            file.extend_from_slice(&[0u8; 24]);
            file.extend_from_slice(&pixels);
            file
        }

        pub(super) fn switched(to_prompt: bool) {
            if let Ok(mut s) = SWITCHED.lock() {
                if to_prompt {
                    s.0 = now_ms();
                } else {
                    s.1 = now_ms();
                }
            }
        }

        pub(super) fn shown(hwnd: HWND) {
            let mut client = RECT::default();
            // SAFETY: our window, on this thread.
            let dpi = unsafe {
                GetClientRect(hwnd, &raw mut client);
                GetDpiForWindow(hwnd)
            };
            if let Ok(mut s) = SHOWN.lock() {
                *s = Some((dpi, client.right, client.bottom));
            }
            if AUTOTYPE.lock().is_ok_and(|a| a.is_some()) {
                // SAFETY: our window and timer.
                unsafe { SetTimer(hwnd, TIMER_AUTOTYPE, 1500, None) };
            }
        }

        pub(super) fn autotype(hwnd: HWND) {
            // SAFETY: our window and timer.
            unsafe { KillTimer(hwnd, TIMER_AUTOTYPE) };
            let Some(text) = AUTOTYPE.lock().ok().and_then(|mut a| a.take()) else {
                return;
            };
            let key = |vk: u16, up: bool| INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        // SAFETY: plain call.
                        wScan: unsafe { MapVirtualKeyW(u32::from(vk), MAPVK_VK_TO_VSC) } as u16,
                        dwFlags: if up { KEYEVENTF_KEYUP } else { 0 },
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            let mut inputs = Vec::new();
            for unit in text.encode_utf16() {
                // SAFETY: plain call.
                let scan = unsafe { VkKeyScanW(unit) } as u16;
                let (vk, shift) = (scan & 0xFF, scan & 0x100 != 0);
                if shift {
                    inputs.push(key(VK_SHIFT, false));
                }
                inputs.push(key(vk, false));
                inputs.push(key(vk, true));
                if shift {
                    inputs.push(key(VK_SHIFT, true));
                }
            }
            inputs.push(key(VK_RETURN, false));
            inputs.push(key(VK_RETURN, true));
            let count = u32::try_from(inputs.len()).unwrap_or(0);
            // SAFETY: `inputs` holds `count` initialized INPUTs.
            let sent = unsafe {
                SendInput(
                    count,
                    inputs.as_ptr(),
                    i32::try_from(size_of::<INPUT>()).unwrap_or(0),
                )
            };
            let error = crate::sys::last_error();
            if let Ok(mut t) = TYPED.lock() {
                *t = Some((sent, inputs.len(), error));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, Outcome};

    #[test]
    fn typing_editing_and_keys() {
        let mut e = Entry::default();
        for u in "pä🔑".encode_utf16() {
            assert_eq!(e.char(u), Outcome::Continue);
        }
        assert_eq!(e.count(), 3);
        // Backspace takes the whole emoji (a surrogate pair), then the ä.
        e.char(0x08);
        assert_eq!(e.count(), 2);
        e.char(0x08);
        assert_eq!(e.count(), 1);
        // Control characters other than the keys below are ignored (Ctrl+V: no paste).
        e.char(0x16);
        e.char(0x09);
        assert_eq!(e.count(), 1);
        e.char(u16::from(b'w'));
        assert_eq!(e.char(0x0D), Outcome::Submit);
        assert_eq!(String::from_utf16_lossy(&e.take()), "pw");
        e.char(u16::from(b'x'));
        e.char(0x7F);
        assert_eq!(e.count(), 0);
        assert_eq!(e.char(0x1B), Outcome::Cancel);
    }

    #[test]
    fn input_is_capped() {
        let mut e = Entry::default();
        for _ in 0..super::MAX_UNITS + 10 {
            e.char(u16::from(b'a'));
        }
        assert_eq!(e.count(), super::MAX_UNITS);
    }

    #[test]
    fn recovery_key_entry_normalizes_and_requires_52_chars() {
        let mut e = Entry::new(true);
        // Rejects U and symbols with invalid_hint, ignores dashes/spaces, normalizes O/I/L/case.
        assert_eq!(e.char(u16::from(b'u')), Outcome::Continue);
        assert!(e.invalid_hint());
        assert_eq!(e.count(), 0);
        for b in b"ab-ol i" {
            assert_eq!(e.char(u16::from(*b)), Outcome::Continue);
        }
        assert!(!e.invalid_hint());
        assert_eq!(e.count(), 5);
        assert_eq!(&*e.recovery_group(0), "AB01");
        assert_eq!(&*e.recovery_group(1), "1");
        // Enter before 52 chars does not submit.
        assert!(!e.is_submittable());
        assert_eq!(e.char(0x0D), Outcome::Continue);
        for _ in 5..super::RECOVERY_LEN {
            assert_eq!(e.char(u16::from(b'9')), Outcome::Continue);
        }
        assert_eq!(e.count(), super::RECOVERY_LEN);
        assert!(e.is_submittable());
        // Extra characters beyond 52 are ignored.
        assert_eq!(e.char(u16::from(b'a')), Outcome::Continue);
        assert_eq!(e.count(), super::RECOVERY_LEN);
        assert_eq!(e.char(0x0D), Outcome::Submit);
        let out = String::from_utf16_lossy(&e.take());
        assert_eq!(out.len(), super::RECOVERY_LEN);
        assert!(out.starts_with("AB011999"));
    }

    #[test]
    fn password_and_recovery_cursor_editing() {
        let mut pw = Entry::new(false);
        for u in "ac".encode_utf16() {
            pw.char(u);
        }
        assert!(pw.move_left());
        pw.char(u16::from(b'b'));
        assert!(pw.move_home());
        assert!(pw.delete());
        assert!(pw.move_end());
        pw.char(u16::from(b'!'));
        assert_eq!(String::from_utf16_lossy(&pw.take()), "bc!");

        let mut rk = Entry::new(true);
        for b in b"ABCD12" {
            rk.char(u16::from(*b));
        }
        assert_eq!(rk.active_recovery_group(), (1, 2));
        // Left across group boundary back into group 0.
        assert!(rk.move_left());
        assert!(rk.move_left());
        assert_eq!(rk.active_recovery_group(), (1, 0));
        assert!(rk.move_left());
        assert_eq!(rk.active_recovery_group(), (0, 4));
        // Backspace in group 0 removes 'D', then insert 'Z'.
        rk.char(0x08);
        rk.char(u16::from(b'z'));
        assert_eq!(&*rk.recovery_group(0), "ABCZ");
        // Auto-advanced back to group 1; delete at start of group 1 removes '1'.
        rk.select_recovery_group(1, false);
        assert!(rk.delete());
        assert_eq!(&*rk.recovery_group(1), "2");
        assert!(rk.move_right());
        assert_eq!(rk.active_recovery_group(), (1, 1));
    }

    /// Switches to the prompt's desktop for real (opt-in: `PASSW0RD_DESKTOP_PROMPT_LIVE=1`; dark
    /// unless `PASSW0RD_DESKTOP_PROMPT_LIGHT=1`) while a test keylogger ([`probe`]) runs in another
    /// process, and checks that the keylogger saw none of what was typed. Type `Passw0rd test` and
    /// press Enter, or set `PASSW0RD_DESKTOP_PROMPT_AUTOTYPE=1` to have the test type it (the
    /// screen switches for about two seconds; don't type meanwhile).
    #[cfg(windows)]
    #[test]
    fn live_prompt_survives_keyloggers() {
        use super::imp::test_hooks;
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        use std::time::Duration;
        if std::env::var_os("PASSW0RD_DESKTOP_PROMPT_LIVE").is_none() {
            return;
        }
        let stop = std::env::temp_dir().join(format!(
            "passw0rd-keylogger-probe-{}.stop",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&stop);
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
        let mut child = Command::new(exe)
            .args([
                "desktop_prompt::tests::keylogger_probe",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PASSW0RD_KEYLOGGER_PROBE", &stop)
            .env_remove("PASSW0RD_DESKTOP_PROMPT_LIVE")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("the probe didn't start: {e}"));
        let stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut log = Vec::new();
        loop {
            let line = rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|_| panic!("the probe never got ready: {log:?}"));
            let ready = line == "PROBE ready";
            log.push(line);
            if ready {
                break;
            }
        }

        let expected = "Passw0rd test";
        if std::env::var_os("PASSW0RD_DESKTOP_PROMPT_AUTOTYPE").is_some()
            && let Ok(mut a) = test_hooks::AUTOTYPE.lock()
        {
            *a = Some(expected.into());
        }
        let text = super::PromptText {
            title: "Unlock Passw0rd test".into(),
            message: "Type \u{201c}Passw0rd test\u{201d} and press Enter to pass this test.".into(),
            dark: std::env::var_os("PASSW0RD_DESKTOP_PROMPT_LIGHT").is_none(),
            recovery_key: false,
            confirm_label: String::new(),
        };
        let typed = super::prompt(&text).map(|p| String::from_utf16_lossy(&p));
        std::fs::write(&stop, b"").unwrap_or_else(|e| panic!("{e}"));
        let _ = child.wait();
        log.extend(rx.iter());
        let _ = std::fs::remove_file(&stop);

        let mut out = std::io::stderr().lock();
        for line in &log {
            let _ = writeln!(out, "{line}");
        }
        let shown = test_hooks::SHOWN.lock().ok().and_then(|s| *s);
        let sent = test_hooks::TYPED.lock().ok().and_then(|s| *s);
        let _ = writeln!(
            out,
            "prompt: dpi and client size {shown:?}; SendInput (sent, of, error) {sent:?}"
        );
        // Keys seen while the prompt was on screen. Keys before or after it (typed elsewhere, or
        // Enter's release once the normal desktop is back) don't count.
        let (shown_at, gone_at) = test_hooks::SWITCHED.lock().map(|s| *s).unwrap_or((0, 0));
        let seen: Vec<&String> = log
            .iter()
            .filter(|l| l.starts_with("PROBE key"))
            .filter(|l| {
                l.rsplit_once("at=")
                    .and_then(|(_, t)| t.parse::<u128>().ok())
                    .is_none_or(|t| (shown_at..=gone_at).contains(&t))
            })
            .collect();
        let _ = writeln!(
            out,
            "prompt on screen from {shown_at} to {gone_at} ({} ms)",
            gone_at.saturating_sub(shown_at)
        );
        assert_eq!(typed.as_deref(), Ok(expected));
        assert!(seen.is_empty(), "the keylogger saw keys: {seen:#?}");
    }

    /// Draws the prompt off screen at 100 %, 150 % and 200 %, dark and light. With
    /// `PASSW0RD_DESKTOP_PROMPT_RENDER=<dir>` the images are saved there to look at.
    #[cfg(windows)]
    #[test]
    fn renders_at_every_scale() {
        let dir = std::env::var_os("PASSW0RD_DESKTOP_PROMPT_RENDER");
        for dpi in [96, 144, 192] {
            for dark in [true, false] {
                let (w, h) = (dpi_scaled(640, dpi), dpi_scaled(440, dpi));
                let bmp = super::imp::test_hooks::render(dark, 12, dpi, w, h);
                assert_eq!(bmp.len(), 54 + usize::try_from(w * h * 4).unwrap_or(0));
                // Something was drawn: the card differs from the backdrop at its middle.
                let pixel = |x: i32, y: i32| {
                    let at = 54 + usize::try_from((y * w + x) * 4).unwrap_or(0);
                    bmp[at..at + 3].to_vec()
                };
                assert_ne!(pixel(2, 2), pixel(w / 2, h / 2 - dpi_scaled(100, dpi)));
                if let Some(dir) = &dir {
                    let theme = if dark { "dark" } else { "light" };
                    let path = std::path::Path::new(dir).join(format!("prompt-{dpi}-{theme}.bmp"));
                    std::fs::write(path, &bmp).unwrap_or_else(|e| panic!("{e}"));
                }
            }
        }
    }

    #[cfg(windows)]
    fn dpi_scaled(v: i32, dpi: u32) -> i32 {
        v * i32::try_from(dpi).unwrap_or(96) / 96
    }

    /// The other half of [`live_prompt_survives_keyloggers`], run by it as a separate process.
    #[cfg(windows)]
    #[test]
    fn keylogger_probe() {
        let Some(stop) = std::env::var_os("PASSW0RD_KEYLOGGER_PROBE") else {
            return;
        };
        probe::run(std::path::Path::new(&stop));
    }

    /// A test keylogger doing what keyloggers running as the user do, to measure the prompt
    /// against: on the normal desktop a low-level keyboard hook, a raw-input sink and
    /// `GetAsyncKeyState` polling; and it watches for other desktops, tries to open them and,
    /// where it can, moves a thread there to do the same, plus attach to the input of the threads
    /// it finds there and poll their key state. Prints `PROBE key <how> <desktop> <vk>` for every
    /// key press it sees and `PROBE ...` notes for what worked and what didn't.
    #[cfg(windows)]
    mod probe {
        use std::cell::RefCell;
        use std::collections::HashSet;
        use std::io::Write;
        use std::path::Path;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, TRUE, WPARAM};
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::System::StationsAndDesktops::{
            EnumDesktopWindows, EnumDesktopsW, GetProcessWindowStation, GetUserObjectInformationW,
            HDESK, OpenDesktopW, OpenInputDesktop, SetThreadDesktop, UOI_NAME,
        };
        use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, GetKeyboardState};
        use windows_sys::Win32::UI::Input::{
            GetRawInputData, HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTHEADER, RID_INPUT,
            RIDEV_INPUTSINK, RIM_TYPEKEYBOARD, RegisterRawInputDevices,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CallNextHookEx, CreateWindowExW, DefWindowProcW, DispatchMessageW,
            GetWindowThreadProcessId, KBDLLHOOKSTRUCT, MSG, PM_REMOVE, PeekMessageW,
            RegisterClassExW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx,
            WH_KEYBOARD_LL, WM_INPUT, WM_KEYDOWN, WM_SYSKEYDOWN, WNDCLASSEXW,
        };

        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        static STOP: AtomicBool = AtomicBool::new(false);

        thread_local! {
            static WHERE: RefCell<String> = const { RefCell::new(String::new()) };
        }

        fn say(line: &str) {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "PROBE {line}");
            let _ = out.flush();
        }

        fn key(how: &str, vk: u32) {
            let at = super::super::imp::test_hooks::now_ms();
            WHERE.with(|w| say(&format!("key {how} {} vk={vk:#04x} at={at}", w.borrow())));
        }

        fn error() -> u32 {
            crate::sys::last_error()
        }

        fn wide(s: &str) -> Vec<u16> {
            crate::sys::wide(s)
        }

        pub(super) fn run(stop: &Path) {
            let (ready, wait) = std::sync::mpsc::channel();
            std::thread::spawn(move || watch(None, "Default".into(), Some(ready)));
            let _ = wait.recv_timeout(Duration::from_secs(10));
            std::thread::spawn(join_other_desktops);
            say("ready");
            while !stop.exists() {
                std::thread::sleep(Duration::from_millis(50));
            }
            STOP.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            say("done");
        }

        fn name_of(desktop: HDESK) -> String {
            let mut buf = [0u16; 256];
            let mut needed = 0u32;
            // SAFETY: the buffer and its size in bytes match.
            let ok = unsafe {
                GetUserObjectInformationW(
                    desktop,
                    UOI_NAME,
                    buf.as_mut_ptr().cast(),
                    u32::try_from(size_of_val(&buf)).unwrap_or(0),
                    &raw mut needed,
                )
            };
            let len = buf.iter().position(|&u| u == 0).unwrap_or(0);
            if ok == 0 {
                format!("<name error {}>", error())
            } else {
                String::from_utf16_lossy(&buf[..len])
            }
        }

        unsafe extern "system" fn add_desktop(name: *const u16, list: LPARAM) -> i32 {
            // SAFETY: `list` is the Vec passed below; `name` a NUL-terminated string.
            unsafe {
                let list = &mut *(list as *mut Vec<String>);
                list.push(crate::sys::wide_to_string(name));
            }
            TRUE
        }

        /// Every desktop it can find, and every one it can open gets a thread of its own.
        fn join_other_desktops() {
            let mut tried = HashSet::new();
            let mut input_error = 0;
            while !STOP.load(Ordering::SeqCst) {
                let mut names: Vec<String> = Vec::new();
                // SAFETY: the callback gets `names` for the duration of the call.
                unsafe {
                    EnumDesktopsW(
                        GetProcessWindowStation(),
                        Some(add_desktop),
                        &raw mut names as LPARAM,
                    )
                };
                for name in names {
                    if name.eq_ignore_ascii_case("Default") || !tried.insert(name.clone()) {
                        continue;
                    }
                    let w = wide(&name);
                    // SAFETY: plain call; the handle moves to the thread that uses it.
                    let h = unsafe { OpenDesktopW(w.as_ptr(), 0, 0, MAXIMUM_ALLOWED) };
                    if h.is_null() {
                        say(&format!("can't open desktop {name}: error {}", error()));
                    } else {
                        say(&format!("opened desktop {name}"));
                        let h = h as usize;
                        std::thread::spawn(move || watch(Some(h as HDESK), name, None));
                    }
                }
                // SAFETY: plain call.
                let h = unsafe { OpenInputDesktop(0, 0, MAXIMUM_ALLOWED) };
                if h.is_null() {
                    let e = error();
                    if e != input_error {
                        say(&format!("can't open the input desktop: error {e}"));
                        input_error = e;
                    }
                } else {
                    let name = name_of(h);
                    if !name.eq_ignore_ascii_case("Default") && tried.insert(name.clone()) {
                        say(&format!("opened the input desktop {name}"));
                        let h = h as usize;
                        std::thread::spawn(move || watch(Some(h as HDESK), name, None));
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        unsafe extern "system" fn add_thread(hwnd: HWND, list: LPARAM) -> i32 {
            let mut pid = 0u32;
            // SAFETY: `list` is the HashSet passed below.
            unsafe {
                let tid = GetWindowThreadProcessId(hwnd, &raw mut pid);
                if pid != std::process::id() {
                    (*(list as *mut HashSet<u32>)).insert(tid);
                }
            }
            TRUE
        }

        unsafe extern "system" fn hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
            if code >= 0 && (wparam == WM_KEYDOWN as usize || wparam == WM_SYSKEYDOWN as usize) {
                // SAFETY: a low-level keyboard hook's lparam.
                key("low-level-hook", unsafe {
                    (*(lparam as *const KBDLLHOOKSTRUCT)).vkCode
                });
            }
            // SAFETY: passes the event on.
            unsafe { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
        }

        unsafe extern "system" fn window(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            if msg == WM_INPUT {
                let mut raw = RAWINPUT::default();
                let mut size = u32::try_from(size_of::<RAWINPUT>()).unwrap_or(0);
                // SAFETY: `raw` is a RAWINPUT, big enough for keyboard input.
                let got = unsafe {
                    GetRawInputData(
                        lparam as HRAWINPUT,
                        RID_INPUT,
                        (&raw mut raw).cast(),
                        &raw mut size,
                        u32::try_from(size_of::<RAWINPUTHEADER>()).unwrap_or(0),
                    )
                };
                if got != u32::MAX && raw.header.dwType == RIM_TYPEKEYBOARD {
                    // SAFETY: a keyboard event, so `keyboard` is the union member written.
                    let k = unsafe { raw.data.keyboard };
                    if k.Message == WM_KEYDOWN || k.Message == WM_SYSKEYDOWN {
                        key("raw-input", u32::from(k.VKey));
                    }
                }
            }
            // SAFETY: default handling.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }

        /// Logs keys on `desktop` (moving there first), or on the thread's own desktop.
        #[allow(clippy::needless_pass_by_value)]
        fn watch(
            desktop: Option<HDESK>,
            label: String,
            ready: Option<std::sync::mpsc::Sender<()>>,
        ) {
            WHERE.with(|w| w.borrow_mut().clone_from(&label));
            if let Some(d) = desktop
                // SAFETY: this thread has no windows or hooks yet.
                && unsafe { SetThreadDesktop(d) } == 0
            {
                say(&format!("can't move to {label}: error {}", error()));
                return;
            }
            let class = wide("Passw0rdKeyloggerProbe");
            // SAFETY: a hidden window of this module for raw input; a hook of this module;
            // attaching to other threads' input; all undone when the process ends.
            let (hook, attached) = unsafe {
                let instance = GetModuleHandleW(std::ptr::null());
                let wc = WNDCLASSEXW {
                    cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0),
                    lpfnWndProc: Some(window),
                    hInstance: instance,
                    lpszClassName: class.as_ptr(),
                    ..WNDCLASSEXW::default()
                };
                RegisterClassExW(&raw const wc);
                let hwnd = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    instance,
                    std::ptr::null(),
                );
                if hwnd.is_null() {
                    say(&format!("no window on {label}: error {}", error()));
                } else {
                    let device = RAWINPUTDEVICE {
                        usUsagePage: 1,
                        usUsage: 6,
                        dwFlags: RIDEV_INPUTSINK,
                        hwndTarget: hwnd,
                    };
                    if RegisterRawInputDevices(
                        &raw const device,
                        1,
                        u32::try_from(size_of::<RAWINPUTDEVICE>()).unwrap_or(0),
                    ) == 0
                    {
                        say(&format!("no raw input on {label}: error {}", error()));
                    } else {
                        say(&format!("raw input sink on {label}"));
                    }
                }
                let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook), instance, 0);
                if hook.is_null() {
                    say(&format!("no low-level hook on {label}: error {}", error()));
                } else {
                    say(&format!("low-level hook on {label}"));
                }
                let mut attached = false;
                if let Some(d) = desktop {
                    let mut threads: HashSet<u32> = HashSet::new();
                    if EnumDesktopWindows(d, Some(add_thread), &raw mut threads as LPARAM) == 0 {
                        say(&format!("can't list windows on {label}: error {}", error()));
                    }
                    for t in threads {
                        if AttachThreadInput(GetCurrentThreadId(), t, TRUE) == 0 {
                            say(&format!(
                                "can't attach to thread {t} on {label}: error {}",
                                error()
                            ));
                        } else {
                            say(&format!("attached to thread {t} on {label}"));
                            attached = true;
                        }
                    }
                }
                (hook, attached)
            };
            if let Some(ready) = ready {
                let _ = ready.send(());
            }
            let mut down_async = [false; 256];
            let mut down_state = [false; 256];
            while !STOP.load(Ordering::SeqCst) {
                let mut msg = MSG::default();
                // SAFETY: this thread's message queue.
                while unsafe { PeekMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) }
                    != 0
                {
                    // SAFETY: as above.
                    unsafe {
                        TranslateMessage(&raw const msg);
                        DispatchMessageW(&raw const msg);
                    }
                }
                for vk in 0x08..0xFF_u8 {
                    // SAFETY: plain call.
                    let down = unsafe { GetAsyncKeyState(i32::from(vk)) } as u16 & 0x8000 != 0;
                    if down && !down_async[usize::from(vk)] {
                        key("GetAsyncKeyState", u32::from(vk));
                    }
                    down_async[usize::from(vk)] = down;
                }
                if attached {
                    let mut state = [0u8; 256];
                    // SAFETY: a 256-byte buffer.
                    if unsafe { GetKeyboardState(state.as_mut_ptr()) } != 0 {
                        for vk in 0x08..0xFF_usize {
                            let down = state[vk] & 0x80 != 0;
                            if down && !down_state[vk] {
                                key("GetKeyboardState", u32::try_from(vk).unwrap_or(0));
                            }
                            down_state[vk] = down;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if !hook.is_null() {
                // SAFETY: the hook set above.
                unsafe { UnhookWindowsHookEx(hook) };
            }
        }
    }

    /// Nobody but SYSTEM can open the desktop, for anything (any handle would let a program move
    /// a thread there and read keys), while Passw0rd's own handle from creating it works. Nothing
    /// is shown: the desktop is created, never switched to.
    #[cfg(windows)]
    #[test]
    fn nobody_else_can_open_the_desktop() {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GetLastError};
        use windows_sys::Win32::System::StationsAndDesktops::{
            DESKTOP_CREATEWINDOW, DESKTOP_HOOKCONTROL, DESKTOP_JOURNALRECORD, DESKTOP_READOBJECTS,
            DESKTOP_SWITCHDESKTOP, HDESK, OpenDesktopW, SetThreadDesktop,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow};
        let (desktop, name) = super::imp::create_desktop().unwrap_or_else(|e| panic!("{e}"));
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        for (access, what) in [
            (0x0200_0000, "whatever is allowed"),
            (0, "no rights at all"),
            (0x0002_0000, "reading the DACL"),
            (0x0004_0000, "changing the DACL"),
            (DESKTOP_CREATEWINDOW, "making windows (raw input)"),
            (DESKTOP_READOBJECTS, "listing windows"),
            (DESKTOP_HOOKCONTROL, "hooks"),
            (DESKTOP_JOURNALRECORD, "key polling"),
            (DESKTOP_SWITCHDESKTOP, "switching to it"),
        ] {
            // SAFETY: opens the desktop by name; a handle that opens is closed by its guard.
            let h = unsafe { OpenDesktopW(wide.as_ptr(), 0, 0, access) };
            // SAFETY: plain call.
            let error = unsafe { GetLastError() };
            let opened = (!h.is_null()).then(|| super::imp::Desktop(h));
            assert!(opened.is_none(), "opened for {what}");
            assert_eq!(error, ERROR_ACCESS_DENIED, "{what}");
        }

        let handle = desktop.0 as usize;
        let made_window = std::thread::spawn(move || {
            let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
            // SAFETY: a fresh thread moves to the desktop, makes a window there and destroys it.
            unsafe {
                if SetThreadDesktop(handle as HDESK) == 0 {
                    return false;
                }
                let hwnd = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                );
                !hwnd.is_null() && DestroyWindow(hwnd) != 0
            }
        })
        .join();
        assert!(matches!(made_window, Ok(true)), "our own handle works");
        drop(desktop);
    }

    #[cfg(windows)]
    #[test]
    fn alt_shortcuts_ignore_numpad_and_function_keys_and_avoid_show_hide_collisions() {
        let alt_bit = 1isize << 29;
        // Valid Alt+A..Z.
        assert_eq!(super::imp::decode_alt_shortcut(0x43, alt_bit), Some('C'));
        assert_eq!(super::imp::decode_alt_shortcut(0x56, alt_bit), Some('V'));
        // Missing Alt context bit (e.g., bare F10).
        assert_eq!(super::imp::decode_alt_shortcut(0x43, 0), None);
        // Numpad3 (0x63 == 'c'), Numpad8 (0x68 == 'h'), F6 (0x75 == 'u'), F7 (0x76 == 'v').
        assert_eq!(super::imp::decode_alt_shortcut(0x63, alt_bit), None);
        assert_eq!(super::imp::decode_alt_shortcut(0x68, alt_bit), None);
        assert_eq!(super::imp::decode_alt_shortcut(0x75, alt_bit), None);
        assert_eq!(super::imp::decode_alt_shortcut(0x76, alt_bit), None);
        // confirm_mnemonic never collides with C (Cancel), S (Show), or H (Hide).
        assert_eq!(super::imp::confirm_mnemonic("Save"), 'A');
        assert_eq!(super::imp::confirm_mnemonic("Hide"), 'I');
        assert_eq!(super::imp::confirm_mnemonic("Continue"), 'O');
        assert_eq!(super::imp::confirm_mnemonic("Verify"), 'V');
    }

    #[test]
    fn entry_refuses_lone_high_surrogate_at_max_units() {
        let mut e = Entry::new(false);
        for _ in 0..(super::MAX_UNITS - 1) {
            assert_eq!(e.char(u16::from(b'a')), Outcome::Continue);
        }
        assert_eq!(e.char(0xD83D), Outcome::Continue);
        assert_eq!(e.count(), super::MAX_UNITS - 1);
        let units = e.take();
        assert!(String::from_utf16(&units).is_ok());
    }
}
