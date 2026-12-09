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
#[derive(Default)]
pub(crate) struct Entry {
    text: Zeroizing<Vec<u16>>,
}

impl Entry {
    /// One `WM_CHAR` unit: printable ones are added; Backspace removes the last character (both
    /// halves of a surrogate pair), Ctrl+Backspace clears; Enter submits, Escape cancels. Other
    /// control characters (Ctrl+V among them: no paste) are ignored.
    pub(crate) fn char(&mut self, unit: u16) -> Outcome {
        match unit {
            0x0D => return Outcome::Submit,
            0x1B => return Outcome::Cancel,
            0x08 => {
                if let Some(last) = self.text.pop()
                    && (0xDC00..=0xDFFF).contains(&last)
                    && self
                        .text
                        .last()
                        .is_some_and(|u| (0xD800..=0xDBFF).contains(u))
                {
                    self.text.pop();
                }
            }
            0x7F => self.text.clear(),
            u if u >= 0x20 && self.text.len() < MAX_UNITS => self.text.push(u),
            _ => {}
        }
        Outcome::Continue
    }

    /// Characters (code points), for the bullets.
    pub(crate) fn count(&self) -> usize {
        char::decode_utf16(self.text.iter().copied()).count()
    }

    pub(crate) fn take(&mut self) -> Zeroizing<Vec<u16>> {
        std::mem::take(&mut self.text)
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
    use super::{Entry, Outcome, PromptError, PromptText};
    use std::cell::RefCell;
    use windows_sys::Win32::Foundation::{
        GetLastError, HLOCAL, HWND, LPARAM, LRESULT, LocalFree, RECT, SIZE, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, BitBlt, CLEARTYPE_QUALITY, CreateCompatibleBitmap, CreateCompatibleDC,
        CreateFontW, CreatePen, CreateSolidBrush, DEFAULT_CHARSET, DT_CENTER, DT_END_ELLIPSIS,
        DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteDC, DeleteObject,
        DrawTextW, EndPaint, FW_NORMAL, FW_SEMIBOLD, FillRect, GetTextExtentPoint32W, HDC, HFONT,
        HGDIOBJ, InvalidateRect, PAINTSTRUCT, PS_SOLID, RoundRect, SRCCOPY, SelectObject,
        SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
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
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetClientRect, GetMessageW, GetSystemMetrics, IDC_ARROW, KillTimer, LoadCursorW, MSG,
        PostQuitMessage, RegisterClassExW, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, SWP_NOACTIVATE,
        SWP_NOZORDER, SetForegroundWindow, SetTimer, SetWindowDisplayAffinity, SetWindowPos,
        ShowWindow, TranslateMessage, WDA_EXCLUDEFROMCAPTURE, WM_CHAR, WM_CLOSE, WM_DESTROY,
        WM_DPICHANGED, WM_ERASEBKGND, WM_LBUTTONUP, WM_MOUSEMOVE, WM_PAINT, WM_TIMER, WNDCLASSEXW,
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
    /// rights. Nobody else gets anything (see [`Descriptor`]).
    pub(crate) const OWN_ACCESS: u32 = 0x01 | 0x02 | 0x04 | 0x40 | 0x80 | 0x100;
    /// Tests type into the prompt with `SendInput`, which needs `DESKTOP_JOURNALPLAYBACK` on the
    /// thread's desktop handle. Only Passw0rd's own handle gets it, and only in tests.
    #[cfg(test)]
    const TEST_ACCESS: u32 = 0x20;
    #[cfg(not(test))]
    const TEST_ACCESS: u32 = 0;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn failed(what: &str) -> PromptError {
        // SAFETY: plain call.
        PromptError::Failed(format!("{what}, error {}", unsafe { GetLastError() }))
    }

    /// The desktop's security descriptor: SYSTEM full control, nobody else anything. The
    /// `OWNER RIGHTS` entry grants no rights, which takes away the owner's implicit ones (reading
    /// and changing the DACL): any handle at all would let a program move a thread onto the
    /// desktop and read keys there.
    pub(crate) struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Descriptor {
        pub(crate) fn new() -> Result<Self, PromptError> {
            let sddl = wide("D:P(A;;GA;;;SY)(A;;0x0;;;OW)");
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: `sddl` is NUL-terminated; the descriptor is freed in Drop.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &raw mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(failed("security descriptor"));
            }
            Ok(Self(sd))
        }
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }

    /// A desktop handle closed on drop.
    pub(crate) struct Desktop(pub(crate) HDESK);

    impl Drop for Desktop {
        fn drop(&mut self) {
            // SAFETY: opened or created here; no thread of ours still uses it.
            unsafe { CloseDesktop(self.0) };
        }
    }

    /// Creates the prompt's desktop (not shown yet) under a fresh name.
    pub(crate) fn create_desktop() -> Result<(Desktop, String), PromptError> {
        let descriptor = Descriptor::new()?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("Passw0rd-{}-{stamp:x}", std::process::id());
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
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
        Ok((Desktop(desktop), name))
    }

    #[derive(Default)]
    struct Window {
        entry: Entry,
        text: Option<PromptText>,
        /// The name of our desktop.
        desktop: String,
        outcome: Option<Outcome>,
        hover: Option<Button>,
        caret: bool,
        dpi: u32,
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
        let result = show_window(text, name);
        // From here a key still held (Enter, as the prompt closes) shows on the normal desktop.
        #[cfg(test)]
        test_hooks::switched(false);
        // SAFETY: back to the user's desktop first, then the thread leaves ours so it can close.
        unsafe {
            SwitchDesktop(original.0);
            SetThreadDesktop(home);
        }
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
        WINDOW.with(|w| {
            *w.borrow_mut() = Window {
                text: Some(text),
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

    fn layout(client: &RECT, dpi: u32) -> Layout {
        let s = |v: i32| v * i32::try_from(dpi).unwrap_or(96) / 96;
        let (width, height) = (s(480), s(330));
        let left = (client.right - width) / 2;
        let top = (client.bottom - height) / 2;
        let pad = s(32);
        let inner = width - 2 * pad;
        let button = (s(120), s(36));
        Layout {
            card: rect(left, top, width, height),
            icon: rect(left + pad, top + pad, s(32), s(32)),
            title: rect(left + pad + s(44), top + pad, inner - s(44), s(32)),
            message: rect(left + pad, top + pad + s(48), inner, s(48)),
            field: rect(left + pad, top + pad + s(108), inner, s(40)),
            unlock: rect(
                left + width - pad - button.0,
                top + pad + s(172),
                button.0,
                button.1,
            ),
            cancel: rect(
                left + width - pad - 2 * button.0 - s(8),
                top + pad + s(172),
                button.0,
                button.1,
            ),
            note: rect(left + pad, top + height - pad - s(18), inner, s(20)),
        }
    }

    fn inside(r: &RECT, x: i32, y: i32) -> bool {
        x >= r.left && x < r.right && y >= r.top && y < r.bottom
    }

    fn hit(hwnd: HWND, lparam: LPARAM) -> Option<Button> {
        let x = i32::from(lparam as u16 as i16);
        let y = i32::from((lparam >> 16) as u16 as i16);
        let mut client = RECT::default();
        // SAFETY: our window.
        unsafe { GetClientRect(hwnd, &raw mut client) };
        let dpi = WINDOW.with(|w| w.borrow().dpi);
        let l = layout(&client, dpi);
        if inside(&l.unlock, x, y) {
            Some(Button::Unlock)
        } else if inside(&l.cancel, x, y) {
            Some(Button::Cancel)
        } else {
            None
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
            }
        }
    }

    fn font(px: i32, weight: u32, face: &str) -> HFONT {
        let face = wide(face);
        // SAFETY: plain font creation; the caller deletes it.
        unsafe {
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
        }
    }

    /// Fills `r` with a rounded rectangle in `fill`, outlined in `outline`.
    ///
    /// # Safety
    /// `dc` is a valid device context.
    unsafe fn rounded(dc: HDC, r: &RECT, radius: i32, fill: u32, outline: u32) {
        // SAFETY: GDI objects are created, selected, restored and deleted here.
        unsafe {
            let brush = CreateSolidBrush(fill);
            let pen = CreatePen(PS_SOLID, 1, outline);
            let old_brush = SelectObject(dc, brush as HGDIOBJ);
            let old_pen = SelectObject(dc, pen as HGDIOBJ);
            RoundRect(dc, r.left, r.top, r.right, r.bottom, radius, radius);
            SelectObject(dc, old_brush);
            SelectObject(dc, old_pen);
            DeleteObject(brush as HGDIOBJ);
            DeleteObject(pen as HGDIOBJ);
        }
    }

    /// # Safety
    /// `dc` is a valid device context.
    unsafe fn text_in(dc: HDC, s: &str, r: &RECT, font: HFONT, color: u32, format: u32) {
        let w: Vec<u16> = s.encode_utf16().collect();
        let mut r = *r;
        // SAFETY: the font is selected only for the call and restored.
        unsafe {
            let old = SelectObject(dc, font as HGDIOBJ);
            SetTextColor(dc, color);
            DrawTextW(
                dc,
                w.as_ptr(),
                i32::try_from(w.len()).unwrap_or(0),
                &raw mut r,
                format | DT_NOPREFIX,
            );
            SelectObject(dc, old);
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
            let dc = CreateCompatibleDC(screen);
            let bitmap = CreateCompatibleBitmap(screen, client.right, client.bottom);
            let old_bitmap = SelectObject(dc, bitmap as HGDIOBJ);
            draw(dc, &client);
            BitBlt(screen, 0, 0, client.right, client.bottom, dc, 0, 0, SRCCOPY);
            SelectObject(dc, old_bitmap);
            DeleteObject(bitmap as HGDIOBJ);
            DeleteDC(dc);
            EndPaint(hwnd, &raw const ps);
        }
    }

    /// Draws the prompt as this thread's [`WINDOW`] state says, filling `client`.
    ///
    /// # Safety
    /// `dc` is a valid device context covering `client`.
    unsafe fn draw(dc: HDC, client: &RECT) {
        let (title, message, dark, count, hover, caret, dpi) = WINDOW.with(|w| {
            let w = w.borrow();
            let t = w.text.clone().unwrap_or(PromptText {
                title: String::new(),
                message: String::new(),
                dark: true,
            });
            (
                t.title,
                t.message,
                t.dark,
                w.entry.count(),
                w.hover,
                w.caret,
                w.dpi,
            )
        });
        let p = palette(dark);
        let s = |v: i32| v * i32::try_from(dpi).unwrap_or(96) / 96;
        // SAFETY: `dc` is valid (the caller's promise); every GDI object made here is deleted
        // before returning.
        unsafe {
            SetBkMode(dc, TRANSPARENT as i32);

            let backdrop = CreateSolidBrush(p.backdrop);
            FillRect(dc, client, backdrop);
            DeleteObject(backdrop as HGDIOBJ);

            let l = layout(client, dpi);
            rounded(dc, &l.card, s(16), p.card, p.border);

            let icon_font = font(s(28), FW_NORMAL, "Segoe Fluent Icons");
            let title_font = font(s(22), FW_SEMIBOLD, "Segoe UI Variable Display");
            let body_font = font(s(14), FW_NORMAL, "Segoe UI Variable Text");
            let small_font = font(s(12), FW_NORMAL, "Segoe UI Variable Text");
            let bullet_font = font(s(16), FW_NORMAL, "Segoe UI");

            // U+E72E: the lock glyph the app's unlock page shows.
            text_in(
                dc,
                "\u{E72E}",
                &l.icon,
                icon_font,
                p.accent,
                DT_SINGLELINE | DT_VCENTER,
            );
            text_in(
                dc,
                &title,
                &l.title,
                title_font,
                p.text,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
            text_in(
                dc,
                &message,
                &l.message,
                body_font,
                p.secondary,
                DT_WORDBREAK,
            );

            rounded(dc, &l.field, s(8), p.field, p.accent);
            let mut inner = l.field;
            inner.left += s(14);
            inner.right -= s(14);
            // Long passwords: the bullets that fit, the newest at the end; the caret after them.
            let bullet = [0x25CF_u16];
            let mut one = SIZE::default();
            let old = SelectObject(dc, bullet_font as HGDIOBJ);
            GetTextExtentPoint32W(dc, bullet.as_ptr(), 1, &raw mut one);
            SelectObject(dc, old);
            let fit = if one.cx > 0 {
                usize::try_from((inner.right - inner.left - s(4)) / one.cx).unwrap_or(0)
            } else {
                0
            };
            let visible = count.min(fit);
            if count == 0 {
                text_in(
                    dc,
                    "Master password",
                    &inner,
                    body_font,
                    p.tertiary,
                    DT_SINGLELINE | DT_VCENTER | DT_LEFT,
                );
            } else {
                let bullets: String = "\u{25CF}".repeat(visible);
                text_in(
                    dc,
                    &bullets,
                    &inner,
                    bullet_font,
                    p.text,
                    DT_SINGLELINE | DT_VCENTER | DT_LEFT,
                );
            }
            if caret {
                let advance = one.cx * i32::try_from(visible).unwrap_or(0);
                let x = (inner.left + advance + s(1)).min(inner.right);
                let bar = rect(
                    x,
                    l.field.top + s(10),
                    s(1).max(1),
                    l.field.bottom - l.field.top - s(20),
                );
                let brush = CreateSolidBrush(p.text);
                FillRect(dc, &raw const bar, brush);
                DeleteObject(brush as HGDIOBJ);
            }

            let cancel_fill = if hover == Some(Button::Cancel) {
                p.neutral_hover
            } else {
                p.neutral
            };
            rounded(dc, &l.cancel, s(8), cancel_fill, p.border);
            text_in(
                dc,
                "Cancel",
                &l.cancel,
                body_font,
                p.text,
                DT_SINGLELINE | DT_VCENTER | DT_CENTER,
            );
            let unlock_fill = if hover == Some(Button::Unlock) {
                p.accent_hover
            } else {
                p.accent
            };
            rounded(dc, &l.unlock, s(8), unlock_fill, unlock_fill);
            text_in(
                dc,
                "Unlock",
                &l.unlock,
                body_font,
                p.on_accent,
                DT_SINGLELINE | DT_VCENTER | DT_CENTER,
            );
            text_in(
                dc,
                "Other programs on your desktop can't see this screen or what you type.",
                &l.note,
                small_font,
                p.tertiary,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );

            for f in [icon_font, title_font, body_font, small_font, bullet_font] {
                DeleteObject(f as HGDIOBJ);
            }
        }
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
            WM_CHAR => {
                let outcome = WINDOW.with(|w| {
                    let mut w = w.borrow_mut();
                    w.caret = true;
                    w.entry.char(wparam as u16)
                });
                // Typing keeps the prompt open.
                // SAFETY: our window and timer.
                unsafe { SetTimer(hwnd, TIMER_IDLE, IDLE_TIMEOUT_MS, None) };
                match outcome {
                    Outcome::Continue => redraw(hwnd),
                    done => finish(hwnd, done),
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
                match hit(hwnd, lparam) {
                    Some(Button::Unlock) => finish(hwnd, Outcome::Submit),
                    Some(Button::Cancel) => finish(hwnd, Outcome::Cancel),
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
                super::draw(dc, &client);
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
            // SAFETY: plain call.
            let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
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
        use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, TRUE, WPARAM};
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::System::StationsAndDesktops::{
            EnumDesktopWindows, EnumDesktopsW, GetProcessWindowStation, GetUserObjectInformationW,
            HDESK, OpenDesktopW, OpenInputDesktop, SetThreadDesktop, UOI_NAME,
        };
        use windows_sys::Win32::System::Threading::{
            AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId,
        };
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
            // SAFETY: plain call.
            unsafe { GetLastError() }
        }

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain([0]).collect()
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
                let len = (0..).take_while(|&i| *name.add(i) != 0).count();
                list.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                    name, len,
                )));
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
            // SAFETY: `list` is the Vec passed below.
            unsafe {
                let tid = GetWindowThreadProcessId(hwnd, &raw mut pid);
                if pid != GetCurrentProcessId() {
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
}
