//! DLLs that Windows refused to load into this program under the signature policy
//! ([`crate::hardening::MICROSOFT_SIGNED_DLLS`]).
//!
//! Windows records every refusal in its Code Integrity log
//! (`Microsoft-Windows-CodeIntegrity/Operational`): event 3033 names the process and the DLL, and
//! event 3089, linked to it by the activity id, describes the DLL's signature. Passw0rd keeps no
//! log of its own and reads these only when the user asks, so nothing runs while it works. Any
//! interactive user may read that log. Windows overwrites its oldest entries when it is full
//! (1 MB), so older refusals eventually drop out.

/// One DLL that Windows refused to load into this program, summed over the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedDll {
    /// `C:\…` when the volume has a drive letter, otherwise the NT path from the log.
    pub path: String,
    /// The signer named in event 3089; empty when the DLL is unsigned or the event is gone.
    pub publisher: String,
    /// Event 3089 says the DLL carries no signature at all.
    pub unsigned: bool,
    pub count: u32,
    /// The latest refusal, Unix milliseconds.
    pub last_refused_ms: i64,
}

/// Every DLL the log records as refused for this program's executable (any run of it), the most
/// recently refused first.
///
/// # Errors
/// The log can't be read.
pub fn refused_dlls() -> std::io::Result<Vec<RefusedDll>> {
    imp::refused_dlls()
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn refused_dlls() -> std::io::Result<Vec<super::RefusedDll>> {
        Ok(Vec::new())
    }
}

#[cfg(windows)]
mod imp {
    use super::RefusedDll;
    use crate::sys::{last_error as last_os_code, wide, wide_to_string};
    use std::collections::HashMap;
    use std::io;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows_sys::Win32::System::EventLog::{
        EVT_HANDLE, EVT_VARIANT, EvtClose, EvtCreateRenderContext, EvtNext, EvtQuery,
        EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderContextValues,
        EvtRenderEventValues, EvtVarTypeByte, EvtVarTypeFileTime, EvtVarTypeGuid, EvtVarTypeString,
        EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, INFINITE, PROCESS_NAME_NATIVE, QueryFullProcessImageNameW,
    };
    use windows_sys::core::PCWSTR;

    const CHANNEL: &str = "Microsoft-Windows-CodeIntegrity/Operational";
    /// 3033: an image didn't meet the process's signing level. 3089: its signature details.
    const QUERY: &str = "*[System[(EventID=3033 or EventID=3089)]]";
    /// The values rendered from each event, in this order.
    const PATHS: [&str; 7] = [
        "Event/System/EventID",
        "Event/System/TimeCreated/@SystemTime",
        "Event/System/Correlation/@ActivityID",
        "Event/EventData/Data[@Name='FileNameBuffer']",
        "Event/EventData/Data[@Name='ProcessNameBuffer']",
        "Event/EventData/Data[@Name='PublisherName']",
        "Event/EventData/Data[@Name='TotalSignatureCount']",
    ];
    /// FILETIME of 1970-01-01, in milliseconds.
    const UNIX_EPOCH_MS: i64 = 11_644_473_600_000;

    struct Handle(EVT_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: the handle came from wevtapi and is closed exactly once.
                unsafe { EvtClose(self.0) };
            }
        }
    }

    fn last_error() -> io::Error {
        io::Error::last_os_error()
    }

    /// One rendered event.
    #[derive(Default)]
    struct Row {
        id: u64,
        filetime: u64,
        activity: Option<u128>,
        file: Option<String>,
        process: Option<String>,
        publisher: Option<String>,
        signatures: Option<u64>,
    }

    pub(super) fn refused_dlls() -> io::Result<Vec<RefusedDll>> {
        let own = own_image_nt_path()?.to_lowercase();
        let channel = wide(CHANNEL);
        let query = wide(QUERY);
        // SAFETY: both strings are NUL-terminated and outlive the call.
        let results = Handle(unsafe {
            EvtQuery(
                0,
                channel.as_ptr(),
                query.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        });
        if results.0 == 0 {
            return Err(last_error());
        }
        let paths: Vec<Vec<u16>> = PATHS.iter().map(|p| wide(p)).collect();
        let pointers: Vec<PCWSTR> = paths.iter().map(|p| p.as_ptr()).collect();
        // SAFETY: `pointers` holds PATHS.len() NUL-terminated strings that outlive the call.
        let context = Handle(unsafe {
            EvtCreateRenderContext(
                u32::try_from(pointers.len()).unwrap_or(0),
                pointers.as_ptr(),
                EvtRenderContextValues,
            )
        });
        if context.0 == 0 {
            return Err(last_error());
        }

        // (activity, file, filetime) of this program's refusals, newest first.
        let mut refusals: Vec<(Option<u128>, String, u64)> = Vec::new();
        // activity → (publisher, unsigned)
        let mut signers: HashMap<u128, (String, bool)> = HashMap::new();
        let mut buffer: Vec<u64> = vec![0; 256];
        loop {
            let mut batch = [0isize; 64];
            let mut returned = 0u32;
            // SAFETY: `batch` has room for the 64 handles requested.
            let ok = unsafe {
                EvtNext(
                    results.0,
                    64,
                    batch.as_mut_ptr(),
                    INFINITE,
                    0,
                    &raw mut returned,
                )
            };
            if ok == 0 {
                let error = last_os_code();
                if error == ERROR_NO_MORE_ITEMS {
                    break;
                }
                return Err(io::Error::from_raw_os_error(error.cast_signed()));
            }
            let events: Vec<Handle> = batch
                .iter()
                .take(returned as usize)
                .map(|&h| Handle(h))
                .collect();
            for event in &events {
                let row = render(context.0, event.0, &mut buffer)?;
                match row.id {
                    3033 => {
                        let ours = row.process.is_some_and(|p| p.to_lowercase() == own);
                        if let (true, Some(file)) = (ours, row.file) {
                            refusals.push((row.activity, file, row.filetime));
                        }
                    }
                    3089 => {
                        if let Some(activity) = row.activity {
                            let unsigned = row.signatures == Some(0);
                            let publisher = if unsigned {
                                String::new()
                            } else {
                                row.publisher.unwrap_or_default()
                            };
                            signers.entry(activity).or_insert((publisher, unsigned));
                        }
                    }
                    _ => {}
                }
            }
        }

        let drives = drive_devices();
        let mut by_path: HashMap<String, RefusedDll> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        for (activity, file, filetime) in refusals {
            let key = file.to_lowercase();
            let signer = activity.and_then(|a| signers.get(&a));
            let entry = by_path.entry(key.clone()).or_insert_with(|| {
                order.push(key);
                RefusedDll {
                    path: dos_path(&file, &drives),
                    publisher: String::new(),
                    unsigned: false,
                    count: 0,
                    last_refused_ms: unix_ms(filetime),
                }
            });
            entry.count = entry.count.saturating_add(1);
            // Newest first: keep the latest refusal's signature details.
            if let Some((publisher, unsigned)) = signer
                && entry.publisher.is_empty()
                && !entry.unsigned
            {
                entry.publisher.clone_from(publisher);
                entry.unsigned = *unsigned;
            }
        }
        Ok(order
            .into_iter()
            .filter_map(|k| by_path.remove(&k))
            .collect())
    }

    fn render(context: EVT_HANDLE, event: EVT_HANDLE, buffer: &mut Vec<u64>) -> io::Result<Row> {
        let mut used = 0u32;
        let mut count = 0u32;
        loop {
            let size = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
            // SAFETY: `buffer` is `size` bytes, 8-byte aligned as EVT_VARIANT needs.
            let ok = unsafe {
                EvtRender(
                    context,
                    event,
                    EvtRenderEventValues,
                    size,
                    buffer.as_mut_ptr().cast(),
                    &raw mut used,
                    &raw mut count,
                )
            };
            if ok != 0 {
                break;
            }
            let error = last_os_code();
            if error != ERROR_INSUFFICIENT_BUFFER || used as usize <= buffer.len() * 8 {
                return Err(io::Error::from_raw_os_error(error.cast_signed()));
            }
            buffer.resize((used as usize).div_ceil(8), 0);
        }
        const {
            assert!(
                align_of::<u64>() >= align_of::<EVT_VARIANT>(),
                "buffer must meet EVT_VARIANT alignment"
            );
        }
        if count as usize != PATHS.len()
            || (used as usize) < PATHS.len() * size_of::<EVT_VARIANT>()
            || buffer.len() * size_of::<u64>() < PATHS.len() * size_of::<EVT_VARIANT>()
        {
            return Ok(Row::default());
        }
        // SAFETY: EvtRender wrote `count` EVT_VARIANTs at the start of the buffer (alignment and
        // length verified above); the strings and GUIDs they point to lie in the same buffer, which
        // stays untouched while they're read.
        let values = unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().cast::<EVT_VARIANT>(), PATHS.len())
        };
        Ok(Row {
            id: number(&values[0]).unwrap_or(0),
            filetime: filetime(&values[1]).unwrap_or(0),
            activity: guid(&values[2]),
            file: text(&values[3]),
            process: text(&values[4]),
            publisher: text(&values[5]),
            signatures: number(&values[6]),
        })
    }

    fn text(v: &EVT_VARIANT) -> Option<String> {
        if v.Type.cast_signed() != EvtVarTypeString {
            return None;
        }
        // SAFETY: the type says the union holds a NUL-terminated UTF-16 string pointer.
        let p = unsafe { v.Anonymous.StringVal };
        if p.is_null() {
            return None;
        }
        // SAFETY: `p` is non-null and NUL-terminated inside the rendered event buffer.
        Some(unsafe { wide_to_string(p) })
    }

    fn number(v: &EVT_VARIANT) -> Option<u64> {
        let kind = v.Type.cast_signed();
        // SAFETY: each branch reads the union member its type names.
        unsafe {
            if kind == EvtVarTypeByte {
                Some(u64::from(v.Anonymous.ByteVal))
            } else if kind == EvtVarTypeUInt16 {
                Some(u64::from(v.Anonymous.UInt16Val))
            } else if kind == EvtVarTypeUInt32 {
                Some(u64::from(v.Anonymous.UInt32Val))
            } else if kind == EvtVarTypeUInt64 {
                Some(v.Anonymous.UInt64Val)
            } else {
                None
            }
        }
    }

    fn filetime(v: &EVT_VARIANT) -> Option<u64> {
        if v.Type.cast_signed() != EvtVarTypeFileTime {
            return None;
        }
        // SAFETY: the type says the union holds a FILETIME as u64.
        Some(unsafe { v.Anonymous.FileTimeVal })
    }

    fn guid(v: &EVT_VARIANT) -> Option<u128> {
        if v.Type.cast_signed() != EvtVarTypeGuid {
            return None;
        }
        // SAFETY: the type says the union holds a pointer to a GUID.
        let g = unsafe { v.Anonymous.GuidVal.as_ref()? };
        Some(
            (u128::from(g.data1) << 96)
                | (u128::from(g.data2) << 80)
                | (u128::from(g.data3) << 64)
                | u128::from(u64::from_be_bytes(g.data4)),
        )
    }

    fn unix_ms(filetime: u64) -> i64 {
        i64::try_from(filetime / 10_000).unwrap_or(i64::MAX) - UNIX_EPOCH_MS
    }

    /// This program's executable as an NT path (`\Device\HarddiskVolumeN\…`), the form the log uses.
    pub(super) fn own_image_nt_path() -> io::Result<String> {
        let mut buf = vec![0u16; 1024];
        let mut len = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` holds `len` u16s; the pseudo handle needs no closing.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                GetCurrentProcess(),
                PROCESS_NAME_NATIVE,
                buf.as_mut_ptr(),
                &raw mut len,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }

    /// Drive letters with the NT device each one names (`C:` → `\Device\HarddiskVolume3`).
    pub(super) fn drive_devices() -> Vec<(char, String)> {
        let mut drives = Vec::new();
        for letter in 'A'..='Z' {
            let name = wide(&format!("{letter}:"));
            let mut target = [0u16; 512];
            // SAFETY: `name` is NUL-terminated and `target` holds the length passed.
            let n = unsafe {
                QueryDosDeviceW(
                    name.as_ptr(),
                    target.as_mut_ptr(),
                    u32::try_from(target.len()).unwrap_or(0),
                )
            };
            if n == 0 {
                continue;
            }
            // The answer is a list of strings; the first is the current mapping.
            let end = target.iter().position(|&c| c == 0).unwrap_or(0);
            if end > 0 {
                drives.push((letter, String::from_utf16_lossy(&target[..end])));
            }
        }
        drives
    }

    /// `\Device\HarddiskVolume3\Windows\x.dll` → `C:\Windows\x.dll`; unchanged when no drive
    /// letter names that device.
    pub(super) fn dos_path(nt: &str, drives: &[(char, String)]) -> String {
        for (letter, device) in drives {
            let Some(head) = nt.get(..device.len()) else {
                continue;
            };
            if head.eq_ignore_ascii_case(device) && nt[device.len()..].starts_with('\\') {
                return format!("{letter}:{}", &nt[device.len()..]);
            }
        }
        nt.to_owned()
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn own_path_maps_back_to_the_executable() {
        let nt = super::imp::own_image_nt_path().unwrap_or_default();
        assert!(nt.starts_with("\\Device\\"), "{nt}");
        let dos = super::imp::dos_path(&nt, &super::imp::drive_devices());
        let exe = std::env::current_exe().unwrap_or_default();
        assert!(
            dos.eq_ignore_ascii_case(&exe.to_string_lossy()),
            "{dos} vs {}",
            exe.display()
        );
    }

    #[test]
    fn paths_without_a_drive_letter_stay_as_they_are() {
        let drives = vec![('C', "\\Device\\HarddiskVolume3".to_owned())];
        assert_eq!(
            super::imp::dos_path("\\Device\\HarddiskVolume3\\Windows\\a.dll", &drives),
            "C:\\Windows\\a.dll"
        );
        // A longer volume number must not match the shorter device name.
        assert_eq!(
            super::imp::dos_path("\\Device\\HarddiskVolume33\\a.dll", &drives),
            "\\Device\\HarddiskVolume33\\a.dll"
        );
        assert_eq!(
            super::imp::dos_path("\\Device\\Mup\\server\\a.dll", &drives),
            "\\Device\\Mup\\server\\a.dll"
        );
    }

    #[test]
    fn the_log_can_be_read_without_administrator_rights() {
        assert!(super::refused_dlls().is_ok(), "{:?}", super::refused_dlls());
    }
}
