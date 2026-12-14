//! YubiKey HMAC-SHA1 challenge-response over the OTP HID interface (feature reports), the
//! protocol of Yubico's ykpers / python-yubico that KeePassXC uses for USB keys.
//!
//! * A request is a 70-byte frame (64-byte payload, slot command, CRC-16, filler) sent as ten
//!   8-byte feature reports (7 data bytes + sequence number | write flag); all-zero parts other
//!   than the first and last are skipped. The key clears the write flag when it took a part.
//! * The answer comes back in feature reports with the "response pending" flag; the low five
//!   bits count the parts and wrap to 0 at the end. A CRC-16 over the answer and its two check
//!   bytes leaves the residual 0xF0B8.
//! * A slot set up to require a touch sets the "waiting for touch" flag until the user touches
//!   the key (up to 15 seconds on the key's side).
//!
//! Challenges shorter than 64 bytes are padded the way KeePassXC pads them (PKCS#7 style), so a
//! key answers Passw0rd and KeePassXC the same.

use zeroize::Zeroizing;

/// Slot commands.
const SLOT_CHAL_HMAC1: u8 = 0x30;
const SLOT_CHAL_HMAC2: u8 = 0x38;
const SLOT_DEVICE_SERIAL: u8 = 0x10;

const SLOT_WRITE_FLAG: u8 = 0x80;
const RESP_PENDING_FLAG: u8 = 0x40;
const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
const DUMMY_REPORT_WRITE: u8 = 0x8F;
const CRC_OK_RESIDUAL: u16 = 0xF0B8;

const CONFIG1_VALID: u8 = 0x01;
const CONFIG2_VALID: u8 = 0x02;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum YubiKeyError {
    #[error("no YubiKey is connected")]
    NotFound,
    #[error("more than one YubiKey is connected; choose one")]
    Ambiguous,
    #[error("the YubiKey's slot {0} is not set up for HMAC-SHA1 challenge-response")]
    NotConfigured(u32),
    #[error("the YubiKey was not touched in time")]
    TouchTimeout,
    #[error("the YubiKey did not answer")]
    Timeout,
    #[error("the YubiKey's answer was damaged")]
    Checksum,
    #[error("the YubiKey could not be used: {0}")]
    Io(String),
}

/// A connected YubiKey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// 0 if the key does not show its serial number.
    pub serial: u32,
    pub name: String,
    /// Configured slots (1, 2). Whether a slot does HMAC-SHA1 shows only when it is used.
    pub slots: Vec<u32>,
}

/// CRC-16 as the YubiKey computes it (ISO 13239, reflected 0x8408, initial 0xFFFF).
#[must_use]
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            let carry = crc & 1;
            crc >>= 1;
            if carry != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// The 70-byte request frame.
fn frame(slot: u8, payload: &[u8]) -> Zeroizing<[u8; 70]> {
    let mut f = Zeroizing::new([0u8; 70]);
    f[..payload.len()].copy_from_slice(payload);
    f[64] = slot;
    let crc = crc16(&f[..64]);
    f[65..67].copy_from_slice(&crc.to_le_bytes());
    f
}

/// The feature reports for a frame: (7 data bytes, sequence | write flag).
fn frame_parts(f: &[u8; 70]) -> Vec<[u8; 8]> {
    let mut parts = Vec::new();
    for (seq, chunk) in f.chunks(7).enumerate() {
        let last = (seq + 1) * 7 >= f.len();
        if seq > 0 && !last && chunk.iter().all(|&b| b == 0) {
            continue;
        }
        let mut r = [0u8; 8];
        r[..7].copy_from_slice(chunk);
        r[7] = (seq as u8) | SLOT_WRITE_FLAG;
        parts.push(r);
    }
    parts
}

/// KeePassXC's padding: up to 64 bytes, each pad byte the number of pad bytes.
fn pad_challenge(challenge: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut c = Zeroizing::new(challenge.to_vec());
    let pad = 64usize.saturating_sub(c.len());
    c.extend(std::iter::repeat_n(pad as u8, pad));
    c
}

fn slot_command(slot: u32) -> Result<u8, YubiKeyError> {
    match slot {
        1 => Ok(SLOT_CHAL_HMAC1),
        2 => Ok(SLOT_CHAL_HMAC2),
        _ => Err(YubiKeyError::Io(format!("there is no slot {slot}"))),
    }
}

#[cfg(windows)]
mod hid {
    use std::ffi::c_void;

    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW,
        CM_Get_Device_Interface_ListW, CR_SUCCESS,
    };
    use windows_sys::Win32::Devices::HumanInterfaceDevice::{
        HIDD_ATTRIBUTES, HIDP_CAPS, HIDP_STATUS_SUCCESS, HidD_FreePreparsedData,
        HidD_GetAttributes, HidD_GetFeature, HidD_GetHidGuid, HidD_GetPreparsedData,
        HidD_SetFeature, HidP_GetCaps,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Threading::Sleep;
    use windows_sys::core::GUID;

    use super::YubiKeyError;

    const YUBICO_VID: u16 = 0x1050;

    /// An open OTP HID interface of a YubiKey.
    pub(super) struct Device(HANDLE);

    impl Drop for Device {
        fn drop(&mut self) {
            // SAFETY: the handle came from CreateFileW and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn interface_paths() -> Vec<Vec<u16>> {
        let mut guid = GUID::from_u128(0);
        // SAFETY: HidD_GetHidGuid writes one GUID.
        unsafe { HidD_GetHidGuid(&mut guid) };
        let mut len = 0u32;
        // SAFETY: valid out pointer and GUID; no device instance filter.
        let r = unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                &guid,
                std::ptr::null(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if r != CR_SUCCESS || len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` holds `len` UTF-16 units, as the size call said.
        let r = unsafe {
            CM_Get_Device_Interface_ListW(
                &guid,
                std::ptr::null(),
                buf.as_mut_ptr(),
                len,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if r != CR_SUCCESS {
            return Vec::new();
        }
        buf.split(|&c| c == 0)
            .filter(|p| !p.is_empty())
            .map(|p| {
                let mut v = p.to_vec();
                v.push(0);
                v
            })
            .collect()
    }

    /// Opens every YubiKey OTP interface (keyboard usage, 8-byte feature reports).
    pub(super) fn open_all() -> Vec<Device> {
        let mut out = Vec::new();
        for path in interface_paths() {
            // SAFETY: `path` is NUL-terminated. Access 0: feature reports need no read/write
            // access, and Windows refuses read access to keyboards.
            let h = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                continue;
            }
            let dev = Device(h);
            let mut attrs = HIDD_ATTRIBUTES {
                Size: size_of::<HIDD_ATTRIBUTES>() as u32,
                VendorID: 0,
                ProductID: 0,
                VersionNumber: 0,
            };
            // SAFETY: valid handle and out structure with its size set.
            if unsafe { HidD_GetAttributes(dev.0, &mut attrs) } == 0 || attrs.VendorID != YUBICO_VID
            {
                continue;
            }
            let mut pp = 0isize;
            // SAFETY: valid handle; the preparsed data is freed below.
            if unsafe { HidD_GetPreparsedData(dev.0, &mut pp) } == 0 {
                continue;
            }
            let mut caps = HIDP_CAPS::default();
            // SAFETY: `pp` is valid preparsed data.
            let status = unsafe { HidP_GetCaps(pp, &mut caps) };
            // SAFETY: frees what HidD_GetPreparsedData allocated.
            unsafe { HidD_FreePreparsedData(pp) };
            if status == HIDP_STATUS_SUCCESS
                && caps.UsagePage == 0x01
                && caps.Usage == 0x06
                && caps.FeatureReportByteLength >= 9
            {
                out.push(dev);
            }
        }
        out
    }

    impl Device {
        pub(super) fn get(&self) -> Result<[u8; 8], YubiKeyError> {
            let mut buf = [0u8; 9];
            // SAFETY: a 9-byte buffer (report id 0 + 8 bytes).
            let ok = unsafe { HidD_GetFeature(self.0, buf.as_mut_ptr().cast::<c_void>(), 9) };
            if ok == 0 {
                return Err(YubiKeyError::Io("reading from the key failed".into()));
            }
            let mut r = [0u8; 8];
            r.copy_from_slice(&buf[1..]);
            Ok(r)
        }

        pub(super) fn set(&self, report: &[u8; 8]) -> Result<(), YubiKeyError> {
            let mut buf = [0u8; 9];
            buf[1..].copy_from_slice(report);
            // SAFETY: a 9-byte buffer (report id 0 + 8 bytes).
            let ok = unsafe { HidD_SetFeature(self.0, buf.as_ptr().cast::<c_void>(), 9) };
            if ok == 0 {
                return Err(YubiKeyError::Io("writing to the key failed".into()));
            }
            Ok(())
        }
    }

    pub(super) fn sleep_ms(ms: u32) {
        // SAFETY: plain sleep.
        unsafe { Sleep(ms) };
    }
}

#[cfg(windows)]
use hid::Device;

#[cfg(windows)]
impl Device {
    /// Waits until `(status & mask) == want`. A touch request extends the wait.
    fn wait(&self, mask: u8, want: u8, timeout_ms: u32) -> Result<[u8; 8], YubiKeyError> {
        let mut waited = 0u32;
        let mut limit = timeout_ms;
        let mut step = 1u32;
        let mut touching = false;
        loop {
            let r = self.get()?;
            if r[7] & mask == want {
                return Ok(r);
            }
            if r[7] & RESP_TIMEOUT_WAIT_FLAG != 0 {
                if !touching {
                    touching = true;
                    limit = waited + 30_000;
                }
            } else if touching {
                // The key gave up waiting for the touch.
                let _ = self.reset();
                return Err(YubiKeyError::TouchTimeout);
            }
            if waited >= limit {
                let _ = self.reset();
                return Err(if touching {
                    YubiKeyError::TouchTimeout
                } else {
                    YubiKeyError::Timeout
                });
            }
            hid::sleep_ms(step);
            waited += step;
            step = (step * 2).min(50);
        }
    }

    fn reset(&self) -> Result<(), YubiKeyError> {
        let mut r = [0u8; 8];
        r[7] = DUMMY_REPORT_WRITE;
        self.set(&r)
    }

    fn write_frame(&self, slot: u8, payload: &[u8]) -> Result<(), YubiKeyError> {
        let f = frame(slot, payload);
        for part in frame_parts(&f) {
            self.wait(SLOT_WRITE_FLAG, 0, 1150)?;
            self.set(&part)?;
        }
        Ok(())
    }

    /// Reads an answer of `len` bytes (+ CRC).
    fn read_answer(&self, len: usize, timeout_ms: u32) -> Result<Zeroizing<Vec<u8>>, YubiKeyError> {
        let first = self.wait(RESP_PENDING_FLAG, RESP_PENDING_FLAG, timeout_ms)?;
        let mut data = Zeroizing::new(first[..7].to_vec());
        loop {
            let r = self.get()?;
            if r[7] & RESP_PENDING_FLAG == 0 {
                let _ = self.reset();
                return Err(YubiKeyError::Io("the answer stopped early".into()));
            }
            if r[7] & 0x1F == 0 {
                break;
            }
            data.extend_from_slice(&r[..7]);
            if data.len() > 70 {
                break;
            }
        }
        self.reset()?;
        if data.len() < len + 2 || crc16(&data[..len + 2]) != CRC_OK_RESIDUAL {
            return Err(YubiKeyError::Checksum);
        }
        data.truncate(len);
        Ok(data)
    }

    fn status(&self) -> Result<[u8; 8], YubiKeyError> {
        self.get()
    }

    fn serial(&self) -> Option<u32> {
        self.write_frame(SLOT_DEVICE_SERIAL, &[]).ok()?;
        let d = self.read_answer(4, 1000).ok()?;
        Some(u32::from_be_bytes([d[0], d[1], d[2], d[3]]))
    }
}

/// The connected YubiKeys with their configured slots.
#[cfg(windows)]
pub fn list() -> Result<Vec<KeyInfo>, YubiKeyError> {
    let mut out = Vec::new();
    for dev in hid::open_all() {
        let Ok(st) = dev.status() else { continue };
        let mut slots = Vec::new();
        if st[5] & CONFIG1_VALID != 0 {
            slots.push(1);
        }
        if st[5] & CONFIG2_VALID != 0 {
            slots.push(2);
        }
        out.push(KeyInfo {
            serial: dev.serial().unwrap_or(0),
            // Status: report id echo, firmware major / minor / build, program sequence, touch level.
            name: format!("YubiKey (firmware {}.{}.{})", st[1], st[2], st[3]),
            slots,
        });
    }
    Ok(out)
}

#[cfg(windows)]
fn find(serial: u32) -> Result<Device, YubiKeyError> {
    let mut devices = hid::open_all();
    if serial == 0 {
        return match devices.len() {
            0 => Err(YubiKeyError::NotFound),
            1 => Ok(devices.remove(0)),
            _ => Err(YubiKeyError::Ambiguous),
        };
    }
    devices
        .into_iter()
        .find(|d| d.serial() == Some(serial))
        .ok_or(YubiKeyError::NotFound)
}

/// HMAC-SHA1 of `challenge` (at most 64 bytes, padded as KeePassXC does) with the secret in
/// `slot` of the YubiKey with `serial` (0: the only one connected). May wait up to 30 seconds
/// for a touch.
#[cfg(windows)]
pub fn hmac_sha1(
    serial: u32,
    slot: u32,
    challenge: &[u8],
) -> Result<Zeroizing<[u8; 20]>, YubiKeyError> {
    if challenge.len() > 64 {
        return Err(YubiKeyError::Io("the challenge is too long".into()));
    }
    let cmd = slot_command(slot)?;
    let dev = find(serial)?;
    let padded = pad_challenge(challenge);
    dev.write_frame(cmd, &padded)?;
    let answer = dev.read_answer(20, 1500).map_err(|e| match e {
        YubiKeyError::Timeout => YubiKeyError::NotConfigured(slot),
        other => other,
    })?;
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(&answer);
    Ok(out)
}

#[cfg(not(windows))]
pub fn list() -> Result<Vec<KeyInfo>, YubiKeyError> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub fn hmac_sha1(
    _serial: u32,
    slot: u32,
    _challenge: &[u8],
) -> Result<Zeroizing<[u8; 20]>, YubiKeyError> {
    slot_command(slot)?;
    Err(YubiKeyError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_of_data_plus_its_checksum_leaves_the_residual() {
        let data = [0x12u8, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x01, 0x02];
        // The key sends the one's complement of the CRC, little-endian.
        let c = !crc16(&data);
        let mut with = data.to_vec();
        with.extend_from_slice(&c.to_le_bytes());
        assert_eq!(crc16(&with), CRC_OK_RESIDUAL);
    }

    #[test]
    fn frame_layout_and_parts() {
        let f = frame(SLOT_CHAL_HMAC2, &[0xAA; 64]);
        assert_eq!(f[64], SLOT_CHAL_HMAC2);
        assert_eq!(u16::from_le_bytes([f[65], f[66]]), crc16(&[0xAA; 64]));
        let parts = frame_parts(&f);
        assert_eq!(parts.len(), 10);
        for (i, p) in parts.iter().enumerate() {
            assert_eq!(p[7], i as u8 | SLOT_WRITE_FLAG);
        }
        // An empty payload sends only the first part and the parts holding the slot / CRC.
        let empty = frame_parts(&frame(SLOT_DEVICE_SERIAL, &[]));
        assert_eq!(empty.first().map(|p| p[7]), Some(SLOT_WRITE_FLAG));
        assert_eq!(empty.last().map(|p| p[7] & 0x1F), Some(9));
        assert!(empty.len() <= 3);
    }

    #[test]
    fn challenges_are_padded_like_keepassxc() {
        let c = pad_challenge(&[1u8; 32]);
        assert_eq!(c.len(), 64);
        assert!(c[32..].iter().all(|&b| b == 32));
        assert_eq!(pad_challenge(&[9u8; 64]).len(), 64);
    }
}
