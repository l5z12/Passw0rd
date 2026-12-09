//! Reading single files out of a zip archive (1Password `.1pux`, Proton Pass and Dashlane
//! exports): the central directory, stored and deflated entries, with size limits against zip
//! bombs. No encryption, no zip64 (exports are small).

use std::io::Read;

use crate::{Error, Result};

const MAX_ENTRY: u64 = 512 * 1024 * 1024;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// An entry of the central directory.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    method: u16,
    compressed: u64,
    size: u64,
    local_offset: usize,
}

fn bad() -> Error {
    Error::Invalid("the archive is damaged or not a zip file".into())
}

#[must_use]
pub fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
}

/// The entries of an archive.
pub fn entries(data: &[u8]) -> Result<Vec<Entry>> {
    // End of central directory: the last "PK\5\6" within the final 64 KiB + 22 bytes.
    let from = data.len().saturating_sub(65_535 + 22);
    let eocd = (from..data.len().saturating_sub(21))
        .rev()
        .find(|&i| data[i..].starts_with(b"PK\x05\x06"))
        .ok_or_else(bad)?;
    let count = u16_at(data, eocd + 10).ok_or_else(bad)? as usize;
    let mut at = u32_at(data, eocd + 16).ok_or_else(bad)? as usize;
    let mut out = Vec::with_capacity(count.min(10_000));
    for _ in 0..count {
        if !data.get(at..).is_some_and(|d| d.starts_with(b"PK\x01\x02")) {
            return Err(bad());
        }
        let flags = u16_at(data, at + 8).ok_or_else(bad)?;
        let method = u16_at(data, at + 10).ok_or_else(bad)?;
        let compressed = u64::from(u32_at(data, at + 20).ok_or_else(bad)?);
        let size = u64::from(u32_at(data, at + 24).ok_or_else(bad)?);
        let name_len = u16_at(data, at + 28).ok_or_else(bad)? as usize;
        let extra_len = u16_at(data, at + 30).ok_or_else(bad)? as usize;
        let comment_len = u16_at(data, at + 32).ok_or_else(bad)? as usize;
        let local_offset = u32_at(data, at + 42).ok_or_else(bad)? as usize;
        let name_bytes = data.get(at + 46..at + 46 + name_len).ok_or_else(bad)?;
        if flags & 1 != 0 {
            return Err(Error::Unsupported("password-protected zip archives"));
        }
        out.push(Entry {
            name: String::from_utf8_lossy(name_bytes).into_owned(),
            method,
            compressed,
            size,
            local_offset,
        });
        at += 46 + name_len + extra_len + comment_len;
    }
    Ok(out)
}

/// The content of one entry.
pub fn read(data: &[u8], entry: &Entry) -> Result<Vec<u8>> {
    let at = entry.local_offset;
    if !data.get(at..).is_some_and(|d| d.starts_with(b"PK\x03\x04")) {
        return Err(bad());
    }
    let name_len = u16_at(data, at + 26).ok_or_else(bad)? as usize;
    let extra_len = u16_at(data, at + 28).ok_or_else(bad)? as usize;
    let start = at + 30 + name_len + extra_len;
    let len = usize::try_from(entry.compressed).map_err(|_| bad())?;
    let body = data.get(start..start + len).ok_or_else(bad)?;
    if entry.size > MAX_ENTRY {
        return Err(Error::Invalid("a file in the archive is too large".into()));
    }
    match entry.method {
        0 => Ok(body.to_vec()),
        8 => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(body)
                .take(MAX_ENTRY + 1)
                .read_to_end(&mut out)
                .map_err(|_| bad())?;
            if out.len() as u64 > MAX_ENTRY {
                return Err(Error::Invalid("a file in the archive is too large".into()));
            }
            Ok(out)
        }
        _ => Err(Error::Unsupported("this zip compression method")),
    }
}

/// The content of the first entry whose name satisfies `pick`.
pub fn find(data: &[u8], pick: impl Fn(&str) -> bool) -> Result<Option<(String, Vec<u8>)>> {
    for e in entries(data)? {
        if pick(&e.name) {
            return Ok(Some((e.name.clone(), read(data, &e)?)));
        }
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use std::io::Write;

    use super::*;

    /// A minimal archive (deflated entries) for tests.
    pub(crate) fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, content) in files {
            let mut e =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(content).unwrap();
            let body = e.finish().unwrap();
            let offset = out.len() as u32;
            let mut local = b"PK\x03\x04".to_vec();
            local.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            local.extend_from_slice(&0u32.to_le_bytes()); // CRC (not checked)
            local.extend_from_slice(&(body.len() as u32).to_le_bytes());
            local.extend_from_slice(&(content.len() as u32).to_le_bytes());
            local.extend_from_slice(&(name.len() as u16).to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&local);
            out.extend_from_slice(&body);
            let mut c = b"PK\x01\x02".to_vec();
            c.extend_from_slice(&[20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            c.extend_from_slice(&0u32.to_le_bytes());
            c.extend_from_slice(&(body.len() as u32).to_le_bytes());
            c.extend_from_slice(&(content.len() as u32).to_le_bytes());
            c.extend_from_slice(&(name.len() as u16).to_le_bytes());
            c.extend_from_slice(&[0; 12]);
            c.extend_from_slice(&offset.to_le_bytes());
            c.extend_from_slice(name.as_bytes());
            central.extend_from_slice(&c);
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_deflated_entries() {
        let z = build(&[("a.txt", b"hello"), ("dir/export.data", b"{\"x\":1}")]);
        assert!(is_zip(&z));
        let (name, data) = find(&z, |n| n.ends_with("export.data")).unwrap().unwrap();
        assert_eq!(name, "dir/export.data");
        assert_eq!(data, b"{\"x\":1}");
        assert!(entries(b"not a zip").is_err());
    }
}
