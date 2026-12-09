//! KeePass's VariantDictionary (KDF parameters and public custom data in KDBX 4 headers).

use crate::bytes::Reader;
use crate::{Result, corrupt};

const VERSION: u16 = 0x0100;
const CRITICAL_MASK: u16 = 0xFF00;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Variant {
    U32(u32),
    U64(u64),
    Bool(bool),
    I32(i32),
    I64(i64),
    Str(String),
    Bytes(Vec<u8>),
}

/// Entries in file order (written back in the same order).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VarDict(pub Vec<(String, Variant)>);

impl VarDict {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Variant> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn set(&mut self, key: &str, value: Variant) {
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => self.0.push((key.to_owned(), value)),
        }
    }

    #[must_use]
    pub fn u64(&self, key: &str) -> Option<u64> {
        match self.get(key)? {
            Variant::U64(v) => Some(*v),
            Variant::U32(v) => Some(u64::from(*v)),
            _ => None,
        }
    }

    #[must_use]
    pub fn u32(&self, key: &str) -> Option<u32> {
        match self.get(key)? {
            Variant::U32(v) => Some(*v),
            Variant::U64(v) => u32::try_from(*v).ok(),
            _ => None,
        }
    }

    #[must_use]
    pub fn bytes(&self, key: &str) -> Option<&[u8]> {
        match self.get(key)? {
            Variant::Bytes(v) => Some(v),
            _ => None,
        }
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let version = r.u16()?;
        if version & CRITICAL_MASK > VERSION & CRITICAL_MASK {
            return Err(corrupt("variant dictionary version"));
        }
        let mut out = Vec::new();
        loop {
            let kind = r.u8()?;
            if kind == 0 {
                break;
            }
            let klen = usize::try_from(r.i32()?).map_err(|_| corrupt("variant dictionary"))?;
            let key = String::from_utf8(r.take(klen)?.to_vec())
                .map_err(|_| corrupt("variant dictionary key"))?;
            let vlen = usize::try_from(r.i32()?).map_err(|_| corrupt("variant dictionary"))?;
            let v = r.take(vlen)?;
            let fixed = |n: usize| {
                if v.len() == n {
                    Ok(v)
                } else {
                    Err(corrupt("variant dictionary value size"))
                }
            };
            let value = match kind {
                0x04 => Variant::U32(u32::from_le_bytes(fixed(4)?.try_into().unwrap_or_default())),
                0x05 => Variant::U64(u64::from_le_bytes(fixed(8)?.try_into().unwrap_or_default())),
                0x08 => Variant::Bool(fixed(1)?[0] != 0),
                0x0C => Variant::I32(i32::from_le_bytes(fixed(4)?.try_into().unwrap_or_default())),
                0x0D => Variant::I64(i64::from_le_bytes(fixed(8)?.try_into().unwrap_or_default())),
                0x18 => Variant::Str(
                    String::from_utf8(v.to_vec()).map_err(|_| corrupt("variant dictionary"))?,
                ),
                0x42 => Variant::Bytes(v.to_vec()),
                _ => return Err(corrupt("variant dictionary type")),
            };
            out.push((key, value));
        }
        Ok(Self(out))
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = VERSION.to_le_bytes().to_vec();
        for (key, value) in &self.0 {
            let (kind, data): (u8, Vec<u8>) = match value {
                Variant::U32(v) => (0x04, v.to_le_bytes().to_vec()),
                Variant::U64(v) => (0x05, v.to_le_bytes().to_vec()),
                Variant::Bool(v) => (0x08, vec![u8::from(*v)]),
                Variant::I32(v) => (0x0C, v.to_le_bytes().to_vec()),
                Variant::I64(v) => (0x0D, v.to_le_bytes().to_vec()),
                Variant::Str(v) => (0x18, v.as_bytes().to_vec()),
                Variant::Bytes(v) => (0x42, v.clone()),
            };
            out.push(kind);
            out.extend_from_slice(&(key.len() as u32).to_le_bytes());
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&data);
        }
        out.push(0);
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_keeps_order_and_types() {
        let mut d = VarDict::default();
        d.set("$UUID", Variant::Bytes(vec![1, 2, 3]));
        d.set("I", Variant::U64(2));
        d.set("V", Variant::U32(0x13));
        d.set("b", Variant::Bool(true));
        d.set("s", Variant::Str("x".into()));
        d.set("i", Variant::I64(-5));
        let back = VarDict::parse(&d.encode()).unwrap();
        assert_eq!(back, d);
        assert_eq!(back.u64("I"), Some(2));
        assert_eq!(back.u32("V"), Some(0x13));
    }

    #[test]
    fn rejects_truncation_and_newer_major_version() {
        let mut bytes = VarDict(vec![("I".into(), Variant::U64(2))]).encode();
        assert!(VarDict::parse(&bytes[..bytes.len() - 3]).is_err());
        bytes[1] = 0x02;
        assert!(VarDict::parse(&bytes).is_err());
    }
}
