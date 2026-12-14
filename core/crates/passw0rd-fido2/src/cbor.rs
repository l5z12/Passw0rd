//! A small CBOR (RFC 8949) encoder and decoder for CTAP2 and WebAuthn structures: integers, byte
//! and text strings, arrays, maps, booleans and null.
//!
//! The decoder reads untrusted input. It rejects indefinite lengths, tags, floats, trailing bytes
//! and nesting deeper than [`MAX_DEPTH`], and never allocates more than the input could hold.

use std::collections::HashSet;

use crate::{Error, Result};

/// Deepest nesting the decoder accepts (CTAP messages need about four levels).
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries in encoding order (callers write canonical CTAP order themselves).
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    #[must_use]
    pub fn text(s: &str) -> Self {
        Self::Text(s.to_owned())
    }

    /// The value under `key` in a map.
    #[must_use]
    pub fn get(&self, key: &Value) -> Option<&Value> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    #[must_use]
    pub fn get_int(&self, key: i128) -> Option<&Value> {
        self.get(&Value::Int(key))
    }

    #[must_use]
    pub fn get_text(&self, key: &str) -> Option<&Value> {
        self.get(&Value::text(key))
    }

    #[must_use]
    pub fn as_int(&self) -> Option<i128> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(v) => Some(v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(v) => Some(v),
            _ => None,
        }
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        // Fits in the initial byte.
        out.push(m | n as u8);
    } else if let Ok(b) = u8::try_from(n) {
        out.extend([m | 24, b]);
    } else if let Ok(v) = u16::try_from(n) {
        out.push(m | 25);
        out.extend(v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(n) {
        out.push(m | 26);
        out.extend(v.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend(n.to_be_bytes());
    }
}

fn encode_into(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Int(i) => {
            if *i >= 0 {
                head(out, 0, u64::try_from(*i).unwrap_or(u64::MAX));
            } else {
                let neg = (-1i128)
                    .checked_sub(*i)
                    .and_then(|v| u64::try_from(v).ok())
                    .unwrap_or(u64::MAX);
                head(out, 1, neg);
            }
        }
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            for item in items {
                encode_into(out, item);
            }
        }
        Value::Map(entries) => {
            head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                encode_into(out, k);
                encode_into(out, v);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Null => out.push(0xf6),
    }
}

/// Encodes `v` (maps keep their entry order).
#[must_use]
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, v);
    out
}

/// Decodes exactly one value that spans all of `input`.
pub fn decode(input: &[u8]) -> Result<Value> {
    let mut r = Reader {
        data: input,
        pos: 0,
    };
    let v = r.value(0)?;
    if r.pos != input.len() {
        return Err(Error::Malformed("trailing bytes after CBOR value"));
    }
    Ok(v)
}

/// Decodes a top-level CBOR map, decoding only entries whose integer key is in `keep_keys` and
/// skipping all other well-formed CBOR values (including tags, floats, and simple values inside
/// ignored extensions or future CTAP2 keys) within [`MAX_DEPTH`].
pub(crate) fn decode_filtered_map(input: &[u8], keep_keys: &[i128]) -> Result<Value> {
    let mut r = Reader {
        data: input,
        pos: 0,
    };
    let (major, _, arg) = r.head()?;
    if major != 5 {
        return Err(Error::Malformed("CTAP2 request must be a CBOR map"));
    }
    let n = r.len(arg, 2)?;
    let mut seen_keys = HashSet::with_capacity(n);
    let mut kept = Vec::new();
    for _ in 0..n {
        let k = r.value(1)?;
        let keep = k.as_int().is_some_and(|i| keep_keys.contains(&i));
        if !seen_keys.insert(k.clone()) {
            return Err(Error::Malformed("duplicate CBOR map key"));
        }
        if keep {
            let v = r.value(1)?;
            kept.push((k, v));
        } else {
            r.skip_value(1)?;
        }
    }
    if r.pos != input.len() {
        return Err(Error::Malformed("trailing bytes after CBOR value"));
    }
    Ok(Value::Map(kept))
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if n > self.remaining() {
            return Err(Error::Malformed("CBOR value runs past the end"));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn head(&mut self) -> Result<(u8, u8, u64)> {
        let b = self.take(1)?[0];
        let (major, info) = (b >> 5, b & 0x1f);
        let arg = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => {
                let s = self.take(2)?;
                u64::from(u16::from_be_bytes([s[0], s[1]]))
            }
            26 => {
                let s = self.take(4)?;
                u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
            }
            27 => {
                let s = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(s);
                u64::from_be_bytes(a)
            }
            _ => return Err(Error::Malformed("unsupported CBOR length encoding")),
        };
        Ok((major, info, arg))
    }

    fn len(&self, arg: u64, min_item: usize) -> Result<usize> {
        let n = usize::try_from(arg).map_err(|_| Error::Malformed("CBOR length too large"))?;
        // Every item takes at least `min_item` bytes, so a longer count cannot be real.
        if n.saturating_mul(min_item) > self.remaining() {
            return Err(Error::Malformed("CBOR length runs past the end"));
        }
        Ok(n)
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(Error::Malformed("CBOR nested too deeply"));
        }
        let (major, info, arg) = self.head()?;
        Ok(match major {
            0 => Value::Int(i128::from(arg)),
            1 => Value::Int(-1 - i128::from(arg)),
            2 => {
                let n = self.len(arg, 1)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.len(arg, 1)?;
                let s = std::str::from_utf8(self.take(n)?)
                    .map_err(|_| Error::Malformed("CBOR text is not UTF-8"))?;
                Value::Text(s.to_owned())
            }
            4 => {
                let n = self.len(arg, 1)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let n = self.len(arg, 2)?;
                let mut seen = HashSet::with_capacity(n);
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    let v = self.value(depth + 1)?;
                    if !seen.insert(k.clone()) {
                        return Err(Error::Malformed("duplicate CBOR map key"));
                    }
                    entries.push((k, v));
                }
                Value::Map(entries)
            }
            7 => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 | 23 => Value::Null,
                _ => return Err(Error::Malformed("unsupported CBOR simple value")),
            },
            _ => return Err(Error::Malformed("unsupported CBOR type")),
        })
    }

    /// Skips any well-formed definite-length CBOR item (including tags, floats, and simple values)
    /// without allocating, while still enforcing [`MAX_DEPTH`] and length bounds.
    fn skip_value(&mut self, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Malformed("CBOR nested too deeply"));
        }
        let (major, info, arg) = self.head()?;
        match major {
            0 | 1 => Ok(()),
            2 => {
                let n = self.len(arg, 1)?;
                let _ = self.take(n)?;
                Ok(())
            }
            3 => {
                let n = self.len(arg, 1)?;
                std::str::from_utf8(self.take(n)?)
                    .map_err(|_| Error::Malformed("CBOR text is not UTF-8"))?;
                Ok(())
            }
            4 => {
                let n = self.len(arg, 1)?;
                for _ in 0..n {
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                let n = self.len(arg, 2)?;
                for _ in 0..n {
                    self.skip_value(depth + 1)?;
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            6 => self.skip_value(depth + 1),
            7 if info <= 27 => Ok(()),
            _ => Err(Error::Malformed("unsupported CBOR type")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn known_encodings() {
        // RFC 8949 appendix A.
        assert_eq!(encode(&Value::Int(0)), [0x00]);
        assert_eq!(encode(&Value::Int(23)), [0x17]);
        assert_eq!(encode(&Value::Int(24)), [0x18, 0x18]);
        assert_eq!(encode(&Value::Int(1000)), [0x19, 0x03, 0xe8]);
        assert_eq!(encode(&Value::Int(-1)), [0x20]);
        assert_eq!(encode(&Value::Int(-7)), [0x26]);
        assert_eq!(encode(&Value::Int(-1000)), [0x39, 0x03, 0xe7]);
        assert_eq!(encode(&Value::text("a")), [0x61, 0x61]);
        assert_eq!(encode(&Value::Bytes(vec![1, 2])), [0x42, 1, 2]);
        assert_eq!(
            encode(&Value::Map(vec![(Value::Int(1), Value::Bool(true))])),
            [0xa1, 0x01, 0xf5]
        );
        assert_eq!(
            decode(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]).unwrap(),
            Value::Int(1 << 32)
        );
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            &[][..],
            &[0x5f, 0x41, 0x00, 0xff], // indefinite byte string
            &[0xc0, 0x00],             // tag
            &[0xf9, 0x00, 0x00],       // half float
            &[0x42, 0x01],             // short byte string
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge array
            &[0xa2, 0x01, 0x01, 0x01, 0x02], // duplicate key
            &[0x01, 0x02],             // trailing byte
            &[0x62, 0xff, 0xfe],       // invalid UTF-8
        ] {
            assert!(decode(bad).is_err(), "{bad:x?}");
        }
        let deep = [vec![0x81; MAX_DEPTH + 2], vec![0x00]].concat();
        assert!(decode(&deep).is_err());
    }

    fn values() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            any::<i64>().prop_map(|i| Value::Int(i.into())),
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
            ".{0,20}".prop_map(Value::Text),
            any::<bool>().prop_map(Value::Bool),
            Just(Value::Null),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::btree_map(any::<i32>(), inner, 0..6).prop_map(|m| {
                    Value::Map(
                        m.into_iter()
                            .map(|(k, v)| (Value::Int(k.into()), v))
                            .collect(),
                    )
                }),
            ]
        })
    }

    proptest! {
        #[test]
        fn round_trips(v in values()) {
            prop_assert_eq!(decode(&encode(&v)).unwrap(), v);
        }

        #[test]
        fn never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = decode(&bytes);
        }
    }
}
