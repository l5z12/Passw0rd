//! Standard base64 (RFC 4648, with padding) without pulling in another dependency.
//! Decoding is strict: no whitespace, correct padding, canonical trailing bits.

use zeroize::Zeroizing;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_with(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let cap = if pad {
        data.len().div_ceil(3) * 4
    } else {
        (data.len() * 4).div_ceil(3)
    };
    let mut out = String::with_capacity(cap);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let idx = |shift: u32| alphabet[((n >> shift) & 63) as usize] as char;
        out.push(idx(18));
        out.push(idx(12));
        if chunk.len() > 1 {
            out.push(idx(6));
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(idx(0));
        } else if pad {
            out.push('=');
        }
    }
    out
}

#[must_use]
pub fn encode(data: &[u8]) -> String {
    encode_with(data, ALPHABET, true)
}

/// URL-safe alphabet, no padding (RFC 4648 §5), as WebAuthn and HTTP headers use.
#[must_use]
pub fn encode_url_unpadded(data: &[u8]) -> String {
    encode_with(data, URL_ALPHABET, false)
}

fn value_std(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn value_url(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Single-pass decoder directly into a pre-sized `Zeroizing<Vec<u8>>` (no intermediate secret
/// `String` copies or reallocations). Enforces canonical trailing bits and valid padding.
fn decode_bytes(s: &str, url_safe: bool, allow_unpadded: bool) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Some(Zeroizing::new(Vec::new()));
    }
    let val = if url_safe { value_url } else { value_std };
    let pad = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let data = &bytes[..bytes.len() - pad];
    if pad > 0 {
        if !bytes.len().is_multiple_of(4) || data.len() < 2 {
            return None;
        }
    } else if !allow_unpadded && !bytes.len().is_multiple_of(4) {
        return None;
    }
    let rem = data.len() % 4;
    if rem == 1 {
        return None;
    }
    let full = data.len() / 4;
    let out_len = full * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    for q in data[..full * 4].as_chunks::<4>().0 {
        let n = (val(q[0])? << 18) | (val(q[1])? << 12) | (val(q[2])? << 6) | val(q[3])?;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    let tail = &data[full * 4..];
    match tail {
        [] => {}
        [a, b] => {
            let n = (val(*a)? << 18) | (val(*b)? << 12);
            if n & 0xffff != 0 {
                return None;
            }
            out.push((n >> 16) as u8);
        }
        [a, b, c] => {
            let n = (val(*a)? << 18) | (val(*b)? << 12) | (val(*c)? << 6);
            if n & 0xff != 0 {
                return None;
            }
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => unreachable!(),
    }
    Some(out)
}

/// Decodes URL-safe base64, with or without padding.
pub fn decode_url(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    decode_bytes(s, true, true)
}

/// Decodes either URL-safe or standard base64, trimmed and with or without `=` padding.
pub fn decode_lenient(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.trim();
    decode_bytes(s, true, true).or_else(|| decode_bytes(s, false, true))
}

/// Decodes into a zeroizing buffer (decoded data is frequently ciphertext or key material).
pub fn decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    decode_bytes(s, false, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, enc) in cases {
            assert_eq!(encode(plain.as_bytes()), enc);
            assert_eq!(
                decode(enc).map(|v| v.to_vec()),
                Some(plain.as_bytes().to_vec())
            );
        }
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "Zg=", "Zg==Zg==", "Z===", "Zh==", "Zm9v\n", "Zm9v!AAA", "Zm8", "====",
        ] {
            assert!(decode(bad).is_none(), "{bad}");
        }
        for bad in ["====", "Z===", "Zg=", "Zg==Zg==", "A", "Zh"] {
            assert!(decode_url(bad).is_none(), "url {bad}");
            assert!(decode_lenient(bad).is_none(), "lenient {bad}");
        }
        // Lenient accepts unpadded standard (+/) and URL-safe (-_) with surrounding whitespace.
        assert_eq!(
            decode_lenient(" +/8 ").map(|v| v.to_vec()),
            Some(vec![0xfb, 0xff])
        );
        assert_eq!(
            decode_lenient(" -_8 ").map(|v| v.to_vec()),
            Some(vec![0xfb, 0xff])
        );
        assert_eq!(
            decode_lenient("Zg==").map(|v| v.to_vec()),
            Some(b"f".to_vec())
        );
        assert_eq!(
            decode_lenient("Zg").map(|v| v.to_vec()),
            Some(b"f".to_vec())
        );
    }

    proptest::proptest! {
        #[test]
        fn round_trip(data: Vec<u8>) {
            proptest::prop_assert_eq!(decode(&encode(&data)).map(|v| v.to_vec()), Some(data));
        }
    }
}
