//! Standard base64 (RFC 4648, with padding) without pulling in another dependency.
//! Decoding is strict: no whitespace, correct padding, canonical trailing bits.

use zeroize::Zeroizing;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[must_use]
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let idx = |shift: u32| ALPHABET[((n >> shift) & 63) as usize] as char;
        out.push(idx(18));
        out.push(idx(12));
        out.push(if chunk.len() > 1 { idx(6) } else { '=' });
        out.push(if chunk.len() > 2 { idx(0) } else { '=' });
    }
    out
}

/// URL-safe alphabet, no padding (RFC 4648 §5), as WebAuthn and HTTP headers use.
#[must_use]
pub fn encode_url_unpadded(data: &[u8]) -> String {
    encode(data)
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect()
}

/// Decodes URL-safe base64, with or without padding.
pub fn decode_url(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    if s.contains(['+', '/']) {
        return None;
    }
    let mut std = Zeroizing::new(
        s.trim_end_matches('=')
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                c => c,
            })
            .collect::<String>(),
    );
    while !std.len().is_multiple_of(4) {
        std.push('=');
    }
    decode(&std)
}

/// Decodes either URL-safe or standard base64, trimmed and with or without `=` padding.
pub fn decode_lenient(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.trim();
    decode_url(s).or_else(|| {
        if s.len().is_multiple_of(4) {
            decode(s)
        } else {
            let mut padded = Zeroizing::new(s.trim_end_matches('=').to_owned());
            while !padded.len().is_multiple_of(4) {
                padded.push('=');
            }
            decode(&padded)
        }
    })
}

fn value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes into a zeroizing buffer (decoded data is frequently ciphertext or key material).
pub fn decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() / 4 * 3));
    let quads = bytes.len() / 4;
    for (i, q) in bytes.chunks(4).enumerate() {
        let last = i + 1 == quads;
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (j, &c) in q.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { value(c)? };
            n = (n << 6) | v;
        }
        // Canonical encoding: bits that padding drops must be zero.
        if (pad == 1 && n & 0xff != 0) || (pad == 2 && n & 0xffff != 0) {
            return None;
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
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
            "Zg=", "Zg==Zg==", "Z===", "Zh==", "Zm9v\n", "Zm9v!AAA", "Zm8",
        ] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }

    proptest::proptest! {
        #[test]
        fn round_trip(data: Vec<u8>) {
            proptest::prop_assert_eq!(decode(&encode(&data)).map(|v| v.to_vec()), Some(data));
        }
    }
}
