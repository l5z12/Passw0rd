//! Printable recovery keys: 256 random bits as 52 Crockford base32 characters in 13 groups of 4
//! (`ABCD-EFGH-...`). Parsing tolerates lowercase, spaces, missing dashes and the usual
//! look-alikes (O→0, I/L→1).

use zeroize::Zeroizing;

use crate::{Result, VaultError};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHARS: usize = 52;

pub fn encode(key: &[u8; 32]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(CHARS + 12));
    let (mut buf, mut bits, mut n) = (0u32, 0u32, 0usize);
    let mut push = |c: u8, out: &mut String| {
        if n > 0 && n % 4 == 0 {
            out.push('-');
        }
        out.push(c as char);
        n += 1;
    };
    for &b in key {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            push(ALPHABET[((buf >> bits) & 31) as usize], &mut out);
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        push(ALPHABET[((buf << (5 - bits)) & 31) as usize], &mut out);
    }
    out
}

pub fn decode(text: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    let (mut buf, mut bits, mut written, mut chars) = (0u32, 0u32, 0usize, 0usize);
    for c in text.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = ALPHABET
            .iter()
            .position(|&a| a as char == c)
            .ok_or_else(|| {
                VaultError::Invalid("the recovery key contains invalid characters".into())
            })?;
        chars += 1;
        buf = (buf << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if written < 32 {
                out[written] = (buf >> bits) as u8;
            }
            written += 1;
            buf &= (1 << bits) - 1;
        }
    }
    if chars != CHARS || written != 32 {
        return Err(VaultError::Invalid(
            "a recovery key has 52 characters (13 groups of 4)".into(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tolerant_parsing() {
        let key: [u8; 32] = std::array::from_fn(|i| (i * 37 + 11) as u8);
        let text = encode(&key);
        assert_eq!(text.len(), 52 + 12);
        assert_eq!(text.split('-').count(), 13);
        assert_eq!(*decode(&text).unwrap_or_else(|_| unreachable!()), key);
        let sloppy = text.to_lowercase().replace('-', " ").replace('0', "o");
        assert_eq!(*decode(&sloppy).unwrap_or_else(|_| unreachable!()), key);
        assert!(decode(&text[..60]).is_err());
        assert!(decode("UUUU").is_err());
    }
}
