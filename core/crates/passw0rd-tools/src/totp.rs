//! TOTP (RFC 6238) / HOTP (RFC 4226), including Steam Guard codes.
//!
//! Accepted secrets: `otpauth://totp/...?secret=...&algorithm=&digits=&period=`, `steam://SECRET`,
//! or a bare base32 secret (spaces and lowercase tolerated).

use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use crate::{Result, ToolError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Numeric code of `digits` digits.
    Standard { digits: u32 },
    /// Steam Guard: 5 characters from Steam's alphabet.
    Steam,
}

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub kind: Kind,
    pub period: u32,
}

impl std::fmt::Debug for Totp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Totp")
            .field("algorithm", &self.algorithm)
            .field("kind", &self.kind)
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

impl Totp {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if let Some(rest) = strip_prefix_ci(input, "steam://") {
            return Ok(Self {
                secret: base32_decode(rest)?,
                algorithm: Algorithm::Sha1,
                kind: Kind::Steam,
                period: 30,
            });
        }
        if let Some(rest) = strip_prefix_ci(input, "otpauth://") {
            return Self::parse_uri(rest);
        }
        Ok(Self {
            secret: base32_decode(input)?,
            algorithm: Algorithm::Sha1,
            kind: Kind::Standard { digits: 6 },
            period: 30,
        })
    }

    fn parse_uri(rest: &str) -> Result<Self> {
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        if !path.to_ascii_lowercase().starts_with("totp/") && !path.eq_ignore_ascii_case("totp") {
            return Err(ToolError::Totp("only otpauth://totp is supported"));
        }
        let mut secret = None;
        let mut algorithm = Algorithm::Sha1;
        let mut digits = 6u32;
        let mut period = 30u32;
        let mut steam = false;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = percent_decode(v)?;
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(base32_decode(&v)?),
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(ToolError::Totp("unknown algorithm")),
                    }
                }
                "digits" => {
                    digits = v.parse().map_err(|_| ToolError::Totp("digits"))?;
                    if !(6..=10).contains(&digits) {
                        return Err(ToolError::Totp("digits must be 6-10"));
                    }
                }
                "period" => {
                    period = v.parse().map_err(|_| ToolError::Totp("period"))?;
                    if !(1..=3600).contains(&period) {
                        return Err(ToolError::Totp("period must be 1-3600"));
                    }
                }
                "encoder" => steam = v.eq_ignore_ascii_case("steam"),
                _ => {}
            }
        }
        Ok(Self {
            secret: secret.ok_or(ToolError::Totp("missing secret"))?,
            algorithm,
            kind: if steam {
                Kind::Steam
            } else {
                Kind::Standard { digits }
            },
            period,
        })
    }

    /// The code valid at `unix_seconds`, and the seconds it remains valid.
    pub fn code_at(&self, unix_seconds: u64) -> Result<(Zeroizing<String>, u32)> {
        let counter = unix_seconds / u64::from(self.period);
        let remaining = self.period - (unix_seconds % u64::from(self.period)) as u32;
        Ok((self.hotp(counter)?, remaining))
    }

    pub fn hotp(&self, counter: u64) -> Result<Zeroizing<String>> {
        let alg = match self.algorithm {
            Algorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Algorithm::Sha256 => hmac::HMAC_SHA256,
            Algorithm::Sha512 => hmac::HMAC_SHA512,
        };
        let tag = hmac::sign(&hmac::Key::new(alg, &self.secret), &counter.to_be_bytes());
        let mac = tag.as_ref();
        let offset = (mac[mac.len() - 1] & 0x0f) as usize;
        let mut bin = (u32::from(mac[offset] & 0x7f) << 24)
            | (u32::from(mac[offset + 1]) << 16)
            | (u32::from(mac[offset + 2]) << 8)
            | u32::from(mac[offset + 3]);
        Ok(Zeroizing::new(match self.kind {
            Kind::Standard { digits } => {
                let modulus = 10u64.pow(digits);
                format!(
                    "{:0width$}",
                    u64::from(bin) % modulus,
                    width = digits as usize
                )
            }
            Kind::Steam => {
                let mut s = String::with_capacity(5);
                for _ in 0..5 {
                    let n = STEAM_ALPHABET.len() as u32;
                    s.push(STEAM_ALPHABET[(bin % n) as usize] as char);
                    bin /= n;
                }
                s
            }
        }))
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(ToolError::Totp("bad escape"));
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| ToolError::Totp("bad escape"))?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| ToolError::Totp("bad escape"))?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ToolError::Totp("bad escape"))
}

/// RFC 4648 base32, case-insensitive, spaces/dashes ignored, padding optional.
pub fn base32_decode(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8));
    let mut buffer = 0u64;
    let mut bits = 0u32;
    let mut any = false;
    for c in s.chars() {
        let v = match c.to_ascii_uppercase() {
            ' ' | '-' | '=' => continue,
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return Err(ToolError::Totp("secret is not base32")),
        };
        any = true;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if !any || out.is_empty() {
        return Err(ToolError::Totp("empty secret"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base32(data: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let (mut buf, mut bits) = (0u64, 0u32);
        for &b in data {
            buf = (buf << 8) | u64::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(A[((buf >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    fn code(t: &Totp, time: u64) -> String {
        t.code_at(time)
            .map(|(c, _)| c.to_string())
            .unwrap_or_default()
    }

    /// RFC 4226 Appendix D.
    #[test]
    fn rfc4226_hotp() {
        let t = Totp::parse(&base32(b"12345678901234567890")).unwrap_or_else(|_| unreachable!());
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (i, e) in expected.iter().enumerate() {
            assert_eq!(
                t.hotp(i as u64).map(|c| c.to_string()).unwrap_or_default(),
                *e
            );
        }
    }

    /// RFC 6238 Appendix B (8 digits; per-algorithm seeds).
    #[test]
    fn rfc6238_totp() {
        let seeds = [
            ("SHA1", &b"12345678901234567890"[..]),
            ("SHA256", &b"12345678901234567890123456789012"[..]),
            (
                "SHA512",
                &b"1234567890123456789012345678901234567890123456789012345678901234"[..],
            ),
        ];
        let cases: [(u64, [&str; 3]); 6] = [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ];
        for (i, (alg, seed)) in seeds.iter().enumerate() {
            let uri = format!(
                "otpauth://totp/Example:alice?secret={}&algorithm={alg}&digits=8&period=30",
                base32(seed)
            );
            let t = Totp::parse(&uri).unwrap_or_else(|_| unreachable!());
            for (time, codes) in &cases {
                assert_eq!(code(&t, *time), codes[i], "{alg} @ {time}");
            }
        }
    }

    #[test]
    fn steam_and_parsing() {
        let t = Totp::parse("steam://JBSWY3DPEHPK3PXP").unwrap_or_else(|_| unreachable!());
        let c = code(&t, 1_700_000_000);
        assert_eq!(c.len(), 5);
        assert!(c.bytes().all(|b| STEAM_ALPHABET.contains(&b)));

        let bare = Totp::parse("jbsw y3dp ehpk 3pxp").unwrap_or_else(|_| unreachable!());
        assert_eq!(bare.kind, Kind::Standard { digits: 6 });
        let (_, remaining) = bare.code_at(61).unwrap_or_else(|_| unreachable!());
        assert_eq!(remaining, 29);

        assert!(Totp::parse("otpauth://hotp/x?secret=JBSWY3DP").is_err());
        assert!(Totp::parse("otpauth://totp/x?digits=6").is_err());
        assert!(Totp::parse("not base32 !").is_err());
        assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DP&digits=12").is_err());
    }
}
