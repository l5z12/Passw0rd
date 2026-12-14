//! PEM RSA keys (`-----BEGIN RSA PRIVATE KEY-----`, PKCS#1), as older `ssh-keygen` and OpenSSL
//! write them and KeeAgent / KeePassXC read them, including the legacy PEM encryption
//! (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: AES-128-CBC,<iv>`; the key from OpenSSL's
//! `EVP_BytesToKey` with MD5). DES-encrypted ones are refused.

use std::collections::HashMap;

use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use ssh_key::private::{KeypairData, RsaKeypair, RsaPrivateKey};
use ssh_key::public::RsaPublicKey;
use ssh_key::{Mpint, PrivateKey};
use zeroize::Zeroizing;

use crate::{Result, SshError};

pub(crate) const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";

/// The RSA key in a PEM block; `passphrase` opens an encrypted one.
pub(crate) fn rsa_key(text: &str, passphrase: Option<&[u8]>) -> Result<PrivateKey> {
    let invalid = |what: &str| SshError::Invalid(format!("PEM RSA key: {what}"));
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut body = Zeroizing::new(String::new());
    let mut lines = text.lines().map(str::trim).skip_while(|l| *l != BEGIN);
    lines.next();
    let mut ended = false;
    for line in lines {
        if line.starts_with("-----END") {
            ended = true;
            break;
        }
        match line.split_once(':') {
            Some((k, v)) if body.is_empty() => {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
            _ => body.push_str(line),
        }
    }
    if !ended {
        return Err(invalid("no end line"));
    }
    let mut der =
        Zeroizing::new(passw0rd_crypto::b64::decode(&body).ok_or_else(|| invalid("not base64"))?);
    let encrypted = headers
        .get("proc-type")
        .is_some_and(|p| p.to_ascii_uppercase().contains("ENCRYPTED"));
    if encrypted {
        let (cipher, iv) = headers
            .get("dek-info")
            .and_then(|d| d.split_once(','))
            .ok_or_else(|| invalid("no DEK-Info"))?;
        let (algorithm, key_len) = match cipher.trim().to_ascii_uppercase().as_str() {
            "AES-128-CBC" => (&AES_128, 16),
            "AES-192-CBC" => (&AES_192, 24),
            "AES-256-CBC" => (&AES_256, 32),
            "DES-EDE3-CBC" | "DES-CBC" => {
                return Err(SshError::Unsupported("DES-encrypted PEM keys"));
            }
            _ => return Err(SshError::Unsupported("this PEM encryption")),
        };
        let iv: [u8; 16] = hex(iv.trim())
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| invalid("bad IV"))?;
        let passphrase = passphrase.ok_or(SshError::Passphrase)?;
        let key = bytes_to_key(passphrase, &iv[..8], key_len);
        let plain = UnboundCipherKey::new(algorithm, &key)
            .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
            .and_then(|k| {
                k.decrypt(&mut der, DecryptionContext::Iv128(FixedLength::from(iv)))
                    .map(|p| p.len())
            });
        match plain {
            Ok(n) => der.truncate(n),
            Err(_) => return Err(SshError::Passphrase),
        }
    }
    let parsed = pkcs1(&der);
    match parsed {
        Some(kp) => {
            PrivateKey::new(KeypairData::Rsa(kp), "").map_err(|e| SshError::Invalid(e.to_string()))
        }
        // Garbage after decrypting means the passphrase was wrong (padding checks catch most).
        None if encrypted => Err(SshError::Passphrase),
        None => Err(invalid("not a PKCS#1 RSA key")),
    }
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// OpenSSL's `EVP_BytesToKey(MD5, salt, passphrase, count 1)`.
fn bytes_to_key(passphrase: &[u8], salt: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 16));
    let mut last: Vec<u8> = Vec::new();
    while out.len() < len {
        let mut input = Zeroizing::new(last.clone());
        input.extend_from_slice(passphrase);
        input.extend_from_slice(salt);
        last = md5(&input).to_vec();
        out.extend_from_slice(&last);
    }
    out.truncate(len);
    out
}

/// One DER element with `tag`: its content and what follows.
fn der(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, rest) = input.split_first()?;
    if t != tag {
        return None;
    }
    let (&l, mut rest) = rest.split_first()?;
    let len = if l < 0x80 {
        usize::from(l)
    } else {
        let n = usize::from(l & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let v = rest[..n]
            .iter()
            .fold(0usize, |v, &b| (v << 8) | usize::from(b));
        rest = &rest[n..];
        v
    };
    (rest.len() >= len).then(|| (&rest[..len], &rest[len..]))
}

/// `RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dp, dq, qinv }` (RFC 8017).
fn pkcs1(input: &[u8]) -> Option<RsaKeypair> {
    let (mut seq, _) = der(input, 0x30)?;
    let mut ints: Vec<Mpint> = Vec::with_capacity(9);
    for _ in 0..9 {
        let (value, rest) = der(seq, 0x02)?;
        seq = rest;
        if value.is_empty() || value[0] & 0x80 != 0 {
            return None;
        }
        ints.push(Mpint::from_bytes(value).ok()?);
    }
    let mut it = ints.into_iter().skip(1);
    let (n, e, d, p, q) = (it.next()?, it.next()?, it.next()?, it.next()?, it.next()?);
    let qinv = it.nth(2)?;
    let public = RsaPublicKey::new(e, n).ok()?;
    let private = RsaPrivateKey::new(d, qinv, p, q).ok()?;
    RsaKeypair::new(public, private).ok()
}

/// MD5 (RFC 1321), only for deriving legacy PEM keys from a passphrase.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    let mut h: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut msg = Zeroizing::new(data.to_vec());
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_le_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (w, b) in m.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *w = u32::from_le_bytes(*b);
        }
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 16];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *o = w.to_le_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5_hex(s: &str) -> String {
        md5(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn md5_matches_rfc_1321() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex("message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }
}
