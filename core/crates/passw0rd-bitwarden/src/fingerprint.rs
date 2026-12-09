//! Account fingerprint phrase (Bitwarden security whitepaper, "Fingerprint phrase"):
//!
//! `hash = HKDF-Expand(PRK = SHA-256(public key DER), info = user id, 32 bytes)`, read as a
//! big-endian integer and turned into 5 words of the EFF long wordlist by repeated division
//! (least significant word first).

use passw0rd_crypto::kdf::hkdf_expand_sha256;
use passw0rd_crypto::sha256;
use passw0rd_tools::wordlist;

use crate::Result;

/// At least 64 bits of entropy: 5 words of the 7,776-word list.
const WORDS: usize = 5;

/// Divides the big-endian number in `n` by `divisor` in place; returns the remainder.
fn div_rem(n: &mut [u8], divisor: u32) -> u32 {
    let mut rem: u64 = 0;
    for byte in n.iter_mut() {
        let acc = (rem << 8) | u64::from(*byte);
        // acc < divisor * 256 ≤ 2^40, so the quotient fits in a byte.
        *byte = u8::try_from(acc / u64::from(divisor)).unwrap_or(u8::MAX);
        rem = acc % u64::from(divisor);
    }
    u32::try_from(rem).unwrap_or(0)
}

/// The fingerprint words for an account (`material` is the user id).
pub fn phrase(material: &str, public_key_der: &[u8]) -> Result<Vec<String>> {
    let prk = sha256(public_key_der);
    let mut hash = [0u8; 32];
    hkdf_expand_sha256(&prk, material.as_bytes(), &mut hash)?;
    Ok(words_from_hash(&mut hash))
}

fn words_from_hash(hash: &mut [u8]) -> Vec<String> {
    let list = wordlist::words();
    let len = u32::try_from(list.len()).unwrap_or(u32::MAX);
    (0..WORDS)
        .map(|_| list[div_rem(hash, len) as usize].to_owned())
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn division_is_exact() {
        // 7776^2 + 3*7776 + 5 → remainders 5, 3, 1, then zeros.
        let n: u64 = 7776 * 7776 + 3 * 7776 + 5;
        let mut bytes = n.to_be_bytes();
        assert_eq!(div_rem(&mut bytes, 7776), 5);
        assert_eq!(div_rem(&mut bytes, 7776), 3);
        assert_eq!(div_rem(&mut bytes, 7776), 1);
        assert_eq!(div_rem(&mut bytes, 7776), 0);
        assert_eq!(bytes, [0; 8]);
    }

    #[test]
    fn small_hash_maps_to_first_words() {
        let mut hash = [0u8; 32];
        hash[31] = 1;
        assert_eq!(
            words_from_hash(&mut hash),
            ["abdomen", "abacus", "abacus", "abacus", "abacus"]
        );
    }

    #[test]
    fn phrase_is_stable_and_material_dependent() {
        let a = phrase("user-1", b"public key").unwrap();
        assert_eq!(a.len(), 5);
        assert_eq!(a, phrase("user-1", b"public key").unwrap());
        assert_ne!(a, phrase("user-2", b"public key").unwrap());
    }
}
