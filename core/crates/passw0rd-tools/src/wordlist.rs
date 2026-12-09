//! The EFF long wordlist (7,776 words, 12.9 bits per word). See data/README.md for provenance.

use std::sync::OnceLock;

const RAW: &str = include_str!("../data/eff_large_wordlist.txt");

/// The 7,776 words in dice order.
pub fn words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        RAW.lines()
            .filter_map(|l| l.split_once('\t').map(|(_, w)| w.trim()))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendored_list_is_intact() {
        assert_eq!(
            passw0rd_crypto::sha256(RAW.as_bytes())
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>(),
            "ADDD35536511597A02FA0A9FF1E5284677B8883B83E986E43F15A3DB996B903E"
        );
        let w = words();
        assert_eq!(w.len(), 7776);
        assert_eq!(w[0], "abacus");
        assert_eq!(w[7775], "zoom");
    }
}
