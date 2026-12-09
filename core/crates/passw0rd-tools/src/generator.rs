//! Password, passphrase and username generators. All randomness comes from the provider CSPRNG via
//! rejection sampling (no modulo bias); outputs are zeroizing strings.

use passw0rd_crypto::random_below;
use zeroize::Zeroizing;

use crate::wordlist::words;
use crate::{Result, ToolError};

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SPECIAL: &str = "!@#$%^&*";
/// Characters that are easily confused in many fonts.
const AMBIGUOUS: &str = "IOl01";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordOptions {
    pub length: u32,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: u32,
    pub min_special: u32,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            min_numbers: 1,
            min_special: 1,
            avoid_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".to_owned(),
            capitalize: false,
            include_number: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernameOptions {
    RandomWord {
        capitalize: bool,
        include_number: bool,
    },
    PlusAddressed {
        email: String,
    },
    CatchAll {
        domain: String,
    },
}

/// A generated value and the entropy (bits) of the generator configuration that produced it.
#[derive(Debug)]
pub struct GeneratedValue {
    pub value: Zeroizing<String>,
    pub entropy_bits: f64,
}

pub const PASSWORD_MIN_LEN: u32 = 5;
pub const PASSWORD_MAX_LEN: u32 = 128;
pub const PASSPHRASE_MIN_WORDS: u32 = 3;
pub const PASSPHRASE_MAX_WORDS: u32 = 20;

fn pool(set: &str, avoid_ambiguous: bool) -> Vec<char> {
    set.chars()
        .filter(|c| !(avoid_ambiguous && AMBIGUOUS.contains(*c)))
        .collect()
}

fn pick(chars: &[char]) -> Result<char> {
    let len = u32::try_from(chars.len()).map_err(|_| ToolError::Options("pool too large"))?;
    let i = random_below(len)?;
    Ok(chars[i as usize])
}

pub fn password(o: &PasswordOptions) -> Result<GeneratedValue> {
    if !(PASSWORD_MIN_LEN..=PASSWORD_MAX_LEN).contains(&o.length) {
        return Err(ToolError::Options("length must be 5-128"));
    }
    let sets: Vec<(Vec<char>, u32)> = [
        (o.uppercase, UPPER, 1),
        (o.lowercase, LOWER, 1),
        (o.numbers, DIGITS, o.min_numbers.max(1)),
        (o.special, SPECIAL, o.min_special.max(1)),
    ]
    .into_iter()
    .filter(|(on, _, _)| *on)
    .map(|(_, set, min)| (pool(set, o.avoid_ambiguous), min))
    .collect();
    if sets.is_empty() {
        return Err(ToolError::Options("select at least one character set"));
    }
    let required: u32 = sets.iter().map(|(_, min)| *min).sum();
    if required > o.length {
        return Err(ToolError::Options("minimum counts exceed the length"));
    }
    let all: Vec<char> = sets.iter().flat_map(|(p, _)| p.iter().copied()).collect();

    let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(o.length as usize));
    for (p, min) in &sets {
        for _ in 0..*min {
            chars.push(pick(p)?);
        }
    }
    while chars.len() < o.length as usize {
        chars.push(pick(&all)?);
    }
    shuffle(&mut chars)?;
    Ok(GeneratedValue {
        value: Zeroizing::new(chars.iter().collect()),
        entropy_bits: f64::from(o.length) * (all.len() as f64).log2(),
    })
}

/// Fisher-Yates with unbiased indices.
fn shuffle<T>(v: &mut [T]) -> Result<()> {
    for i in (1..v.len()).rev() {
        let bound = u32::try_from(i + 1).map_err(|_| ToolError::Options("too long"))?;
        let j = random_below(bound)? as usize;
        v.swap(i, j);
    }
    Ok(())
}

fn capitalize(word: &str) -> String {
    let mut c = word.chars();
    match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

pub fn passphrase(o: &PassphraseOptions) -> Result<GeneratedValue> {
    if !(PASSPHRASE_MIN_WORDS..=PASSPHRASE_MAX_WORDS).contains(&o.words) {
        return Err(ToolError::Options("words must be 3-20"));
    }
    if o.separator.chars().count() > 3 {
        return Err(ToolError::Options("separator must be at most 3 characters"));
    }
    let list = words();
    let n = u32::try_from(list.len()).map_err(|_| ToolError::Options("wordlist"))?;
    let mut parts: Zeroizing<Vec<String>> = Zeroizing::new(Vec::with_capacity(o.words as usize));
    for _ in 0..o.words {
        let w = list[random_below(n)? as usize];
        parts.push(if o.capitalize {
            capitalize(w)
        } else {
            w.to_owned()
        });
    }
    let mut entropy = f64::from(o.words) * (list.len() as f64).log2();
    if o.include_number {
        let at = random_below(o.words)? as usize;
        let digit = random_below(10)?;
        parts[at].push_str(&digit.to_string());
        entropy += (f64::from(o.words) * 10.0).log2();
    }
    Ok(GeneratedValue {
        value: Zeroizing::new(parts.join(&o.separator)),
        entropy_bits: entropy,
    })
}

fn random_token(len: usize) -> Result<String> {
    let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect();
    (0..len).map(|_| pick(&chars)).collect()
}

pub fn username(o: &UsernameOptions) -> Result<GeneratedValue> {
    match o {
        UsernameOptions::RandomWord {
            capitalize: cap,
            include_number,
        } => {
            let list = words();
            let n = u32::try_from(list.len()).map_err(|_| ToolError::Options("wordlist"))?;
            let w = list[random_below(n)? as usize];
            let mut value = if *cap { capitalize(w) } else { w.to_owned() };
            let mut entropy = (list.len() as f64).log2();
            if *include_number {
                value.push_str(&format!("{:04}", random_below(10_000)?));
                entropy += 10_000f64.log2();
            }
            Ok(GeneratedValue {
                value: Zeroizing::new(value),
                entropy_bits: entropy,
            })
        }
        UsernameOptions::PlusAddressed { email } => {
            let (local, domain) = email
                .trim()
                .split_once('@')
                .filter(|(l, d)| !l.is_empty() && d.contains('.'))
                .ok_or(ToolError::Options("enter an email address"))?;
            let local = local.split('+').next().unwrap_or(local);
            Ok(GeneratedValue {
                value: Zeroizing::new(format!("{local}+{}@{domain}", random_token(8)?)),
                entropy_bits: 8.0 * 36f64.log2(),
            })
        }
        UsernameOptions::CatchAll { domain } => {
            let domain = domain.trim().trim_start_matches('@');
            if !domain.contains('.') || domain.contains(char::is_whitespace) {
                return Err(ToolError::Options("enter a domain"));
            }
            Ok(GeneratedValue {
                value: Zeroizing::new(format!("{}@{domain}", random_token(8)?)),
                entropy_bits: 8.0 * 36f64.log2(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(s: &str, set: &str) -> usize {
        s.chars().filter(|c| set.contains(*c)).count()
    }

    #[test]
    fn password_honours_sets_and_minimums() {
        let o = PasswordOptions {
            length: 12,
            min_numbers: 4,
            min_special: 3,
            ..PasswordOptions::default()
        };
        for _ in 0..200 {
            let g = password(&o).unwrap_or_else(|_| unreachable!());
            let v = g.value.as_str();
            assert_eq!(v.chars().count(), 12);
            assert!(count(v, DIGITS) >= 4);
            assert!(count(v, SPECIAL) >= 3);
            assert!(count(v, UPPER) >= 1 && count(v, LOWER) >= 1);
        }
    }

    #[test]
    fn password_avoids_ambiguous_and_rejects_bad_options() {
        let o = PasswordOptions {
            length: 128,
            avoid_ambiguous: true,
            ..PasswordOptions::default()
        };
        for _ in 0..50 {
            let g = password(&o).unwrap_or_else(|_| unreachable!());
            assert_eq!(count(&g.value, AMBIGUOUS), 0);
        }
        assert!(
            password(&PasswordOptions {
                length: 4,
                ..PasswordOptions::default()
            })
            .is_err()
        );
        assert!(
            password(&PasswordOptions {
                length: 6,
                min_numbers: 5,
                min_special: 5,
                ..PasswordOptions::default()
            })
            .is_err()
        );
        let none = PasswordOptions {
            uppercase: false,
            lowercase: false,
            numbers: false,
            special: false,
            ..PasswordOptions::default()
        };
        assert!(password(&none).is_err());
    }

    #[test]
    fn password_entropy_is_reported() {
        let g = password(&PasswordOptions::default()).unwrap_or_else(|_| unreachable!());
        // 20 chars over 70 symbols ≈ 122.6 bits.
        assert!((g.entropy_bits - 20.0 * 70f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn passphrase_shape() {
        let o = PassphraseOptions {
            words: 5,
            separator: "_".into(),
            capitalize: true,
            include_number: true,
        };
        let g = passphrase(&o).unwrap_or_else(|_| unreachable!());
        let parts: Vec<&str> = g.value.split('_').collect();
        assert_eq!(parts.len(), 5);
        assert!(
            parts
                .iter()
                .all(|p| p.chars().next().is_some_and(char::is_uppercase))
        );
        assert_eq!(count(&g.value, DIGITS), 1);
        assert!(
            passphrase(&PassphraseOptions {
                words: 2,
                ..PassphraseOptions::default()
            })
            .is_err()
        );
    }

    #[test]
    fn usernames() {
        let g = username(&UsernameOptions::PlusAddressed {
            email: "me+old@example.com".into(),
        })
        .unwrap_or_else(|_| unreachable!());
        assert!(g.value.starts_with("me+") && g.value.ends_with("@example.com"));
        assert_eq!(g.value.len(), "me+".len() + 8 + "@example.com".len());

        let g = username(&UsernameOptions::CatchAll {
            domain: "@example.org".into(),
        })
        .unwrap_or_else(|_| unreachable!());
        assert!(g.value.ends_with("@example.org"));

        let g = username(&UsernameOptions::RandomWord {
            capitalize: true,
            include_number: true,
        })
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(count(&g.value, DIGITS), 4);

        assert!(
            username(&UsernameOptions::PlusAddressed {
                email: "nope".into()
            })
            .is_err()
        );
    }
}
