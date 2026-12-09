//! Key derivation: AES-KDF (KDBX 3.1 and 4) and Argon2d / Argon2id (KDBX 4).

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use passw0rd_crypto::raw::{Argon2File, Argon2Variant, argon2_file, sha256_parts};
use passw0rd_crypto::{Zeroizing, random_array};

use crate::vardict::{VarDict, Variant};
use crate::{Result, VaultError, corrupt};

/// AES-KDF as KeePass names it (also KeePassXC's "legacy KDBX 3" AES-KDF).
pub const AES_KDBX3: [u8; 16] = uuid(0xc9d9f39a_628a_4460_bf74_0d08c18a4fea);
/// AES-KDF as KeePassXC writes it in KDBX 4 (challenge-response goes into the KDF input).
pub const AES_KDBX4: [u8; 16] = uuid(0x7c02bb82_79a7_4ac0_927d_114a00648238);
pub const ARGON2D: [u8; 16] = uuid(0xef636ddf_8c29_444b_91f7_a9a403e30a0c);
pub const ARGON2ID: [u8; 16] = uuid(0x9e298b19_56db_4773_b23d_fc3ec6f0a1e6);

const fn uuid(v: u128) -> [u8; 16] {
    v.to_be_bytes()
}

/// More AES-KDF rounds than this is a hostile file (KeePass's one-second default is tens of
/// millions).
pub const AES_MAX_ROUNDS: u64 = 1_000_000_000;

/// KeePassXC's decryption-time setting: the range it offers and its default, in milliseconds.
pub const DECRYPTION_TIME_MIN_MS: u32 = 100;
pub const DECRYPTION_TIME_MAX_MS: u32 = 5000;
pub const DECRYPTION_TIME_DEFAULT_MS: u32 = 1000;
/// Below this many AES-KDF rounds a database barely slows down guessing (KeePassXC warns).
pub const AES_WEAK_ROUNDS: u64 = 100_000;
/// Above this many Argon2 passes a database can take hours to open (KeePassXC warns).
pub const ARGON2_EXCESSIVE_ITERATIONS: u64 = 10_000;

#[derive(Clone, PartialEq, Eq)]
pub enum Kdf {
    Aes {
        uuid: [u8; 16],
        seed: [u8; 32],
        rounds: u64,
    },
    Argon2 {
        variant: Argon2Variant,
        salt: Vec<u8>,
        /// Bytes, as the file states it (a multiple of 1024).
        memory: u64,
        iterations: u64,
        parallelism: u32,
        version: u32,
        secret: Vec<u8>,
        associated: Vec<u8>,
    },
}

impl std::fmt::Debug for Kdf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aes { rounds, .. } => f.debug_struct("Aes").field("rounds", rounds).finish(),
            Self::Argon2 {
                variant,
                memory,
                iterations,
                parallelism,
                ..
            } => f
                .debug_struct("Argon2")
                .field("variant", variant)
                .field("memory", memory)
                .field("iterations", iterations)
                .field("parallelism", parallelism)
                .finish_non_exhaustive(),
        }
    }
}

impl Kdf {
    /// Passw0rd's default for new databases: Argon2id, 64 MiB, 10 passes, 2 lanes.
    pub fn new_default() -> Result<Self> {
        Ok(Self::Argon2 {
            variant: Argon2Variant::Id,
            salt: random_array::<32>()?.to_vec(),
            memory: 64 * 1024 * 1024,
            iterations: 10,
            parallelism: 2,
            version: 0x13,
            secret: Vec::new(),
            associated: Vec::new(),
        })
    }

    /// KDBX 3.1 header fields (transform seed and rounds).
    #[must_use]
    pub fn aes_kdbx3(seed: [u8; 32], rounds: u64) -> Self {
        Self::Aes {
            uuid: AES_KDBX3,
            seed,
            rounds,
        }
    }

    pub fn from_vardict(d: &VarDict) -> Result<Self> {
        let id = d.bytes("$UUID").ok_or_else(|| corrupt("KDF parameters"))?;
        if id == AES_KDBX3 || id == AES_KDBX4 {
            let seed: [u8; 32] = d
                .bytes("S")
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| corrupt("AES-KDF seed"))?;
            let rounds = d.u64("R").ok_or_else(|| corrupt("AES-KDF rounds"))?;
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(id);
            return Ok(Self::Aes { uuid, seed, rounds });
        }
        let variant = if id == ARGON2D {
            Argon2Variant::D
        } else if id == ARGON2ID {
            Argon2Variant::Id
        } else {
            return Err(VaultError::Unsupported("this key derivation function"));
        };
        Ok(Self::Argon2 {
            variant,
            salt: d.bytes("S").ok_or_else(|| corrupt("Argon2 salt"))?.to_vec(),
            memory: d.u64("M").ok_or_else(|| corrupt("Argon2 memory"))?,
            iterations: d.u64("I").ok_or_else(|| corrupt("Argon2 iterations"))?,
            parallelism: d.u32("P").ok_or_else(|| corrupt("Argon2 parallelism"))?,
            version: d.u32("V").ok_or_else(|| corrupt("Argon2 version"))?,
            secret: d.bytes("K").unwrap_or_default().to_vec(),
            associated: d.bytes("A").unwrap_or_default().to_vec(),
        })
    }

    #[must_use]
    pub fn to_vardict(&self) -> VarDict {
        let mut d = VarDict::default();
        match self {
            Self::Aes { uuid, seed, rounds } => {
                d.set("$UUID", Variant::Bytes(uuid.to_vec()));
                d.set("R", Variant::U64(*rounds));
                d.set("S", Variant::Bytes(seed.to_vec()));
            }
            Self::Argon2 {
                variant,
                salt,
                memory,
                iterations,
                parallelism,
                version,
                secret,
                associated,
            } => {
                let id = match variant {
                    Argon2Variant::D => ARGON2D,
                    Argon2Variant::Id => ARGON2ID,
                };
                d.set("$UUID", Variant::Bytes(id.to_vec()));
                d.set("S", Variant::Bytes(salt.clone()));
                d.set("P", Variant::U32(*parallelism));
                d.set("M", Variant::U64(*memory));
                d.set("I", Variant::U64(*iterations));
                d.set("V", Variant::U32(*version));
                if !secret.is_empty() {
                    d.set("K", Variant::Bytes(secret.clone()));
                }
                if !associated.is_empty() {
                    d.set("A", Variant::Bytes(associated.clone()));
                }
            }
        }
        d
    }

    /// The seed KeePassXC challenges a hardware key with in KDBX 4.
    #[must_use]
    pub fn seed(&self) -> &[u8] {
        match self {
            Self::Aes { seed, .. } => seed,
            Self::Argon2 { salt, .. } => salt,
        }
    }

    /// KeePassXC's legacy AES-KDF: a hardware key's response goes into the final key (KDBX 3.1)
    /// rather than the KDF input.
    #[must_use]
    pub fn is_legacy_aes(&self) -> bool {
        matches!(self, Self::Aes { uuid, .. } if *uuid == AES_KDBX3)
    }

    /// The same parameters with a fresh seed / salt.
    pub fn reseeded(&self) -> Result<Self> {
        let mut k = self.clone();
        match &mut k {
            Self::Aes { seed, .. } => *seed = random_array()?,
            Self::Argon2 { salt, .. } => *salt = random_array::<32>()?.to_vec(),
        }
        Ok(k)
    }

    /// The same KDF with a fresh seed and the rounds (AES-KDF) or passes (Argon2) that take about
    /// `target_ms` on this machine (clamped to KeePassXC's 100 ms to 5 s). Measured as KeePassXC
    /// does: AES-KDF runs 3 x 1,000,000 rounds, Argon2 runs 4 passes with this memory and these
    /// lanes, and the count scales linearly. Slow (it runs the KDF): call it off the UI thread.
    pub fn benchmarked(&self, target_ms: u32) -> Result<Self> {
        const AES_SAMPLE: u64 = 1_000_000;
        const AES_TRIALS: u64 = 3;
        const ARGON2_SAMPLE: u64 = 4;
        let target = f64::from(target_ms.clamp(DECRYPTION_TIME_MIN_MS, DECRYPTION_TIME_MAX_MS));
        let probe_key = [0x7E; 32];
        let mut k = self.reseeded()?;
        match &mut k {
            Self::Aes { uuid, rounds, .. } => {
                let probe = Self::Aes {
                    uuid: *uuid,
                    seed: [0x4B; 32],
                    rounds: AES_SAMPLE,
                };
                let start = std::time::Instant::now();
                for _ in 0..AES_TRIALS {
                    probe.transform(&probe_key)?;
                }
                *rounds = scaled(AES_SAMPLE * AES_TRIALS, target, start).clamp(1, AES_MAX_ROUNDS);
            }
            Self::Argon2 { iterations, .. } => {
                let mut probe = self.clone();
                if let Self::Argon2 { iterations, .. } = &mut probe {
                    *iterations = ARGON2_SAMPLE;
                }
                let start = std::time::Instant::now();
                probe.transform(&probe_key)?;
                *iterations = scaled(ARGON2_SAMPLE, target, start).clamp(
                    1,
                    u64::from(passw0rd_crypto::raw::Argon2File::MAX_ITERATIONS),
                );
            }
        }
        Ok(k)
    }

    /// Transforms the 32-byte composite key.
    pub fn transform(&self, raw: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let mut out = Zeroizing::new([0u8; 32]);
        match self {
            Self::Aes { seed, rounds, .. } => {
                if *rounds > AES_MAX_ROUNDS {
                    return Err(VaultError::Unsupported("this many AES-KDF rounds"));
                }
                let aes = Aes256::new_from_slice(seed).map_err(|_| corrupt("AES-KDF seed"))?;
                let mut blocks = Zeroizing::new([[0u8; 16]; 2]);
                blocks[0].copy_from_slice(&raw[..16]);
                blocks[1].copy_from_slice(&raw[16..]);
                let mut b: [Array<u8, _>; 2] = [Array::from(blocks[0]), Array::from(blocks[1])];
                for _ in 0..*rounds {
                    aes.encrypt_blocks(&mut b);
                }
                let mut t = Zeroizing::new([0u8; 32]);
                t[..16].copy_from_slice(&b[0]);
                t[16..].copy_from_slice(&b[1]);
                b[0].fill(0);
                b[1].fill(0);
                *out = sha256_parts(&[&t[..]]);
            }
            Self::Argon2 {
                variant,
                salt,
                memory,
                iterations,
                parallelism,
                version,
                secret,
                associated,
            } => {
                let p = Argon2File {
                    variant: *variant,
                    version: *version,
                    memory_kib: u32::try_from(memory / 1024)
                        .map_err(|_| VaultError::Unsupported("this much Argon2 memory"))?,
                    iterations: u32::try_from(*iterations)
                        .map_err(|_| VaultError::Unsupported("this many Argon2 passes"))?,
                    parallelism: *parallelism,
                    secret: secret.clone(),
                    associated_data: associated.clone(),
                };
                argon2_file(raw, salt, &p, &mut out[..]).map_err(|e| match e {
                    passw0rd_crypto::CryptoError::KdfParams(_) => {
                        VaultError::Unsupported("these Argon2 parameters")
                    }
                    other => VaultError::Crypto(other),
                })?;
            }
        }
        Ok(out)
    }
}

/// `count` scaled from the time since `start` to `target_ms`.
fn scaled(count: u64, target_ms: f64, start: std::time::Instant) -> u64 {
    let took = (start.elapsed().as_secs_f64() * 1000.0).max(0.001);
    // A float to integer `as` saturates; the result is clamped by the caller.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let n = (count as f64 * target_ms / took).round() as u64;
    n
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_scales_to_the_target_time() {
        let small = Kdf::Argon2 {
            variant: Argon2Variant::Id,
            salt: vec![1; 32],
            memory: 8 * 1024 * 1024,
            iterations: 2,
            parallelism: 2,
            version: 0x13,
            secret: Vec::new(),
            associated: Vec::new(),
        };
        let fast = small.benchmarked(DECRYPTION_TIME_MIN_MS).unwrap();
        let slow = small.benchmarked(DECRYPTION_TIME_MIN_MS * 4).unwrap();
        let passes = |k: &Kdf| match k {
            Kdf::Argon2 {
                iterations,
                memory,
                parallelism,
                salt,
                ..
            } => {
                assert_eq!((*memory, *parallelism), (8 * 1024 * 1024, 2), "kept");
                assert_ne!(salt, &vec![1; 32], "a fresh salt");
                *iterations
            }
            Kdf::Aes { .. } => panic!("still Argon2"),
        };
        let (f, s) = (passes(&fast), passes(&slow));
        assert!(f >= 1 && s > f, "{f} passes for 100 ms, {s} for 400 ms");

        let aes = Kdf::aes_kdbx3([0; 32], 6000)
            .benchmarked(DECRYPTION_TIME_MIN_MS)
            .unwrap();
        match aes {
            Kdf::Aes { uuid, rounds, .. } => {
                assert_eq!(uuid, AES_KDBX3, "kept");
                assert!(rounds > 6000, "{rounds}");
            }
            Kdf::Argon2 { .. } => panic!("still AES-KDF"),
        }
        // Out of range targets are clamped, not refused.
        assert!(small.benchmarked(0).is_ok());
    }

    #[test]
    fn vardict_round_trip() {
        let k = Kdf::new_default().unwrap();
        assert_eq!(Kdf::from_vardict(&k.to_vardict()).unwrap(), k);
        let a = Kdf::aes_kdbx3([5; 32], 6000);
        assert_eq!(Kdf::from_vardict(&a.to_vardict()).unwrap(), a);
        assert!(a.is_legacy_aes());
    }

    #[test]
    fn aes_kdf_is_ecb_rounds_then_sha256() {
        // One round by hand with aws-lc's AES (CBC with a zero IV on one block is ECB).
        let raw = [3u8; 32];
        let seed = [9u8; 32];
        let k = Kdf::aes_kdbx3(seed, 1);
        let mut expect = Vec::new();
        for half in raw.chunks(16) {
            let ct = passw0rd_crypto::raw::aes256_cbc_encrypt(&seed, &[0; 16], half).unwrap();
            expect.extend_from_slice(&ct[..16]);
        }
        assert_eq!(*k.transform(&raw).unwrap(), sha256_parts(&[&expect]));
    }

    #[test]
    fn refuses_absurd_rounds() {
        let k = Kdf::aes_kdbx3([0; 32], AES_MAX_ROUNDS + 1);
        assert!(k.transform(&[0; 32]).is_err());
    }
}
