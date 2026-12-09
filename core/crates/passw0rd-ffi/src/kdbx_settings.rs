//! A KeePass database's encryption settings, as KeePassXC's "Encryption Settings" page offers
//! them: the cipher, the KDF with its parameters, and the decryption time, for which the KDF is
//! benchmarked on this PC (KeePassXC's basic mode).

use passw0rd_crypto::raw::{Argon2File, Argon2Variant};
use passw0rd_kdbx::KdbxVault;
use passw0rd_kdbx::cipher::Cipher;
use passw0rd_kdbx::format::Settings;
use passw0rd_kdbx::kdf::{self, Kdf};
use passw0rd_proto::v1::set_kdbx_encryption_request::Change;
use passw0rd_proto::v1::{
    BenchmarkKdbxKdfRequest, ErrorCode, KdbxCipher, KdbxEncryption, KdbxKdf, KdbxKdfBenchmark,
    SetKdbxEncryptionRequest,
};

use crate::core::State;
use crate::dispatch::{Failure, fail, invalid};
use crate::local::LocalFile;

const MIB: u64 = 1024 * 1024;
/// Argon2 memory Passw0rd accepts (KeePassXC's spin box allows more; 2 GiB is the core's limit).
const MAX_MEMORY_MIB: u32 = Argon2File::MAX_MEMORY_KIB / 1024;

fn not_kdbx() -> Failure {
    fail(
        ErrorCode::Unsupported,
        "encryption settings like these are for KeePass databases",
    )
}

/// The decryption time a request asks for (`0` = KeePassXC's default).
pub(crate) fn decryption_time(ms: u32) -> Result<u32, Failure> {
    match ms {
        0 => Ok(kdf::DECRYPTION_TIME_DEFAULT_MS),
        kdf::DECRYPTION_TIME_MIN_MS..=kdf::DECRYPTION_TIME_MAX_MS => Ok(ms),
        _ => Err(invalid(format!(
            "choose a decryption time from {} to {} seconds",
            f64::from(kdf::DECRYPTION_TIME_MIN_MS) / 1000.0,
            f64::from(kdf::DECRYPTION_TIME_MAX_MS) / 1000.0
        ))),
    }
}

fn describe(v: &KdbxVault) -> Result<KdbxEncryption, Failure> {
    let s = v.settings()?;
    let (kind, rounds, memory_mib, parallelism) = match &s.kdf {
        Kdf::Aes { rounds, .. } => (KdbxKdf::Aes, *rounds, 0, 0),
        Kdf::Argon2 {
            variant,
            memory,
            iterations,
            parallelism,
            ..
        } => (
            match variant {
                Argon2Variant::D => KdbxKdf::Argon2d,
                Argon2Variant::Id => KdbxKdf::Argon2id,
            },
            *iterations,
            u32::try_from(memory / MIB).unwrap_or(u32::MAX),
            *parallelism,
        ),
    };
    Ok(KdbxEncryption {
        cipher: match s.cipher {
            Cipher::Aes256 => KdbxCipher::Aes256,
            Cipher::Twofish => KdbxCipher::Twofish,
            Cipher::ChaCha20 => KdbxCipher::Chacha20,
        } as i32,
        kdf: kind as i32,
        rounds,
        memory_mib,
        parallelism,
        decryption_time_ms: v.decryption_time()?.unwrap_or(0),
        compressed: s.compressed,
        format_version: v.format_version(),
    })
}

/// A KDF of `kind` with these parameters; what `current` has that a choice doesn't set (the
/// Argon2 version, AES-KDF's KDBX 3.1 or 4 id) carries over. The seed is a placeholder: saving
/// gives the KDF a fresh one.
fn kdf_from(
    kind: i32,
    rounds: u64,
    memory_mib: u32,
    parallelism: u32,
    current: &Kdf,
) -> Result<Kdf, Failure> {
    if rounds == 0 {
        return Err(invalid("enter the number of rounds"));
    }
    match KdbxKdf::try_from(kind) {
        Ok(KdbxKdf::Aes) => {
            if rounds > kdf::AES_MAX_ROUNDS {
                return Err(invalid(format!(
                    "AES-KDF takes at most {} rounds",
                    kdf::AES_MAX_ROUNDS
                )));
            }
            let uuid = match current {
                Kdf::Aes { uuid, .. } => *uuid,
                Kdf::Argon2 { .. } => kdf::AES_KDBX4,
            };
            Ok(Kdf::Aes {
                uuid,
                seed: [0; 32],
                rounds,
            })
        }
        Ok(k @ (KdbxKdf::Argon2id | KdbxKdf::Argon2d)) => {
            if !(1..=MAX_MEMORY_MIB).contains(&memory_mib) {
                return Err(invalid(format!(
                    "choose from 1 to {MAX_MEMORY_MIB} MiB of memory"
                )));
            }
            if !(1..=Argon2File::MAX_PARALLELISM).contains(&parallelism) {
                return Err(invalid(format!(
                    "choose from 1 to {} threads",
                    Argon2File::MAX_PARALLELISM
                )));
            }
            if rounds > u64::from(Argon2File::MAX_ITERATIONS) {
                return Err(invalid(format!(
                    "Argon2 takes at most {} rounds",
                    Argon2File::MAX_ITERATIONS
                )));
            }
            let (version, secret, associated) = match current {
                Kdf::Argon2 {
                    version,
                    secret,
                    associated,
                    ..
                } => (*version, secret.clone(), associated.clone()),
                Kdf::Aes { .. } => (0x13, Vec::new(), Vec::new()),
            };
            Ok(Kdf::Argon2 {
                variant: if k == KdbxKdf::Argon2d {
                    Argon2Variant::D
                } else {
                    Argon2Variant::Id
                },
                salt: vec![0; 32],
                memory: u64::from(memory_mib) * MIB,
                iterations: rounds,
                parallelism,
                version,
                secret,
                associated,
            })
        }
        _ => Err(invalid("choose a key derivation function")),
    }
}

fn rounds_of(k: &Kdf) -> u64 {
    match k {
        Kdf::Aes { rounds, .. } => *rounds,
        Kdf::Argon2 { iterations, .. } => *iterations,
    }
}

/// Runs `f` on the KeePass database `id`, holding the registry.
fn with_kdbx<T>(
    state: &State,
    id: &str,
    f: impl FnOnce(&mut KdbxVault) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let mut v = state.vaults();
    match v.get_mut(id)? {
        LocalFile::Kdbx(k) => f(k),
        LocalFile::Pw0(_) => Err(not_kdbx()),
    }
}

pub(crate) fn get(state: &State, id: &str) -> Result<KdbxEncryption, Failure> {
    with_kdbx(state, id, |k| describe(k))
}

pub(crate) fn set(state: &State, r: SetKdbxEncryptionRequest) -> Result<KdbxEncryption, Failure> {
    let change = r
        .change
        .ok_or_else(|| invalid("choose a decryption time or the settings"))?;
    let current = with_kdbx(state, &r.vault_id, |k| Ok(k.settings()?.clone()))?;
    let (settings, time) = match change {
        Change::DecryptionTimeMs(ms) => {
            let ms = decryption_time(ms)?;
            // Runs the KDF for a while: without the registry.
            let kdf = current.kdf.benchmarked(ms)?;
            (Settings { kdf, ..current }, Some(ms))
        }
        Change::Settings(s) => {
            let cipher = match KdbxCipher::try_from(s.cipher) {
                Ok(KdbxCipher::Aes256) => Cipher::Aes256,
                Ok(KdbxCipher::Twofish) => Cipher::Twofish,
                Ok(KdbxCipher::Chacha20) => Cipher::ChaCha20,
                Err(_) => return Err(invalid("choose a cipher")),
            };
            let kdf = kdf_from(s.kdf, s.rounds, s.memory_mib, s.parallelism, &current.kdf)?;
            let settings = Settings {
                cipher,
                kdf,
                compressed: s.compressed,
                ..current
            };
            (settings, None)
        }
    };
    with_kdbx(state, &r.vault_id, |k| {
        k.set_encryption(settings, time)?;
        describe(k)
    })
}

pub(crate) fn benchmark(r: &BenchmarkKdbxKdfRequest) -> Result<KdbxKdfBenchmark, Failure> {
    let ms = decryption_time(r.decryption_time_ms)?;
    let base = kdf_from(r.kdf, 1, r.memory_mib, r.parallelism, &Kdf::new_default()?)?;
    Ok(KdbxKdfBenchmark {
        rounds: rounds_of(&base.benchmarked(ms)?),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_checked() {
        assert_eq!(decryption_time(0).unwrap(), kdf::DECRYPTION_TIME_DEFAULT_MS);
        assert!(decryption_time(99).is_err() && decryption_time(5001).is_err());
        let current = Kdf::new_default().unwrap();
        let argon = KdbxKdf::Argon2id as i32;
        assert!(kdf_from(argon, 0, 64, 2, &current).is_err());
        assert!(kdf_from(argon, 3, 0, 2, &current).is_err());
        assert!(kdf_from(argon, 3, MAX_MEMORY_MIB + 1, 2, &current).is_err());
        assert!(kdf_from(argon, 3, 64, 65, &current).is_err());
        assert!(kdf_from(99, 3, 64, 2, &current).is_err());
        match kdf_from(KdbxKdf::Aes as i32, 200_000, 0, 0, &current).unwrap() {
            Kdf::Aes { uuid, rounds, .. } => {
                assert_eq!((uuid, rounds), (kdf::AES_KDBX4, 200_000));
            }
            Kdf::Argon2 { .. } => panic!("AES-KDF"),
        }
        match kdf_from(KdbxKdf::Argon2d as i32, 7, 128, 4, &current).unwrap() {
            Kdf::Argon2 {
                variant,
                memory,
                iterations,
                parallelism,
                ..
            } => {
                assert_eq!(variant, Argon2Variant::D);
                assert_eq!((memory, iterations, parallelism), (128 * MIB, 7, 4));
            }
            Kdf::Aes { .. } => panic!("Argon2"),
        }
    }
}
