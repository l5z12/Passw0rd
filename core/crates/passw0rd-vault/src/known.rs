//! Rollback detection: the newest authenticated generation this device has seen per vault.
//!
//! The generation is part of the header, which is authenticated by the body AEAD, so it is only
//! recorded after a successful unlock. Opening an older copy (restored from a backup, an attacker
//! swapping in a stale file, a sync client resurrecting an old version) is reported to the user.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use prost::Message;

use crate::Result;

#[derive(Clone, PartialEq, prost::Message)]
struct KnownFile {
    #[prost(btree_map = "string, uint64", tag = "1")]
    generations: BTreeMap<String, u64>,
}

#[derive(Debug)]
pub struct KnownVaults {
    path: PathBuf,
    generations: BTreeMap<String, u64>,
}

impl KnownVaults {
    #[must_use]
    pub fn load(path: PathBuf) -> Self {
        let generations = fs::read(&path)
            .ok()
            .and_then(|b| KnownFile::decode(b.as_slice()).ok())
            .map(|k| k.generations)
            .unwrap_or_default();
        Self { path, generations }
    }

    /// Records `generation` for `vault_id`; returns true if it is older than one seen before.
    pub fn observe(&mut self, vault_id: &str, generation: u64) -> Result<bool> {
        let seen = self.generations.get(vault_id).copied().unwrap_or(0);
        if generation > seen {
            self.generations.insert(vault_id.to_owned(), generation);
            self.persist()?;
        }
        Ok(generation < seen)
    }

    /// Accept the current generation as the new baseline (the user chose to keep an older copy).
    pub fn reset(&mut self, vault_id: &str, generation: u64) -> Result<()> {
        self.generations.insert(vault_id.to_owned(), generation);
        self.persist()
    }

    fn persist(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let bytes = KnownFile {
            generations: self.generations.clone(),
        }
        .encode_to_vec();
        fs::write(&self.path, bytes)?;
        Ok(())
    }
}
