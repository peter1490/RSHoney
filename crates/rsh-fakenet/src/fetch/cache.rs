//! Fetch response cache, bounded in entries, bytes and age.
//!
//! Only successful (2xx) final responses are kept, keyed by the normalised URL the policy
//! accepted. The cache is consulted after the policy, selector and URL checks; a hit does not
//! take a global rate token (it causes no egress) but still counts against the session's
//! quota. Replacing the policy empties the cache, so no object fetched under an older policy
//! is ever served.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::FetchedObject;
use crate::config::ConfigError;

/// Cache bounds (`FetchPolicy::cache`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FetchCacheConfig {
    /// Objects kept (0 disables the cache).
    pub max_entries: usize,
    /// Bytes of bodies kept in all.
    pub max_bytes: u64,
    /// Largest body kept.
    pub max_object_bytes: u64,
    /// An object older than this is fetched again.
    pub max_age_ms: u64,
}

impl Default for FetchCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 256,
            max_bytes: 64 << 20,
            max_object_bytes: 8 << 20,
            max_age_ms: 600_000,
        }
    }
}

impl FetchCacheConfig {
    /// The smaller of every bound of `self` and `other`.
    pub fn strictest(&self, other: &FetchCacheConfig) -> FetchCacheConfig {
        FetchCacheConfig {
            max_entries: self.max_entries.min(other.max_entries),
            max_bytes: self.max_bytes.min(other.max_bytes),
            max_object_bytes: self.max_object_bytes.min(other.max_object_bytes),
            max_age_ms: self.max_age_ms.min(other.max_age_ms),
        }
    }

    /// Validates bounds.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_entries > 100_000
            || self.max_bytes > 16 << 30
            || self.max_object_bytes > self.max_bytes
            || (self.max_entries > 0 && self.max_age_ms == 0)
        {
            return Err(ConfigError::new(
                "fetch.cache: max_entries <= 100000, max_bytes <= 16 GiB, \
                 max_object_bytes <= max_bytes, max_age_ms > 0",
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Entry {
    object: FetchedObject,
    stored: Duration,
}

/// The cache.
#[derive(Debug, Default)]
pub(crate) struct FetchCache {
    entries: HashMap<String, Entry>,
    /// Keys oldest first.
    order: VecDeque<String>,
    bytes: u64,
    /// Moves on whenever entries are invalidated.
    generation: u64,
}

impl FetchCache {
    /// Changes whenever entries are invalidated: an object fetched before the change must
    /// not be stored after it.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// A fresh object for `key`, if any (an expired one is dropped).
    pub fn get(
        &mut self,
        cfg: &FetchCacheConfig,
        key: &str,
        now: Duration,
    ) -> Option<FetchedObject> {
        if cfg.max_entries == 0 {
            return None;
        }
        let max_age = Duration::from_millis(cfg.max_age_ms);
        let fresh = self
            .entries
            .get(key)
            .map(|e| now.saturating_sub(e.stored) < max_age)?;
        if !fresh {
            self.remove(key);
            return None;
        }
        self.entries.get(key).map(|e| e.object.clone())
    }

    /// Keeps `object` under `key` when it fits the bounds, evicting the oldest entries.
    pub fn put(
        &mut self,
        cfg: &FetchCacheConfig,
        key: String,
        object: &FetchedObject,
        now: Duration,
    ) {
        let size = object.body.len() as u64;
        if cfg.max_entries == 0
            || !(200..300).contains(&object.status)
            || size > cfg.max_object_bytes
            || key.len() > 8 * 1024
        {
            return;
        }
        self.remove(&key);
        self.expire(cfg, now);
        while (self.entries.len() >= cfg.max_entries
            || self.bytes.saturating_add(size) > cfg.max_bytes)
            && let Some(old) = self.order.pop_front()
        {
            if let Some(e) = self.entries.remove(&old) {
                self.bytes = self.bytes.saturating_sub(e.object.body.len() as u64);
            }
        }
        if self.entries.len() >= cfg.max_entries || self.bytes.saturating_add(size) > cfg.max_bytes
        {
            return;
        }
        self.bytes = self.bytes.saturating_add(size);
        self.order.push_back(key.clone());
        self.entries.insert(
            key,
            Entry {
                object: object.clone(),
                stored: now,
            },
        );
    }

    /// Drops entries older than the maximum age.
    fn expire(&mut self, cfg: &FetchCacheConfig, now: Duration) {
        let max_age = Duration::from_millis(cfg.max_age_ms);
        while let Some(k) = self.order.front() {
            let old = self
                .entries
                .get(k)
                .is_none_or(|e| now.saturating_sub(e.stored) >= max_age);
            if !old {
                break;
            }
            if let Some(k) = self.order.pop_front()
                && let Some(e) = self.entries.remove(&k)
            {
                self.bytes = self.bytes.saturating_sub(e.object.body.len() as u64);
            }
        }
    }

    fn remove(&mut self, key: &str) {
        if let Some(e) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(e.object.body.len() as u64);
            self.order.retain(|k| k != key);
        }
    }

    /// Drops every entry whose key starts with `prefix`.
    pub fn remove_prefix(&mut self, prefix: &str) {
        self.generation = self.generation.wrapping_add(1);
        let doomed: Vec<String> = self
            .order
            .iter()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        if doomed.is_empty() {
            return;
        }
        for k in &doomed {
            if let Some(e) = self.entries.remove(k) {
                self.bytes = self.bytes.saturating_sub(e.object.body.len() as u64);
            }
        }
        self.order.retain(|k| !k.starts_with(prefix));
    }

    /// Empties the cache.
    pub fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.entries.clear();
        self.order.clear();
        self.bytes = 0;
    }
}
