//! Long-lived rule state behind a trait: what first-seen rules remember.
//!
//! The engine calls the store synchronously from `process`. A networked store (key-value
//! service, database) is expected to sit behind a local cache that implements this trait.

use serde::{Deserialize, Serialize};

use crate::error::StateError;
use crate::lru::LruMap;

/// Counters reported by a store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateStoreStats {
    /// Entries held.
    pub entries: u64,
    /// Entries evicted to respect a capacity.
    pub evicted: u64,
}

/// Key-value state for first-seen rules. Keys live in namespaces (one per rule).
pub trait StateStore: Send {
    /// Stores `value` under `key` if absent. Returns `true` when the key was absent.
    fn insert_if_absent(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<bool, StateError>;
    /// Reads a value.
    fn get(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError>;
    /// Writes a value, returning the previous one.
    fn put(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<Option<String>, StateError>;
    /// Removes a value, returning it.
    fn remove(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError>;
    /// Removes every key of a namespace, returning how many were removed.
    fn clear_namespace(&mut self, namespace: &str) -> Result<u64, StateError>;
    /// Counters.
    fn stats(&self) -> StateStoreStats;
    /// Entries to carry inside an engine snapshot, for stores that do not persist on their
    /// own (the in-memory store). Persistent stores return `None` (the default).
    fn snapshot_entries(&self) -> Option<MemoryStateExport> {
        None
    }
    /// Loads entries carried by an engine snapshot, replacing the current content. The
    /// default ignores them.
    fn restore_entries(&mut self, _entries: MemoryStateExport) -> Result<(), StateError> {
        Ok(())
    }
}

/// An exported [`MemoryStateStore`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStateExport {
    /// Capacity.
    pub cap: usize,
    /// `(namespace, key, value)`, least recently used first.
    pub entries: Vec<(String, String, String)>,
    /// Evictions so far.
    pub evicted: u64,
}

/// In-memory [`StateStore`] with a global capacity and least-recently-used eviction.
///
/// Evicting a first-seen value means that value can be reported as new again; the eviction
/// counter makes that visible.
#[derive(Clone, Debug)]
pub struct MemoryStateStore {
    map: LruMap<(String, String), String>,
    evicted: u64,
}

impl MemoryStateStore {
    /// Default capacity: one million entries.
    pub const DEFAULT_CAP: usize = 1_000_000;

    /// An empty store holding at most `cap` entries.
    pub fn new(cap: usize) -> Self {
        Self {
            map: LruMap::new(cap),
            evicted: 0,
        }
    }

    /// Exports every entry (for persistence alongside an engine snapshot).
    pub fn export(&self) -> MemoryStateExport {
        MemoryStateExport {
            cap: self.map.cap(),
            entries: self
                .map
                .keys_lru()
                .filter_map(|k| {
                    self.map
                        .peek(k)
                        .map(|v| (k.0.clone(), k.1.clone(), v.clone()))
                })
                .collect(),
            evicted: self.evicted,
        }
    }

    /// Rebuilds a store from an export.
    pub fn import(e: MemoryStateExport) -> Self {
        let mut s = Self::new(e.cap);
        for (ns, k, v) in e.entries {
            if s.map.insert((ns, k), v).is_some() {
                s.evicted += 1;
            }
        }
        s.evicted = s.evicted.saturating_add(e.evicted);
        s
    }
}

impl Default for MemoryStateStore {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CAP)
    }
}

impl StateStore for MemoryStateStore {
    fn insert_if_absent(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<bool, StateError> {
        let k = (namespace.to_owned(), key.to_owned());
        if self.map.get_mut(&k).is_some() {
            return Ok(false);
        }
        if self.map.insert(k, value.to_owned()).is_some() {
            self.evicted += 1;
        }
        Ok(true)
    }

    fn get(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError> {
        Ok(self
            .map
            .get_mut(&(namespace.to_owned(), key.to_owned()))
            .map(|v| v.clone()))
    }

    fn put(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<Option<String>, StateError> {
        let k = (namespace.to_owned(), key.to_owned());
        let prev = self.map.peek(&k).cloned();
        if self.map.insert(k, value.to_owned()).is_some() {
            self.evicted += 1;
        }
        Ok(prev)
    }

    fn remove(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError> {
        Ok(self.map.remove(&(namespace.to_owned(), key.to_owned())))
    }

    fn clear_namespace(&mut self, namespace: &str) -> Result<u64, StateError> {
        Ok(self.map.retain(|(ns, _), _| ns != namespace) as u64)
    }

    fn stats(&self) -> StateStoreStats {
        StateStoreStats {
            entries: self.map.len() as u64,
            evicted: self.evicted,
        }
    }

    fn snapshot_entries(&self) -> Option<MemoryStateExport> {
        Some(self.export())
    }

    fn restore_entries(&mut self, entries: MemoryStateExport) -> Result<(), StateError> {
        let cap = self.map.cap();
        *self = MemoryStateStore::import(entries);
        self.evicted += self.map.set_cap(cap) as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_semantics() {
        let mut s = MemoryStateStore::new(2);
        assert!(s.insert_if_absent("a", "k1", "1").unwrap());
        assert!(!s.insert_if_absent("a", "k1", "2").unwrap());
        assert_eq!(s.get("a", "k1").unwrap().as_deref(), Some("1"));
        assert_eq!(s.put("a", "k1", "3").unwrap().as_deref(), Some("1"));
        assert!(s.insert_if_absent("b", "k", "x").unwrap());
        assert!(s.insert_if_absent("c", "k", "y").unwrap());
        assert_eq!(s.stats().evicted, 1);
        assert_eq!(s.stats().entries, 2);
        let back = MemoryStateStore::import(s.export());
        assert_eq!(back.stats(), s.stats());
        let mut back = back;
        assert_eq!(back.clear_namespace("c").unwrap(), 1);
        assert_eq!(back.remove("b", "k").unwrap().as_deref(), Some("x"));
    }
}
