//! Long-lived rule state behind a trait: what first-seen rules remember.
//!
//! The engine calls the store synchronously from `process`. A networked store (key-value
//! service, database) sits behind [`CachedStateStore`]: a bounded local cache that answers
//! the engine at memory speed and keeps an ordered log of writes. The writes reach the
//! database either through a synchronous [`StateBackend`] (read-through on a cache miss,
//! batched [`StateStore::flush`]) or through the caller's own asynchronous client
//! ([`StateStore::take_writes`] / [`StateStore::requeue_writes`], warm start with
//! [`StateStore::warm`]).
//!
//! [`export_store`] and [`import_store`] move the content of any store that can enumerate
//! its keys ([`StateStore::scan`]) into a serialisable [`StateExport`] and back.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Bound;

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
    /// Up to `limit` entries `(key, value)` of `namespace` whose key sorts after `after`, in
    /// key order. `Ok(None)` when the store cannot enumerate its keys (the default).
    fn scan(
        &mut self,
        _namespace: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<Option<Vec<(String, String)>>, StateError> {
        Ok(None)
    }
    /// Loads known entries (for example read from a database at start) without treating
    /// them as new writes. Returns how many were loaded. The default writes them with
    /// [`StateStore::put`].
    fn warm(&mut self, namespace: &str, entries: Vec<(String, String)>) -> Result<u64, StateError> {
        let mut n = 0u64;
        for (k, v) in entries {
            self.put(namespace, &k, &v)?;
            n += 1;
        }
        Ok(n)
    }
    /// Takes up to `max` writes not yet persisted, oldest first, for the caller to persist
    /// (asynchronously). Stores that persist on their own return none (the default).
    fn take_writes(&mut self, _max: usize) -> Vec<StateWrite> {
        Vec::new()
    }
    /// Puts back writes taken with [`StateStore::take_writes`] that could not be persisted;
    /// they are retried first. The default drops them.
    fn requeue_writes(&mut self, _writes: Vec<StateWrite>) {}
    /// Writes not yet persisted.
    fn pending_writes(&self) -> usize {
        0
    }
    /// Persists pending writes through the store's own backend, if any. Returns how many
    /// were written.
    fn flush(&mut self) -> Result<u64, StateError> {
        Ok(0)
    }
}

/// One change to persist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum StateWrite {
    /// Set `key` to `value`.
    Put {
        /// Namespace.
        namespace: String,
        /// Key.
        key: String,
        /// Value.
        value: String,
    },
    /// Remove `key`.
    Remove {
        /// Namespace.
        namespace: String,
        /// Key.
        key: String,
    },
    /// Remove every key of a namespace.
    ClearNamespace {
        /// Namespace.
        namespace: String,
    },
}

/// A database or key-value service reached synchronously (fast local service, or a client
/// that blocks briefly). Used by [`CachedStateStore`] for cache misses and flushes.
pub trait StateBackend: Send {
    /// Reads one value.
    fn load(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError>;
    /// Applies writes, in order, atomically if the backend can.
    fn apply(&mut self, writes: &[StateWrite]) -> Result<(), StateError>;
    /// Enumerates a namespace (see [`StateStore::scan`]); `Ok(None)` when unsupported.
    fn scan(
        &mut self,
        _namespace: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<Option<Vec<(String, String)>>, StateError> {
        Ok(None)
    }
}

/// Settings of a [`CachedStateStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    /// Keys cached (least recently used evicted).
    pub capacity: usize,
    /// Writes waiting to be persisted. When full, a backend is flushed synchronously; without
    /// one (or when the flush fails) the oldest write is dropped and counted.
    pub max_pending: usize,
    /// Apply every write to the backend immediately instead of batching.
    pub write_through: bool,
    /// Remember that a key is absent after a backend miss.
    pub cache_misses: bool,
    /// Writes applied per backend call when flushing.
    pub flush_batch: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            capacity: 100_000,
            max_pending: 100_000,
            write_through: false,
            cache_misses: true,
            flush_batch: 1_000,
        }
    }
}

/// Counters of a [`CachedStateStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Lookups answered by the cache.
    pub hits: u64,
    /// Lookups the cache could not answer.
    pub misses: u64,
    /// Backend reads.
    pub backend_loads: u64,
    /// Backend failures (reads and writes).
    pub backend_errors: u64,
    /// Writes persisted through the backend.
    pub flushed: u64,
    /// Writes taken by the caller.
    pub taken: u64,
    /// Writes dropped because the pending log was full.
    pub pending_dropped: u64,
    /// Cache entries evicted.
    pub evicted: u64,
}

/// A bounded cache in front of a slow store, with an ordered log of pending writes.
///
/// Reads are answered from the cache, then from writes not yet persisted, then (when a
/// [`StateBackend`] is attached) from the backend. Without a backend the cache is the only
/// copy until the caller persists the writes it takes with [`StateStore::take_writes`];
/// after a cold start, [`StateStore::warm`] reloads what the database holds.
pub struct CachedStateStore {
    cache: LruMap<(String, String), Option<String>>,
    backend: Option<Box<dyn StateBackend>>,
    pending: VecDeque<StateWrite>,
    overlay: BTreeMap<(String, String), Option<String>>,
    cleared: BTreeSet<String>,
    cfg: CacheConfig,
    stats: CacheStats,
}

impl std::fmt::Debug for CachedStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedStateStore")
            .field("cached", &self.cache.len())
            .field("pending", &self.pending.len())
            .field("backend", &self.backend.is_some())
            .field("stats", &self.stats)
            .finish()
    }
}

impl CachedStateStore {
    /// A cache without a backend: the caller persists writes ([`StateStore::take_writes`]).
    pub fn new(cfg: CacheConfig) -> Self {
        Self {
            cache: LruMap::new(cfg.capacity),
            backend: None,
            pending: VecDeque::new(),
            overlay: BTreeMap::new(),
            cleared: BTreeSet::new(),
            cfg,
            stats: CacheStats::default(),
        }
    }

    /// A cache in front of `backend` (read-through, batched or write-through writes).
    pub fn with_backend(cfg: CacheConfig, backend: Box<dyn StateBackend>) -> Self {
        let mut s = Self::new(cfg);
        s.backend = Some(backend);
        s
    }

    /// Counters.
    pub fn cache_stats(&self) -> CacheStats {
        self.stats
    }

    fn cache_insert(&mut self, k: (String, String), v: Option<String>) {
        if self.cache.insert(k, v).is_some() {
            self.stats.evicted = self.stats.evicted.saturating_add(1);
        }
    }

    fn lookup(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError> {
        let k = (namespace.to_owned(), key.to_owned());
        if let Some(v) = self.cache.get_mut(&k) {
            self.stats.hits = self.stats.hits.saturating_add(1);
            return Ok(v.clone());
        }
        self.stats.misses = self.stats.misses.saturating_add(1);
        if let Some(v) = self.overlay.get(&k) {
            let v = v.clone();
            self.cache_insert(k, v.clone());
            return Ok(v);
        }
        if self.cleared.contains(namespace) {
            return Ok(None);
        }
        let Some(b) = self.backend.as_mut() else {
            return Ok(None);
        };
        self.stats.backend_loads = self.stats.backend_loads.saturating_add(1);
        match b.load(namespace, key) {
            Ok(v) => {
                if v.is_some() || self.cfg.cache_misses {
                    self.cache_insert(k, v.clone());
                }
                Ok(v)
            }
            Err(e) => {
                self.stats.backend_errors = self.stats.backend_errors.saturating_add(1);
                Err(e)
            }
        }
    }

    fn rebuild_overlay(&mut self) {
        self.overlay.clear();
        self.cleared.clear();
        for w in &self.pending {
            match w {
                StateWrite::Put {
                    namespace,
                    key,
                    value,
                } => {
                    self.overlay
                        .insert((namespace.clone(), key.clone()), Some(value.clone()));
                }
                StateWrite::Remove { namespace, key } => {
                    self.overlay.insert((namespace.clone(), key.clone()), None);
                }
                StateWrite::ClearNamespace { namespace } => {
                    self.overlay.retain(|(ns, _), _| ns != namespace);
                    self.cleared.insert(namespace.clone());
                }
            }
        }
    }

    fn record(&mut self, w: StateWrite) {
        match &w {
            StateWrite::Put {
                namespace,
                key,
                value,
            } => {
                self.overlay
                    .insert((namespace.clone(), key.clone()), Some(value.clone()));
            }
            StateWrite::Remove { namespace, key } => {
                self.overlay.insert((namespace.clone(), key.clone()), None);
            }
            StateWrite::ClearNamespace { namespace } => {
                let ns = namespace.clone();
                self.overlay.retain(|(n, _), _| *n != ns);
                self.cleared.insert(ns);
            }
        }
        if self.cfg.write_through
            && let Some(b) = self.backend.as_mut()
        {
            match b.apply(std::slice::from_ref(&w)) {
                Ok(()) => {
                    self.stats.flushed = self.stats.flushed.saturating_add(1);
                    if self.pending.is_empty() {
                        self.overlay.clear();
                        self.cleared.clear();
                    }
                    return;
                }
                Err(e) => {
                    self.stats.backend_errors = self.stats.backend_errors.saturating_add(1);
                    tracing::warn!(error = %e, "state backend write failed; queued");
                }
            }
        }
        if self.pending.len() >= self.cfg.max_pending.max(1) {
            if self.backend.is_some() && self.flush_pending().is_ok() {
                // Flushed: room again.
            } else if self.pending.pop_front().is_some() {
                self.stats.pending_dropped = self.stats.pending_dropped.saturating_add(1);
            }
        }
        self.pending.push_back(w);
        if self.overlay.len() > self.cfg.max_pending.max(1).saturating_mul(2) {
            self.rebuild_overlay();
        }
    }

    fn flush_pending(&mut self) -> Result<u64, StateError> {
        let Some(b) = self.backend.as_mut() else {
            return Ok(0);
        };
        let batch = self.cfg.flush_batch.max(1);
        let mut n = 0u64;
        while !self.pending.is_empty() {
            let take = batch.min(self.pending.len());
            let chunk: Vec<StateWrite> = self.pending.iter().take(take).cloned().collect();
            if let Err(e) = b.apply(&chunk) {
                self.stats.backend_errors = self.stats.backend_errors.saturating_add(1);
                return Err(e);
            }
            self.pending.drain(..take);
            n += take as u64;
            self.stats.flushed = self.stats.flushed.saturating_add(take as u64);
        }
        self.overlay.clear();
        self.cleared.clear();
        Ok(n)
    }
}

impl StateStore for CachedStateStore {
    fn insert_if_absent(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<bool, StateError> {
        if self.lookup(namespace, key)?.is_some() {
            return Ok(false);
        }
        self.cache_insert(
            (namespace.to_owned(), key.to_owned()),
            Some(value.to_owned()),
        );
        self.record(StateWrite::Put {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
            value: value.to_owned(),
        });
        Ok(true)
    }

    fn get(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError> {
        self.lookup(namespace, key)
    }

    fn put(
        &mut self,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> Result<Option<String>, StateError> {
        let prev = self.lookup(namespace, key)?;
        self.cache_insert(
            (namespace.to_owned(), key.to_owned()),
            Some(value.to_owned()),
        );
        self.record(StateWrite::Put {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
            value: value.to_owned(),
        });
        Ok(prev)
    }

    fn remove(&mut self, namespace: &str, key: &str) -> Result<Option<String>, StateError> {
        let prev = self.lookup(namespace, key)?;
        self.cache_insert((namespace.to_owned(), key.to_owned()), None);
        self.record(StateWrite::Remove {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
        });
        Ok(prev)
    }

    fn clear_namespace(&mut self, namespace: &str) -> Result<u64, StateError> {
        let n = self
            .cache
            .retain(|(ns, _), v| ns != namespace || v.is_none());
        self.cache.retain(|(ns, _), _| ns != namespace);
        self.record(StateWrite::ClearNamespace {
            namespace: namespace.to_owned(),
        });
        Ok(n as u64)
    }

    fn stats(&self) -> StateStoreStats {
        StateStoreStats {
            entries: self.cache.iter().filter(|(_, v)| v.is_some()).count() as u64,
            evicted: self.stats.evicted,
        }
    }

    fn snapshot_entries(&self) -> Option<MemoryStateExport> {
        if self.backend.is_some() {
            return None;
        }
        Some(MemoryStateExport {
            cap: self.cache.cap(),
            entries: self
                .cache
                .keys_lru()
                .filter_map(|k| {
                    self.cache
                        .peek(k)
                        .and_then(|v| v.as_ref())
                        .map(|v| (k.0.clone(), k.1.clone(), v.clone()))
                })
                .collect(),
            evicted: self.stats.evicted,
        })
    }

    fn restore_entries(&mut self, entries: MemoryStateExport) -> Result<(), StateError> {
        if self.backend.is_some() {
            return Ok(());
        }
        self.cache = LruMap::new(self.cfg.capacity);
        for (ns, k, v) in entries.entries {
            self.cache_insert((ns, k), Some(v));
        }
        self.stats.evicted = self.stats.evicted.saturating_add(entries.evicted);
        Ok(())
    }

    fn scan(
        &mut self,
        namespace: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Option<Vec<(String, String)>>, StateError> {
        if self.backend.is_some() {
            self.flush_pending()?;
            return match self.backend.as_mut() {
                Some(b) => b.scan(namespace, after, limit),
                None => Ok(None),
            };
        }
        Ok(Some(scan_lru(
            &self.cache,
            namespace,
            after,
            limit,
            |v: &Option<String>| v.clone(),
        )))
    }

    fn warm(&mut self, namespace: &str, entries: Vec<(String, String)>) -> Result<u64, StateError> {
        let mut n = 0u64;
        for (k, v) in entries {
            let key = (namespace.to_owned(), k);
            if self.overlay.contains_key(&key) {
                continue; // a newer local write wins
            }
            self.cache_insert(key, Some(v));
            n += 1;
        }
        Ok(n)
    }

    fn take_writes(&mut self, max: usize) -> Vec<StateWrite> {
        let take = max.min(self.pending.len());
        let out: Vec<StateWrite> = self.pending.drain(..take).collect();
        self.stats.taken = self.stats.taken.saturating_add(out.len() as u64);
        if self.pending.is_empty() {
            self.overlay.clear();
            self.cleared.clear();
        }
        out
    }

    fn requeue_writes(&mut self, writes: Vec<StateWrite>) {
        for w in writes.into_iter().rev() {
            if self.pending.len() >= self.cfg.max_pending.max(1) {
                self.stats.pending_dropped = self.stats.pending_dropped.saturating_add(1);
                continue;
            }
            self.pending.push_front(w);
        }
        self.rebuild_overlay();
    }

    fn pending_writes(&self) -> usize {
        self.pending.len()
    }

    fn flush(&mut self) -> Result<u64, StateError> {
        self.flush_pending()
    }
}

fn scan_lru<V>(
    map: &LruMap<(String, String), V>,
    namespace: &str,
    after: Option<&str>,
    limit: usize,
    value: impl Fn(&V) -> Option<String>,
) -> Vec<(String, String)> {
    let start_key = (namespace.to_owned(), after.unwrap_or("").to_owned());
    let start = if after.is_some() {
        Bound::Excluded(&start_key)
    } else {
        Bound::Included(&start_key)
    };
    map.range_from(start)
        .take_while(|((ns, _), _)| ns == namespace)
        .filter_map(|((_, k), v)| value(v).map(|v| (k.clone(), v)))
        .take(limit)
        .collect()
}

/// Format version of [`StateExport`].
pub const STATE_EXPORT_FORMAT: u32 = 1;

/// The content of some namespaces of a store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateExport {
    /// Format version.
    pub format: u32,
    /// Entries `(key, value)` per namespace, in key order.
    pub namespaces: BTreeMap<String, Vec<(String, String)>>,
    /// True when the export stopped at its entry limit.
    pub truncated: bool,
}

/// How [`import_store`] treats existing keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Keep existing values; add the missing keys.
    #[default]
    Merge,
    /// Overwrite existing values.
    Overwrite,
    /// Clear each exported namespace first.
    Replace,
}

/// What an import did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Values written.
    pub written: u64,
    /// Values kept because the key existed (merge).
    pub skipped: u64,
    /// Keys removed by `replace`.
    pub cleared: u64,
}

/// Exports `namespaces` of `store`, `page` entries per scan, at most `max_entries` in all.
/// Fails when the store cannot enumerate its keys.
pub fn export_store(
    store: &mut dyn StateStore,
    namespaces: &[String],
    page: usize,
    max_entries: usize,
) -> Result<StateExport, StateError> {
    let page = page.clamp(1, 100_000);
    let mut out = StateExport {
        format: STATE_EXPORT_FORMAT,
        ..StateExport::default()
    };
    let mut total = 0usize;
    for ns in namespaces {
        let mut after: Option<String> = None;
        let mut entries: Vec<(String, String)> = Vec::new();
        loop {
            if total >= max_entries {
                out.truncated = true;
                break;
            }
            let want = page.min(max_entries - total);
            let Some(batch) = store.scan(ns, after.as_deref(), want)? else {
                return Err(StateError(
                    "this store cannot enumerate its keys (StateStore::scan)".into(),
                ));
            };
            let n = batch.len();
            total += n;
            after = batch.last().map(|(k, _)| k.clone());
            entries.extend(batch);
            if n < want {
                break;
            }
        }
        out.namespaces.insert(ns.clone(), entries);
        if out.truncated {
            break;
        }
    }
    Ok(out)
}

/// Writes an export into any store (only [`StateStore::insert_if_absent`],
/// [`StateStore::put`] and [`StateStore::clear_namespace`] are used).
pub fn import_store(
    store: &mut dyn StateStore,
    export: &StateExport,
    mode: ImportMode,
) -> Result<ImportReport, StateError> {
    if export.format != STATE_EXPORT_FORMAT {
        return Err(StateError(format!(
            "state export format {} is not supported (expected {STATE_EXPORT_FORMAT})",
            export.format
        )));
    }
    let mut r = ImportReport::default();
    for (ns, entries) in &export.namespaces {
        if mode == ImportMode::Replace {
            r.cleared = r.cleared.saturating_add(store.clear_namespace(ns)?);
        }
        for (k, v) in entries {
            match mode {
                ImportMode::Merge => {
                    if store.insert_if_absent(ns, k, v)? {
                        r.written += 1;
                    } else {
                        r.skipped += 1;
                    }
                }
                ImportMode::Overwrite | ImportMode::Replace => {
                    store.put(ns, k, v)?;
                    r.written += 1;
                }
            }
        }
    }
    Ok(r)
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

    fn scan(
        &mut self,
        namespace: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Option<Vec<(String, String)>>, StateError> {
        Ok(Some(scan_lru(&self.map, namespace, after, limit, |v| {
            Some(v.clone())
        })))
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
