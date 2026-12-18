//! State a service keeps per decoy, across the decoy's versions.
//!
//! A decoy version is rebuilt whenever one of its documents changes, but some of what a real
//! server keeps lives as long as the server process: MySQL's connection counter and its
//! `caching_sha2_password` cache, the number of FTP clients connected. A service keeps such
//! state in the node's [`DecoyScope`] under the decoy id and a name of its own, so that a
//! rebuild does not reset it (a reset is itself fingerprintable: connection ids that jump
//! back to the start). Entries of decoys the desired state no longer lists are dropped at
//! the next reconcile ([`DecoyScope::retain`]).

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;

/// Most entries kept at once (decoys × names); beyond, the oldest entry is dropped.
pub const MAX_ENTRIES: usize = 16_384;

type Entry = (u64, Arc<dyn Any + Send + Sync>);

/// Per-decoy state shared by every version of a decoy on this node.
#[derive(Default)]
pub struct DecoyScope {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    next: u64,
    map: HashMap<(String, &'static str), Entry>,
}

impl std::fmt::Debug for DecoyScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoyScope")
            .field("entries", &self.inner.lock().map.len())
            .finish()
    }
}

impl DecoyScope {
    /// An empty scope.
    pub fn new() -> Self {
        Self::default()
    }

    /// The value kept for (`decoy`, `name`), created by `init` on first use. A value of
    /// another type under the same name is replaced.
    pub fn get_or_insert_with<T, F>(&self, decoy: &str, name: &'static str, init: F) -> Arc<T>
    where
        T: Any + Send + Sync,
        F: FnOnce() -> T,
    {
        let mut g = self.inner.lock();
        let key = (decoy.to_owned(), name);
        if let Some((_, v)) = g.map.get(&key)
            && let Ok(t) = Arc::clone(v).downcast::<T>()
        {
            return t;
        }
        let value = Arc::new(init());
        let order = g.next;
        g.next = g.next.wrapping_add(1);
        g.map.insert(
            key,
            (order, Arc::clone(&value) as Arc<dyn Any + Send + Sync>),
        );
        if g.map.len() > MAX_ENTRIES
            && let Some(oldest) = g
                .map
                .iter()
                .min_by_key(|(_, (o, _))| *o)
                .map(|(k, _)| k.clone())
        {
            g.map.remove(&oldest);
        }
        value
    }

    /// Drops the entries of decoys `live` does not accept.
    pub fn retain(&self, live: impl Fn(&str) -> bool) {
        self.inner.lock().map.retain(|(d, _), _| live(d));
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.inner.lock().map.len()
    }

    /// Whether nothing is kept.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[test]
    fn one_value_per_decoy_and_name_until_retained_away() {
        let s = DecoyScope::new();
        let a = s.get_or_insert_with("d1", "count", || AtomicU32::new(7));
        a.fetch_add(1, Ordering::Relaxed);
        let again = s.get_or_insert_with("d1", "count", || AtomicU32::new(0));
        assert_eq!(again.load(Ordering::Relaxed), 8);
        let other = s.get_or_insert_with("d2", "count", || AtomicU32::new(0));
        assert_eq!(other.load(Ordering::Relaxed), 0);
        // Another type under the same name replaces the value.
        let text = s.get_or_insert_with("d1", "count", || String::from("x"));
        assert_eq!(text.as_str(), "x");
        s.retain(|d| d == "d2");
        assert_eq!(s.len(), 1);
        let fresh = s.get_or_insert_with("d1", "count", || AtomicU32::new(1));
        assert_eq!(fresh.load(Ordering::Relaxed), 1);
    }
}
