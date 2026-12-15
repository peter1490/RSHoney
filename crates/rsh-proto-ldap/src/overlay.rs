//! Per-principal write overlay: what an accepted honey account added, changed or deleted.
//!
//! The overlay is never applied to the shared directory. Each principal sees its own changes
//! on later reads (also on later connections, since the caller keeps one overlay per decoy),
//! and nobody else does. Every principal's overlay is bounded in entries and bytes, and the
//! number of principals is bounded too.

use indexmap::IndexMap;
use parking_lot::Mutex;

use crate::store::Entry;

/// State of one DN in a principal's overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayEntry {
    /// The entry was deleted (or renamed away).
    Deleted,
    /// The entry as the principal now sees it (added or modified).
    Present(Entry),
}

impl OverlayEntry {
    fn bytes(&self) -> usize {
        match self {
            OverlayEntry::Deleted => 64,
            OverlayEntry::Present(e) => e.approx_bytes(),
        }
    }
}

/// A principal's view: normalised DN → state, in the order first written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrincipalView {
    pub entries: IndexMap<String, OverlayEntry>,
    bytes: usize,
}

impl PrincipalView {
    /// State of `ndn`, if the principal changed it.
    pub fn get(&self, ndn: &str) -> Option<&OverlayEntry> {
        self.entries.get(ndn)
    }

    /// Entries the principal added (present in the overlay), in write order.
    pub fn present(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values().filter_map(|e| match e {
            OverlayEntry::Present(x) => Some(x),
            OverlayEntry::Deleted => None,
        })
    }

    /// Approximate size.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Bounds of the overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayLimits {
    pub max_entries_per_principal: u32,
    pub max_bytes_per_principal: usize,
    pub max_principals: u32,
}

/// Why a write did not fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OverlayError {
    #[error("principal overlay full")]
    Full,
    #[error("too many principals")]
    TooManyPrincipals,
}

/// The overlay of one decoy.
#[derive(Debug, Default)]
pub struct WriteOverlay {
    inner: Mutex<IndexMap<String, PrincipalView>>,
}

impl WriteOverlay {
    /// An empty overlay.
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of `principal`'s view (empty if it never wrote). Bounded by the limits.
    pub fn view(&self, principal: &str) -> PrincipalView {
        self.inner
            .lock()
            .get(principal)
            .cloned()
            .unwrap_or_default()
    }

    /// Records `state` for `ndn` in `principal`'s view, within `limits`. All-or-nothing
    /// for the batch.
    pub fn put(
        &self,
        principal: &str,
        batch: Vec<(String, OverlayEntry)>,
        limits: OverlayLimits,
    ) -> Result<(), OverlayError> {
        let mut g = self.inner.lock();
        if !g.contains_key(principal) && g.len() >= limits.max_principals as usize {
            return Err(OverlayError::TooManyPrincipals);
        }
        let view = g.entry(principal.to_owned()).or_default();
        let mut trial = view.clone();
        for (ndn, state) in batch {
            let add = state.bytes() + ndn.len();
            if let Some(old) = trial.entries.get(&ndn) {
                trial.bytes = trial.bytes.saturating_sub(old.bytes() + ndn.len());
            }
            trial.bytes = trial.bytes.saturating_add(add);
            trial.entries.insert(ndn, state);
        }
        if trial.entries.len() > limits.max_entries_per_principal as usize
            || trial.bytes > limits.max_bytes_per_principal
        {
            return Err(OverlayError::Full);
        }
        *view = trial;
        Ok(())
    }

    /// Number of principals with an overlay.
    pub fn principals(&self) -> usize {
        self.inner.lock().len()
    }
}
