//! Per-principal write overlay: what an accepted honey account added, changed or deleted.
//!
//! The overlay is never applied to the shared directory. Each principal sees its own changes
//! on later reads (also on later connections, since the caller keeps one overlay per decoy),
//! and nobody else does. Every principal's overlay is bounded in entries and bytes, and the
//! number of principals is bounded too.
//!
//! Every accepted write is also recorded in a bounded per-principal change log, which
//! persistent searches and content synchronisation read; waiters are woken on each change.

use std::collections::VecDeque;

use indexmap::IndexMap;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::store::Entry;

/// Changes kept per principal; older ones are dropped (a content-sync cookie that predates
/// them asks for a full refresh).
pub const MAX_CHANGES_PER_PRINCIPAL: usize = 256;

/// Kind of a recorded change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Add,
    Delete,
    Modify,
    ModifyDn,
}

impl ChangeKind {
    /// Persistent-search change type (draft-ietf-ldapext-psearch): 1, 2, 4 or 8.
    pub fn psearch_bit(self) -> i64 {
        match self {
            ChangeKind::Add => 1,
            ChangeKind::Delete => 2,
            ChangeKind::Modify => 4,
            ChangeKind::ModifyDn => 8,
        }
    }
}

/// One recorded change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeRecord {
    /// Sequence number, increasing per principal from 1.
    pub seq: u64,
    pub kind: ChangeKind,
    /// Normalised DN of the entry after the change (before it, for a delete).
    pub ndn: String,
    /// The entry after the change (before it, for a delete).
    pub entry: Entry,
    /// Display DN before a modify-DN.
    pub previous_dn: Option<String>,
}

/// A change to record with a write batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeNote {
    pub kind: ChangeKind,
    pub ndn: String,
    pub entry: Entry,
    pub previous_dn: Option<String>,
}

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

/// A principal's change log, bounded in records and bytes.
#[derive(Clone, Debug, Default)]
struct ChangeLog {
    seq: u64,
    bytes: usize,
    changes: VecDeque<ChangeRecord>,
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
    logs: Mutex<IndexMap<String, ChangeLog>>,
    changed: Notify,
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
        self.put_noted(principal, batch, limits, Vec::new())
    }

    /// Like [`WriteOverlay::put`], and records `notes` in the principal's change log, then
    /// wakes the waiters of [`WriteOverlay::changed`].
    pub fn put_noted(
        &self,
        principal: &str,
        batch: Vec<(String, OverlayEntry)>,
        limits: OverlayLimits,
        notes: Vec<ChangeNote>,
    ) -> Result<(), OverlayError> {
        let recorded = !notes.is_empty();
        self.commit(principal, batch, limits, notes)?;
        if recorded {
            self.changed.notify_waiters();
        }
        Ok(())
    }

    /// Resolves when a change is recorded after the call (see [`Notify::notified`]).
    pub fn changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }

    fn commit(
        &self,
        principal: &str,
        batch: Vec<(String, OverlayEntry)>,
        limits: OverlayLimits,
        notes: Vec<ChangeNote>,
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
        if !notes.is_empty() {
            let mut logs = self.logs.lock();
            let log = logs.entry(principal.to_owned()).or_default();
            for n in notes {
                log.seq = log.seq.saturating_add(1);
                let size = n.entry.approx_bytes() + n.ndn.len();
                log.bytes = log.bytes.saturating_add(size);
                log.changes.push_back(ChangeRecord {
                    seq: log.seq,
                    kind: n.kind,
                    ndn: n.ndn,
                    entry: n.entry,
                    previous_dn: n.previous_dn,
                });
                while log.changes.len() > MAX_CHANGES_PER_PRINCIPAL
                    || (log.bytes > limits.max_bytes_per_principal && log.changes.len() > 1)
                {
                    if let Some(old) = log.changes.pop_front() {
                        log.bytes = log
                            .bytes
                            .saturating_sub(old.entry.approx_bytes() + old.ndn.len());
                    }
                }
            }
        }
        Ok(())
    }

    /// Sequence number of `principal`'s latest change (0: none).
    pub fn seq(&self, principal: &str) -> u64 {
        self.logs.lock().get(principal).map_or(0, |l| l.seq)
    }

    /// `principal`'s recorded changes after `seq`, oldest first, and whether some changes
    /// after `seq` were already dropped from the log.
    pub fn changes_since(&self, principal: &str, seq: u64) -> (Vec<ChangeRecord>, bool) {
        let logs = self.logs.lock();
        let Some(log) = logs.get(principal) else {
            return (Vec::new(), false);
        };
        let lost = seq < log.seq
            && log
                .changes
                .front()
                .is_none_or(|c| c.seq > seq.saturating_add(1));
        let list = log
            .changes
            .iter()
            .filter(|c| c.seq > seq)
            .cloned()
            .collect();
        (list, lost)
    }

    /// Number of principals with an overlay.
    pub fn principals(&self) -> usize {
        self.inner.lock().len()
    }
}
