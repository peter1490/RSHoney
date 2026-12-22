//! Per-principal write overlay: what an accepted honey account added, changed or deleted.
//!
//! The overlay is never applied to the shared directory. Each principal sees its own changes
//! on later reads (also on later connections, since the caller keeps one overlay per decoy),
//! and nobody else does. Every principal's overlay is bounded in entries and bytes, and the
//! number of principals is bounded too.
//!
//! Every accepted write is also recorded in a bounded per-principal change log, which
//! persistent searches and content synchronisation read; waiters are woken on each change.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::SystemTime;

use indexmap::IndexMap;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::dn;
use crate::eval::Meter;
use crate::store::{ConstructedRule, DirectoryStore, Entry, EntryId, MAX_TRANSITIVE_NODES};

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

/// Whether `ndn` has children for a principal with `view`.
pub(crate) fn has_children(
    store: &dyn DirectoryStore,
    view: Option<&PrincipalView>,
    ndn: &str,
) -> bool {
    has_stored_children(store, view, ndn)
        || view.is_some_and(|v| {
            v.entries
                .iter()
                .any(|(k, s)| matches!(s, OverlayEntry::Present(_)) && dn::split_first(k).1 == ndn)
        })
}

/// Whether a stored child of `ndn` is left in `view`.
fn has_stored_children(
    store: &dyn DirectoryStore,
    view: Option<&PrincipalView>,
    ndn: &str,
) -> bool {
    let Some(id) = store.lookup(ndn) else {
        return false;
    };
    store.children(id).into_iter().any(|c| {
        store.entry(c).is_some_and(|e| {
            !view.is_some_and(|v| matches!(v.get(&e.ndn), Some(OverlayEntry::Deleted)))
        })
    })
}

/// Target DN to the DNs of a principal's entries naming it.
type Reverse = HashMap<String, Vec<Vec<u8>>>;

/// What one request has worked out about a principal's view, so that it is worked out once
/// however many entries the request examines.
#[derive(Debug, Default)]
pub(crate) struct ViewCache {
    /// Per back-link rule.
    backlinks: RefCell<HashMap<usize, Reverse>>,
    /// DNs under which the view holds an entry.
    parents: OnceCell<HashSet<String>>,
}

/// The directory as one request sees it, and the budget that seeing it is charged to.
pub(crate) struct Sight<'a> {
    pub store: &'a dyn DirectoryStore,
    pub view: Option<&'a PrincipalView>,
    pub cache: &'a ViewCache,
    pub meter: &'a Meter,
    pub now: SystemTime,
}

fn has_class(e: &Entry, class: &str) -> bool {
    e.get("objectclass").is_some_and(|a| {
        a.values
            .iter()
            .any(|v| v.bytes.eq_ignore_ascii_case(class.as_bytes()))
    })
}

/// The entry `ndn` as a principal with `view` sees it, with its stored id.
fn seen<'a>(
    store: &'a dyn DirectoryStore,
    view: Option<&'a PrincipalView>,
    ndn: &str,
) -> Option<(&'a Entry, Option<EntryId>)> {
    let id = store.lookup(ndn);
    match view.and_then(|v| v.get(ndn)) {
        Some(OverlayEntry::Deleted) => None,
        Some(OverlayEntry::Present(e)) => Some((e, id)),
        None => store.entry(id?).map(|e| (e, id)),
    }
}

/// Values of constructed rule `rule` for `entry` (`id` when its DN is a stored one), as a
/// principal with a write overlay sees the directory: its own writes change back-links,
/// chains, children, DNs and class-dependent values like any other change.
///
/// Every entry visited and every value normalised is charged to the request's meter. When
/// the budget runs out the answer is incomplete, and the meter says so from then on.
pub(crate) fn constructed_in_view(
    sight: &Sight<'_>,
    entry: &Entry,
    id: Option<EntryId>,
    rule: usize,
) -> Vec<Vec<u8>> {
    let Sight {
        store, meter, now, ..
    } = *sight;
    let Some(r) = store.constructed_rules().get(rule) else {
        return Vec::new();
    };
    let view = sight.view.filter(|v| !v.entries.is_empty());
    // Nothing written: the store's own (indexed) answer. Chains are walked here either way,
    // so that every step of the walk is counted.
    if view.is_none() && !matches!(r, ConstructedRule::Transitive { .. }) {
        let out = id
            .map(|id| store.constructed_values(id, rule, now))
            .unwrap_or_default();
        // An exhausted meter is seen by the caller.
        let _ = meter.charge(out.len() as u64);
        return out;
    }
    match r {
        ConstructedRule::Dn { .. } => vec![entry.dn.as_bytes().to_vec()],
        ConstructedRule::Value {
            value,
            object_class,
            ..
        } => {
            if object_class.as_ref().is_some_and(|c| !has_class(entry, c)) {
                return Vec::new();
            }
            vec![value.render(now)]
        }
        ConstructedRule::HasSubordinates {
            true_value,
            false_value,
            except_object_class,
            ..
        } => {
            if except_object_class
                .as_ref()
                .is_some_and(|c| has_class(entry, c))
            {
                return Vec::new();
            }
            let has = has_stored_children(store, view, &entry.ndn)
                || view.is_some_and(|v| {
                    sight
                        .cache
                        .parents
                        .get_or_init(|| parents_of(v, meter))
                        .contains(&*entry.ndn)
                });
            vec![
                if has { true_value } else { false_value }
                    .as_bytes()
                    .to_vec(),
            ]
        }
        ConstructedRule::BackLink { forward, .. } => {
            let Some(view) = view else {
                return Vec::new();
            };
            let schema = store.schema();
            let mut out: Vec<Vec<u8>> = Vec::new();
            // Stored entries naming this one, unless the principal changed them.
            if let Some(id) = id {
                for source in store.constructed_values(id, rule, now) {
                    if meter.value(&source).is_err() {
                        return out;
                    }
                    let changed = schema
                        .normalize_dn(&source)
                        .is_ok_and(|n| view.get(&n).is_some());
                    if !changed {
                        out.push(source);
                    }
                }
            }
            // The principal's versions, from the reverse of what they name.
            let mut backlinks = sight.cache.backlinks.borrow_mut();
            let reverse = backlinks
                .entry(rule)
                .or_insert_with(|| reverse_of(store, view, &schema.canonical(forward), meter));
            if let Some(sources) = reverse.get(&*entry.ndn)
                && meter.charge(sources.len() as u64).is_ok()
            {
                out.extend_from_slice(sources);
            }
            out
        }
        ConstructedRule::Transitive {
            via,
            collect,
            max_depth,
            include_self,
            ..
        } => {
            let schema = store.schema();
            let via = schema.canonical(via);
            let collect = schema.canonical(collect);
            // Stored values, then those of the non-transitive rules of the same attribute.
            let values_of = |e: &Entry, id: Option<EntryId>, key: &str| {
                let mut out: Vec<Vec<u8>> = e
                    .get(key)
                    .map(|a| a.values.iter().map(|v| v.bytes.to_vec()).collect())
                    .unwrap_or_default();
                for (i, r) in store.constructed_rules().iter().enumerate() {
                    if !matches!(r, ConstructedRule::Transitive { .. })
                        && schema.canonical(r.attribute()) == key
                    {
                        out.extend(constructed_in_view(sight, e, id, i));
                    }
                }
                out
            };
            let mut visited: HashSet<String> = HashSet::new();
            visited.insert(entry.ndn.to_string());
            let mut queue: VecDeque<(&Entry, Option<EntryId>, u32)> = VecDeque::new();
            queue.push_back((entry, id, 0));
            let mut out = Vec::new();
            while let Some((e, id, depth)) = queue.pop_front() {
                if meter.charge(1).is_err() {
                    break;
                }
                if depth > 0 || *include_self {
                    out.extend(values_of(e, id, &collect));
                }
                if depth >= *max_depth || visited.len() >= MAX_TRANSITIVE_NODES {
                    continue;
                }
                for v in values_of(e, id, &via) {
                    if meter.value(&v).is_err() {
                        break;
                    }
                    if let Ok(t) = schema.normalize_dn(&v)
                        && visited.len() < MAX_TRANSITIVE_NODES
                        && !visited.contains(&t)
                        && let Some((next, nid)) = seen(store, view, &t)
                    {
                        visited.insert(t);
                        queue.push_back((next, nid, depth.saturating_add(1)));
                    }
                }
            }
            out
        }
    }
}

/// Which of the view's entries name each DN in their `key` values.
fn reverse_of(
    store: &dyn DirectoryStore,
    view: &PrincipalView,
    key: &str,
    meter: &Meter,
) -> HashMap<String, Vec<Vec<u8>>> {
    let schema = store.schema();
    let mut out: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    for source in view.present() {
        let Some(a) = source.get(key) else { continue };
        let dn = source.dn.as_bytes();
        for v in &a.values {
            if meter.value(&v.bytes).is_err() {
                return out;
            }
            if let Ok(target) = schema.normalize_dn(&v.bytes) {
                let sources = out.entry(target).or_default();
                if sources.last().is_none_or(|last| last != dn) {
                    sources.push(dn.to_vec());
                }
            }
        }
    }
    out
}

/// The DNs under which the view holds an entry.
fn parents_of(view: &PrincipalView, meter: &Meter) -> HashSet<String> {
    let mut out = HashSet::new();
    for (ndn, state) in &view.entries {
        if meter.charge(1).is_err() {
            break;
        }
        if matches!(state, OverlayEntry::Present(_)) {
            out.insert(dn::split_first(ndn).1.to_owned());
        }
    }
    out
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
