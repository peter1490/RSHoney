//! Rarity and source-behaviour state behind the [`NoveltyState`] trait.
//!
//! [`MemoryState`] keeps, under explicit caps:
//!
//! * per (product, template): count, first and last seen, distinct sources and decoys
//!   ([`DistinctCounter`]: exact to 32, then HyperLogLog, ±6.5%), source-class histogram,
//!   best score;
//! * per source: requests, distinct templates and decoys touched (breadth);
//! * per route: Welford baselines of field log-lengths.
//!
//! **Template eviction policy** (when `max_templates` is reached), in order:
//!
//! 1. entries *protected* by an active candidate are never chosen while any other entry
//!    exists;
//! 2. if one source (the *owner*, i.e. the first source of an entry) owns more than
//!    `max_share_per_source × max_templates` unprotected entries, its least recently seen entry
//!    is evicted — a single source flooding unique templates only evicts its own;
//! 3. otherwise the unprotected entry with the lowest best score, then the oldest last-seen,
//!    is evicted — a distributed flood of low-scoring junk goes before a rare high scorer;
//! 4. if every entry is protected, the lexicographically first is evicted (counted as
//!    `forced_evictions`; raise the cap if this happens).
//!
//! An evicted entry with at least `cms_min_count` hits leaves its count in a Count-Min sketch
//! so that a common template coming back is not mistaken for a rare one; single-hit flood
//! entries never enter the sketch, so a flood cannot inflate the counts of new templates.
//! Other history (first seen, sources) of an evicted entry is lost: a returning template looks
//! newer and rarer than it is, which errs towards raising, not hiding, candidates.
//!
//! Sources and routes are evicted least-recently-seen first. An evicted source looks narrow
//! again (it may score higher); an evicted route restarts its baselines.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::NoveltyError;
use crate::features::length::{LengthBaselines, LengthStats};
use crate::observation::{Millis, SourceClass};
use crate::sketch::{CountMin, DistinctCounter};

/// Version of [`StateSnapshot`].
pub const STATE_SNAPSHOT_VERSION: u32 = 1;

/// Caps of [`MemoryState`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StateLimits {
    /// (product, template) entries kept.
    pub max_templates: usize,
    /// Sources kept.
    pub max_sources: usize,
    /// Routes with length baselines kept.
    pub max_routes: usize,
    /// Length measures per route.
    pub max_fields_per_route: usize,
    /// Share of the template table one source may own before its own entries are evicted.
    pub max_share_per_source: f64,
    /// Count-Min width.
    pub cms_width: usize,
    /// Count-Min depth.
    pub cms_depth: usize,
    /// Hits an evicted template needs for its count to be remembered.
    pub cms_min_count: u64,
}

impl Default for StateLimits {
    fn default() -> Self {
        Self {
            max_templates: 100_000,
            max_sources: 100_000,
            max_routes: 10_000,
            max_fields_per_route: 32,
            max_share_per_source: 0.05,
            cms_width: 16_384,
            cms_depth: 4,
            cms_min_count: 3,
        }
    }
}

/// What the state knows about one template on one product.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TemplateView {
    /// Hits.
    pub count: u64,
    /// Distinct sources (estimate above 32).
    pub distinct_sources: u64,
    /// Distinct decoys (estimate above 32).
    pub distinct_decoys: u64,
    /// First hit.
    pub first_seen: Option<Millis>,
    /// Last hit.
    pub last_seen: Option<Millis>,
    /// Best score noted.
    pub max_score: f64,
    /// False when the figures come from the eviction sketch (count only) or nothing.
    pub in_table: bool,
}

/// What the state knows about one source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceView {
    /// Requests.
    pub requests: u64,
    /// Distinct templates touched (breadth).
    pub distinct_templates: u64,
    /// Distinct decoys touched.
    pub distinct_decoys: u64,
    /// First request.
    pub first_seen: Option<Millis>,
    /// Last request.
    pub last_seen: Option<Millis>,
}

/// One observation to record.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    /// When.
    pub at: Millis,
    /// Product.
    pub product: &'a str,
    /// Template id.
    pub template: &'a str,
    /// Source address.
    pub source: &'a str,
    /// Source class.
    pub source_class: SourceClass,
    /// Decoy.
    pub decoy: &'a str,
    /// Route id.
    pub route: &'a str,
    /// `(measure key, length)` pairs for the route baselines.
    pub lengths: &'a [(String, usize)],
}

/// Eviction and size counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCounters {
    /// Template entries held.
    pub templates: u64,
    /// Source entries held.
    pub sources: u64,
    /// Route entries held.
    pub routes: u64,
    /// Template entries evicted.
    pub template_evictions: u64,
    /// Of which taken from an oversharing source.
    pub overshare_evictions: u64,
    /// Of which forced (every entry protected).
    pub forced_evictions: u64,
    /// Source entries evicted.
    pub source_evictions: u64,
    /// Route entries evicted.
    pub route_evictions: u64,
}

/// Bounded rarity and behaviour state. Object-safe; implementations must be deterministic.
pub trait NoveltyState: Send {
    /// Figures for a template on a product.
    fn template(&self, product: &str, template: &str) -> TemplateView;
    /// Figures for a source.
    fn source(&self, source: &str) -> SourceView;
    /// Length baselines of a route.
    fn baselines(&self, route: &str) -> LengthBaselines;
    /// Records one observation.
    fn record(&mut self, rec: &Record<'_>);
    /// Notes the score an observation of this template received (retention priority).
    fn note_score(&mut self, product: &str, template: &str, score: f64);
    /// Protects (or releases) a template from eviction while a candidate is active.
    fn set_protected(&mut self, product: &str, template: &str, protected: bool);
    /// Sizes and eviction counters.
    fn counters(&self) -> StateCounters;
    /// Serialisable copy of the whole state.
    fn snapshot(&self) -> StateSnapshot;
    /// Hands over what was recorded since the last call (the *delta*, to be merged into a
    /// shared baseline with [`MemoryState::merge_snapshot`] or [`crate::Baseline`]) and starts
    /// again from empty. `None` when the implementation keeps no delta (the default).
    ///
    /// Only call it on a state layered over a baseline that will receive the delta: on its
    /// own, the state forgets its history.
    fn take_delta(&mut self) -> Option<StateSnapshot> {
        None
    }
}

/// What [`MemoryState::merge_snapshot`] changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReport {
    /// Template entries new to this state.
    pub templates_added: u64,
    /// Template entries combined with an existing one.
    pub templates_merged: u64,
    /// Source entries new to this state.
    pub sources_added: u64,
    /// Source entries combined with an existing one.
    pub sources_merged: u64,
    /// Route entries new to this state.
    pub routes_added: u64,
    /// Route entries combined with an existing one.
    pub routes_merged: u64,
    /// Length measures dropped because a route already held `max_fields_per_route`.
    pub fields_dropped: u64,
    /// Entries evicted afterwards to stay within this state's caps (templates, sources and
    /// routes together).
    pub evictions: u64,
}

/// One template entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TemplateEntry {
    /// First hit.
    pub first_seen: Millis,
    /// Last hit.
    pub last_seen: Millis,
    /// Hits.
    pub count: u64,
    /// Distinct sources.
    pub sources: DistinctCounter,
    /// Distinct decoys.
    pub decoys: DistinctCounter,
    /// Hits per source class.
    pub classes: BTreeMap<SourceClass, u64>,
    /// Best score × 1000.
    pub max_score_milli: i64,
    /// First source seen.
    pub owner: String,
    /// An active candidate holds it.
    pub protected: bool,
}

/// One source entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SourceEntry {
    /// First request.
    pub first_seen: Millis,
    /// Last request.
    pub last_seen: Millis,
    /// Requests.
    pub requests: u64,
    /// Distinct templates.
    pub templates: DistinctCounter,
    /// Distinct decoys.
    pub decoys: DistinctCounter,
    /// Last source class seen.
    pub class: SourceClass,
}

/// One route entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Last update.
    pub last_seen: Millis,
    /// Baselines per length measure.
    pub fields: BTreeMap<String, LengthStats>,
}

/// Serialisable state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StateSnapshot {
    /// [`STATE_SNAPSHOT_VERSION`].
    pub version: u32,
    /// Caps in force.
    pub limits: StateLimits,
    /// Template entries (`product␟template` keys).
    pub templates: Vec<(String, TemplateEntry)>,
    /// Source entries.
    pub sources: Vec<(String, SourceEntry)>,
    /// Route entries.
    pub routes: Vec<(String, RouteEntry)>,
    /// Counts of evicted common templates.
    pub evicted: CountMin,
    /// Counters.
    pub counters: StateCounters,
}

/// In-memory [`NoveltyState`].
#[derive(Clone, Debug)]
pub struct MemoryState {
    limits: StateLimits,
    templates: BTreeMap<String, TemplateEntry>,
    owner_entries: BTreeMap<String, BTreeSet<(Millis, String)>>,
    owner_rank: BTreeSet<(usize, String)>,
    priority: BTreeSet<(i64, Millis, String)>,
    sources: BTreeMap<String, SourceEntry>,
    source_lru: BTreeSet<(Millis, String)>,
    routes: BTreeMap<String, RouteEntry>,
    route_lru: BTreeSet<(Millis, String)>,
    evicted: CountMin,
    counters: StateCounters,
}

fn tkey(product: &str, template: &str) -> String {
    let mut k = String::with_capacity(product.len() + template.len() + 1);
    k.push_str(product);
    k.push('\u{1f}');
    k.push_str(template);
    k
}

fn milli(score: f64) -> i64 {
    if score.is_finite() {
        (score * 1000.0).round().clamp(-1e15, 1e15) as i64
    } else {
        0
    }
}

impl MemoryState {
    /// An empty state.
    pub fn new(limits: StateLimits) -> Self {
        let evicted = CountMin::new(limits.cms_width, limits.cms_depth);
        Self {
            limits,
            templates: BTreeMap::new(),
            owner_entries: BTreeMap::new(),
            owner_rank: BTreeSet::new(),
            priority: BTreeSet::new(),
            sources: BTreeMap::new(),
            source_lru: BTreeSet::new(),
            routes: BTreeMap::new(),
            route_lru: BTreeSet::new(),
            evicted,
            counters: StateCounters::default(),
        }
    }

    /// Rebuilds a state from a snapshot.
    pub fn restore(s: StateSnapshot) -> Result<Self, NoveltyError> {
        if s.version != STATE_SNAPSHOT_VERSION {
            return Err(NoveltyError::Snapshot(format!(
                "state snapshot version {} (expected {STATE_SNAPSHOT_VERSION})",
                s.version
            )));
        }
        if !s.evicted.is_consistent() {
            return Err(NoveltyError::Snapshot(
                "count-min dimensions do not match".into(),
            ));
        }
        let mut st = Self::new(s.limits);
        st.evicted = s.evicted;
        st.counters = s.counters;
        for (k, e) in s.templates {
            st.index(&k, &e);
            st.templates.insert(k, e);
        }
        for (k, e) in s.sources {
            st.source_lru.insert((e.last_seen, k.clone()));
            st.sources.insert(k, e);
        }
        for (k, e) in s.routes {
            st.route_lru.insert((e.last_seen, k.clone()));
            st.routes.insert(k, e);
        }
        while st.templates.len() > st.limits.max_templates.max(1) {
            st.evict_template();
        }
        Ok(st)
    }

    /// Limits in force.
    pub fn limits(&self) -> &StateLimits {
        &self.limits
    }

    /// Number of template entries in the table.
    pub fn template_entries(&self) -> usize {
        self.templates.len()
    }

    /// True when the template is in the table.
    pub fn has_template(&self, product: &str, template: &str) -> bool {
        self.templates.contains_key(&tkey(product, template))
    }

    fn owner_count(&self, owner: &str) -> usize {
        self.owner_entries.get(owner).map_or(0, BTreeSet::len)
    }

    fn index(&mut self, key: &str, e: &TemplateEntry) {
        if e.protected {
            return;
        }
        let before = self.owner_count(&e.owner);
        self.owner_entries
            .entry(e.owner.clone())
            .or_default()
            .insert((e.last_seen, key.to_owned()));
        let after = self.owner_count(&e.owner);
        if before != after {
            self.owner_rank.remove(&(before, e.owner.clone()));
            self.owner_rank.insert((after, e.owner.clone()));
        }
        self.priority
            .insert((e.max_score_milli, e.last_seen, key.to_owned()));
    }

    fn unindex(&mut self, key: &str, e: &TemplateEntry) {
        if e.protected {
            return;
        }
        let before = self.owner_count(&e.owner);
        if let Some(set) = self.owner_entries.get_mut(&e.owner) {
            set.remove(&(e.last_seen, key.to_owned()));
            if set.is_empty() {
                self.owner_entries.remove(&e.owner);
            }
        }
        let after = self.owner_count(&e.owner);
        if before != after {
            self.owner_rank.remove(&(before, e.owner.clone()));
            if after > 0 {
                self.owner_rank.insert((after, e.owner.clone()));
            }
        }
        self.priority
            .remove(&(e.max_score_milli, e.last_seen, key.to_owned()));
    }

    fn evict_template(&mut self) {
        let share_cap =
            ((self.limits.max_templates as f64 * self.limits.max_share_per_source) as usize).max(1);
        let mut overshare = false;
        let victim = match self.owner_rank.last() {
            Some((count, owner)) if *count > share_cap => {
                overshare = true;
                self.owner_entries
                    .get(owner)
                    .and_then(|s| s.first())
                    .map(|(_, k)| k.clone())
            }
            _ => None,
        }
        .or_else(|| self.priority.first().map(|(_, _, k)| k.clone()));
        let victim = match victim {
            Some(v) => v,
            None => {
                let Some(k) = self.templates.keys().next().cloned() else {
                    return;
                };
                self.counters.forced_evictions += 1;
                k
            }
        };
        if let Some(e) = self.templates.remove(&victim) {
            self.unindex(&victim, &e);
            if e.count >= self.limits.cms_min_count {
                self.evicted.add(victim.as_bytes(), e.count);
            }
            self.counters.template_evictions += 1;
            if overshare {
                self.counters.overshare_evictions += 1;
            }
        }
    }

    /// Merges another state into this one, as if this state had also recorded every
    /// observation the other recorded. See [`Self::merge_snapshot`].
    pub fn merge(&mut self, other: &MemoryState) -> Result<MergeReport, NoveltyError> {
        self.merge_parts(
            other.templates.iter(),
            other.sources.iter(),
            other.routes.iter(),
            &other.evicted,
            &other.counters,
        )
    }

    /// Merges a state snapshot (typically a lane's delta from [`NoveltyState::take_delta`])
    /// into this state, as if this state had also recorded the snapshot's observations:
    ///
    /// * template entries: counts and class histograms add up, distinct sources and decoys
    ///   are *united* ([`DistinctCounter::merge`], so a source seen on both sides counts
    ///   once), first seen takes the earliest, last seen the latest, the best score the
    ///   highest, the owner is the one seen first; this state's protection flags are kept and
    ///   the other side's are ignored (they belong to another engine's candidates);
    /// * a template entry new to this state starts from what this state's eviction sketch
    ///   remembers of it (as [`NoveltyState::record`] does);
    /// * source entries: requests add up, distinct templates and decoys are united, the class
    ///   is the one of the latest request;
    /// * route baselines: running moments are combined exactly ([`LengthStats::merge`]); a
    ///   route keeps at most `max_fields_per_route` measures;
    /// * the eviction sketches are added cell by cell, and eviction counters add up.
    ///
    /// This state's limits stay in force: once everything is merged, entries are evicted with
    /// the usual policy until the caps hold. The result does not depend on the order of the
    /// entries. The snapshot's Count-Min sketch must have this state's shape (same
    /// `cms_width` and `cms_depth`); otherwise nothing changes and an error is returned.
    ///
    /// Merging is not idempotent: merge each delta once (see [`crate::Baseline`], which
    /// refuses a delta sequence number it has already merged).
    pub fn merge_snapshot(&mut self, s: &StateSnapshot) -> Result<MergeReport, NoveltyError> {
        if s.version != STATE_SNAPSHOT_VERSION {
            return Err(NoveltyError::Snapshot(format!(
                "state snapshot version {} (expected {STATE_SNAPSHOT_VERSION})",
                s.version
            )));
        }
        self.merge_parts(
            s.templates.iter().map(|(k, v)| (k, v)),
            s.sources.iter().map(|(k, v)| (k, v)),
            s.routes.iter().map(|(k, v)| (k, v)),
            &s.evicted,
            &s.counters,
        )
    }

    fn merge_parts<'a>(
        &mut self,
        templates: impl Iterator<Item = (&'a String, &'a TemplateEntry)>,
        sources: impl Iterator<Item = (&'a String, &'a SourceEntry)>,
        routes: impl Iterator<Item = (&'a String, &'a RouteEntry)>,
        evicted: &CountMin,
        counters: &StateCounters,
    ) -> Result<MergeReport, NoveltyError> {
        if !evicted.is_consistent() || !self.evicted.same_shape(evicted) {
            return Err(NoveltyError::Snapshot(format!(
                "count-min shape {}x{} cannot merge into {}x{}",
                evicted.width, evicted.depth, self.evicted.width, self.evicted.depth
            )));
        }
        let mut report = MergeReport::default();
        for (k, e) in templates {
            self.merge_template(k, e, &mut report);
        }
        for (k, e) in sources {
            self.merge_source(k, e, &mut report);
        }
        for (k, e) in routes {
            self.merge_route(k, e, &mut report);
        }
        self.evicted.merge(evicted);
        let c = &mut self.counters;
        c.template_evictions = c
            .template_evictions
            .saturating_add(counters.template_evictions);
        c.overshare_evictions = c
            .overshare_evictions
            .saturating_add(counters.overshare_evictions);
        c.forced_evictions = c.forced_evictions.saturating_add(counters.forced_evictions);
        c.source_evictions = c.source_evictions.saturating_add(counters.source_evictions);
        c.route_evictions = c.route_evictions.saturating_add(counters.route_evictions);
        report.evictions = self.enforce_caps();
        Ok(report)
    }

    fn merge_template(&mut self, key: &str, o: &TemplateEntry, report: &mut MergeReport) {
        let e = match self.templates.remove(key) {
            Some(mut e) => {
                self.unindex(key, &e);
                if o.first_seen < e.first_seen {
                    e.owner = o.owner.clone();
                }
                e.first_seen = e.first_seen.min(o.first_seen);
                e.last_seen = e.last_seen.max(o.last_seen);
                e.count = e.count.saturating_add(o.count);
                e.sources.merge(&o.sources);
                e.decoys.merge(&o.decoys);
                for (class, n) in &o.classes {
                    let c = e.classes.entry(*class).or_insert(0);
                    *c = c.saturating_add(*n);
                }
                e.max_score_milli = e.max_score_milli.max(o.max_score_milli);
                report.templates_merged += 1;
                e
            }
            None => {
                let prior = self.evicted.estimate(key.as_bytes());
                let prior = if prior >= self.limits.cms_min_count {
                    prior
                } else {
                    0
                };
                let mut e = o.clone();
                e.count = e.count.saturating_add(prior);
                e.protected = false;
                report.templates_added += 1;
                e
            }
        };
        self.index(key, &e);
        self.templates.insert(key.to_owned(), e);
    }

    fn merge_source(&mut self, key: &str, o: &SourceEntry, report: &mut MergeReport) {
        let e = match self.sources.remove(key) {
            Some(mut e) => {
                self.source_lru.remove(&(e.last_seen, key.to_owned()));
                if o.last_seen >= e.last_seen {
                    e.class = o.class;
                }
                e.first_seen = e.first_seen.min(o.first_seen);
                e.last_seen = e.last_seen.max(o.last_seen);
                e.requests = e.requests.saturating_add(o.requests);
                e.templates.merge(&o.templates);
                e.decoys.merge(&o.decoys);
                report.sources_merged += 1;
                e
            }
            None => {
                report.sources_added += 1;
                o.clone()
            }
        };
        self.source_lru.insert((e.last_seen, key.to_owned()));
        self.sources.insert(key.to_owned(), e);
    }

    fn merge_route(&mut self, key: &str, o: &RouteEntry, report: &mut MergeReport) {
        let max_fields = self.limits.max_fields_per_route;
        let mut e = match self.routes.remove(key) {
            Some(e) => {
                self.route_lru.remove(&(e.last_seen, key.to_owned()));
                report.routes_merged += 1;
                e
            }
            None => {
                report.routes_added += 1;
                RouteEntry {
                    last_seen: o.last_seen,
                    fields: BTreeMap::new(),
                }
            }
        };
        e.last_seen = e.last_seen.max(o.last_seen);
        for (k, st) in &o.fields {
            if let Some(mine) = e.fields.get_mut(k) {
                mine.merge(st);
            } else if e.fields.len() < max_fields {
                e.fields.insert(k.clone(), *st);
            } else {
                report.fields_dropped += 1;
            }
        }
        self.route_lru.insert((e.last_seen, key.to_owned()));
        self.routes.insert(key.to_owned(), e);
    }

    /// Evicts until every cap holds; returns the number of entries evicted.
    fn enforce_caps(&mut self) -> u64 {
        let mut n = 0u64;
        while self.templates.len() > self.limits.max_templates.max(1) {
            let before = self.templates.len();
            self.evict_template();
            if self.templates.len() == before {
                break;
            }
            n += 1;
        }
        while self.sources.len() > self.limits.max_sources.max(1) {
            let Some((_, k)) = self.source_lru.pop_first() else {
                break;
            };
            self.sources.remove(&k);
            self.counters.source_evictions += 1;
            n += 1;
        }
        while self.routes.len() > self.limits.max_routes.max(1) {
            let Some((_, k)) = self.route_lru.pop_first() else {
                break;
            };
            self.routes.remove(&k);
            self.counters.route_evictions += 1;
            n += 1;
        }
        n
    }

    /// Takes everything recorded so far as a snapshot (the delta for a shared baseline) and
    /// starts again from empty, with the same limits. Template entries protected by an active
    /// candidate stay in the table as empty stubs (no count, no sources) that keep their
    /// protection, first and last seen, owner and best score, so that eviction keeps
    /// honouring the engine's candidates; a stub merged later adds nothing to a count.
    ///
    /// Eviction counters move to the delta and restart from zero.
    pub fn split_off_delta(&mut self) -> StateSnapshot {
        let delta = self.snapshot();
        let stubs: Vec<(String, TemplateEntry)> = self
            .templates
            .iter()
            .filter(|(_, e)| e.protected)
            .map(|(k, e)| {
                (
                    k.clone(),
                    TemplateEntry {
                        first_seen: e.first_seen,
                        last_seen: e.last_seen,
                        count: 0,
                        sources: DistinctCounter::default(),
                        decoys: DistinctCounter::default(),
                        classes: BTreeMap::new(),
                        max_score_milli: e.max_score_milli,
                        owner: e.owner.clone(),
                        protected: true,
                    },
                )
            })
            .collect();
        *self = Self::new(self.limits.clone());
        for (k, e) in stubs {
            self.index(&k, &e);
            self.templates.insert(k, e);
        }
        delta
    }

    fn record_template(&mut self, rec: &Record<'_>) {
        let key = tkey(rec.product, rec.template);
        let mut e = match self.templates.remove(&key) {
            Some(e) => {
                self.unindex(&key, &e);
                e
            }
            None => {
                while self.templates.len() >= self.limits.max_templates.max(1) {
                    self.evict_template();
                }
                let prior = self.evicted.estimate(key.as_bytes());
                let prior = if prior >= self.limits.cms_min_count {
                    prior
                } else {
                    0
                };
                TemplateEntry {
                    first_seen: rec.at,
                    last_seen: rec.at,
                    count: prior,
                    sources: DistinctCounter::default(),
                    decoys: DistinctCounter::default(),
                    classes: BTreeMap::new(),
                    max_score_milli: 0,
                    owner: rec.source.to_owned(),
                    protected: false,
                }
            }
        };
        e.count = e.count.saturating_add(1);
        e.last_seen = e.last_seen.max(rec.at);
        e.first_seen = e.first_seen.min(rec.at);
        e.sources.insert_bytes(rec.source.as_bytes());
        e.decoys.insert_bytes(rec.decoy.as_bytes());
        let c = e.classes.entry(rec.source_class).or_insert(0);
        *c = c.saturating_add(1);
        self.index(&key, &e);
        self.templates.insert(key, e);
    }

    fn record_source(&mut self, rec: &Record<'_>) {
        let key = rec.source.to_owned();
        let mut e = match self.sources.remove(&key) {
            Some(e) => {
                self.source_lru.remove(&(e.last_seen, key.clone()));
                e
            }
            None => {
                while self.sources.len() >= self.limits.max_sources.max(1) {
                    let Some((at, k)) = self.source_lru.pop_first() else {
                        break;
                    };
                    let _ = at;
                    self.sources.remove(&k);
                    self.counters.source_evictions += 1;
                }
                SourceEntry {
                    first_seen: rec.at,
                    last_seen: rec.at,
                    requests: 0,
                    templates: DistinctCounter::default(),
                    decoys: DistinctCounter::default(),
                    class: rec.source_class,
                }
            }
        };
        e.requests = e.requests.saturating_add(1);
        e.last_seen = e.last_seen.max(rec.at);
        let mut t = rec.product.as_bytes().to_vec();
        t.push(0x1f);
        t.extend_from_slice(rec.template.as_bytes());
        e.templates.insert_bytes(&t);
        e.decoys.insert_bytes(rec.decoy.as_bytes());
        e.class = rec.source_class;
        self.source_lru.insert((e.last_seen, key.clone()));
        self.sources.insert(key, e);
    }

    fn record_route(&mut self, rec: &Record<'_>) {
        if rec.lengths.is_empty() {
            return;
        }
        let key = rec.route.to_owned();
        let mut e = match self.routes.remove(&key) {
            Some(e) => {
                self.route_lru.remove(&(e.last_seen, key.clone()));
                e
            }
            None => {
                while self.routes.len() >= self.limits.max_routes.max(1) {
                    let Some((_, k)) = self.route_lru.pop_first() else {
                        break;
                    };
                    self.routes.remove(&k);
                    self.counters.route_evictions += 1;
                }
                RouteEntry {
                    last_seen: rec.at,
                    fields: BTreeMap::new(),
                }
            }
        };
        e.last_seen = e.last_seen.max(rec.at);
        for (k, len) in rec.lengths {
            if let Some(st) = e.fields.get_mut(k) {
                st.push(*len);
            } else if e.fields.len() < self.limits.max_fields_per_route {
                let mut st = LengthStats::default();
                st.push(*len);
                e.fields.insert(k.clone(), st);
            }
        }
        self.route_lru.insert((e.last_seen, key.clone()));
        self.routes.insert(key, e);
    }
}

impl NoveltyState for MemoryState {
    fn template(&self, product: &str, template: &str) -> TemplateView {
        let key = tkey(product, template);
        match self.templates.get(&key) {
            Some(e) => TemplateView {
                count: e.count,
                distinct_sources: e.sources.estimate(),
                distinct_decoys: e.decoys.estimate(),
                first_seen: Some(e.first_seen),
                last_seen: Some(e.last_seen),
                max_score: e.max_score_milli as f64 / 1000.0,
                in_table: true,
            },
            None => {
                let est = self.evicted.estimate(key.as_bytes());
                TemplateView {
                    count: if est >= self.limits.cms_min_count {
                        est
                    } else {
                        0
                    },
                    ..TemplateView::default()
                }
            }
        }
    }

    fn source(&self, source: &str) -> SourceView {
        match self.sources.get(source) {
            Some(e) => SourceView {
                requests: e.requests,
                distinct_templates: e.templates.estimate(),
                distinct_decoys: e.decoys.estimate(),
                first_seen: Some(e.first_seen),
                last_seen: Some(e.last_seen),
            },
            None => SourceView::default(),
        }
    }

    fn baselines(&self, route: &str) -> LengthBaselines {
        self.routes
            .get(route)
            .map(|r| r.fields.clone())
            .unwrap_or_default()
    }

    fn record(&mut self, rec: &Record<'_>) {
        self.record_template(rec);
        self.record_source(rec);
        self.record_route(rec);
    }

    fn note_score(&mut self, product: &str, template: &str, score: f64) {
        let key = tkey(product, template);
        let Some(e) = self.templates.remove(&key) else {
            return;
        };
        self.unindex(&key, &e);
        let mut e = e;
        e.max_score_milli = e.max_score_milli.max(milli(score));
        self.index(&key, &e);
        self.templates.insert(key, e);
    }

    fn set_protected(&mut self, product: &str, template: &str, protected: bool) {
        let key = tkey(product, template);
        let Some(e) = self.templates.remove(&key) else {
            return;
        };
        if e.protected == protected {
            self.templates.insert(key, e);
            return;
        }
        self.unindex(&key, &e);
        let mut e = e;
        e.protected = protected;
        self.index(&key, &e);
        self.templates.insert(key, e);
    }

    fn counters(&self) -> StateCounters {
        StateCounters {
            templates: self.templates.len() as u64,
            sources: self.sources.len() as u64,
            routes: self.routes.len() as u64,
            ..self.counters
        }
    }

    fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            version: STATE_SNAPSHOT_VERSION,
            limits: self.limits.clone(),
            templates: self
                .templates
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            sources: self
                .sources
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            routes: self
                .routes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            evicted: self.evicted.clone(),
            counters: self.counters,
        }
    }

    fn take_delta(&mut self) -> Option<StateSnapshot> {
        Some(self.split_off_delta())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec<'a>(at: u64, t: &'a str, src: &'a str) -> Record<'a> {
        Record {
            at: Millis(at),
            product: "p",
            template: t,
            source: src,
            source_class: SourceClass::Unknown,
            decoy: "d",
            route: "r",
            lengths: &[],
        }
    }

    #[test]
    fn counts_sources_and_breadth() {
        let mut s = MemoryState::new(StateLimits::default());
        for i in 0..10 {
            s.record(&rec(i, "t1", &format!("10.0.0.{i}")));
        }
        s.record(&rec(20, "t2", "10.0.0.1"));
        let t = s.template("p", "t1");
        assert_eq!((t.count, t.distinct_sources), (10, 10));
        assert_eq!(t.first_seen, Some(Millis(0)));
        assert_eq!(t.last_seen, Some(Millis(9)));
        assert_eq!(s.source("10.0.0.1").distinct_templates, 2);
        assert_eq!(s.source("10.0.0.2").distinct_templates, 1);
        assert_eq!(s.template("p", "nope").count, 0);
    }

    #[test]
    fn single_source_flood_evicts_its_own_entries() {
        let limits = StateLimits {
            max_templates: 1000,
            max_share_per_source: 0.05,
            ..StateLimits::default()
        };
        let mut s = MemoryState::new(limits);
        // A rare template from an operator, scored high.
        s.record(&rec(1, "rare", "198.51.100.7"));
        s.note_score("p", "rare", 80.0);
        // Twenty other legitimate low-volume sources.
        for i in 0..20 {
            s.record(&rec(2, &format!("other{i}"), &format!("192.0.2.{i}")));
        }
        // One scanner floods 100 000 unique templates.
        for i in 0..100_000u64 {
            s.record(&rec(10 + i, &format!("flood{i}"), "203.0.113.66"));
        }
        assert!(s.template_entries() <= 1000);
        assert!(
            s.has_template("p", "rare"),
            "rare template evicted unfairly"
        );
        for i in 0..20 {
            assert!(s.has_template("p", &format!("other{i}")));
        }
        let c = s.counters();
        assert!(c.overshare_evictions > 0);
        assert_eq!(c.forced_evictions, 0);
    }

    #[test]
    fn distributed_flood_evicts_lowest_scores_first() {
        let limits = StateLimits {
            max_templates: 500,
            max_share_per_source: 0.05,
            ..StateLimits::default()
        };
        let mut s = MemoryState::new(limits);
        s.record(&rec(1, "rare", "198.51.100.7"));
        s.note_score("p", "rare", 75.0);
        s.record(&rec(1, "kept", "198.51.100.8"));
        s.set_protected("p", "kept", true);
        for i in 0..50_000u64 {
            let src = format!("src{}", i % 10_000);
            s.record(&rec(10 + i, &format!("junk{i}"), &src));
            s.note_score("p", &format!("junk{i}"), 5.0);
        }
        assert!(s.template_entries() <= 500);
        assert!(s.has_template("p", "rare"));
        assert!(s.has_template("p", "kept"));
    }

    #[test]
    fn evicted_common_template_keeps_its_count() {
        let limits = StateLimits {
            max_templates: 10,
            max_share_per_source: 1.0,
            cms_min_count: 3,
            ..StateLimits::default()
        };
        let mut s = MemoryState::new(limits);
        for i in 0..50 {
            s.record(&rec(i, "common", &format!("s{i}")));
        }
        for i in 0..100u64 {
            s.record(&rec(100 + i, &format!("one{i}"), "x"));
            s.note_score("p", &format!("one{i}"), 50.0);
        }
        assert!(!s.has_template("p", "common"));
        assert!(s.template("p", "common").count >= 50);
        // A brand-new template is not inflated by the evicted single-hit flood.
        assert_eq!(s.template("p", "brand-new").count, 0);
    }

    #[test]
    fn snapshot_round_trip() {
        let mut s = MemoryState::new(StateLimits::default());
        let lengths = vec![("q:id".to_owned(), 12usize)];
        for i in 0..40 {
            let (t, src) = (format!("t{}", i % 3), format!("s{}", i % 7));
            let r = Record {
                lengths: &lengths,
                ..rec(i, &t, &src)
            };
            s.record(&r);
        }
        s.set_protected("p", "t1", true);
        let snap = s.snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let back = MemoryState::restore(serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back.snapshot(), snap);
        assert_eq!(back.template("p", "t0"), s.template("p", "t0"));
        assert_eq!(back.baselines("r"), s.baselines("r"));
        let mut bad = snap.clone();
        bad.version = 99;
        assert!(MemoryState::restore(bad).is_err());
    }
}
