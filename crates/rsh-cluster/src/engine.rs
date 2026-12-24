//! The clustering engine.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::actors::{ActorRecord, Actors, AssignParams, Block, Hint, LineageRecord, Note};
use crate::behaviour::BehaviourSketch;
use crate::campaign::{ActivityInput, CampaignView, Campaigns};
use crate::config::{ClusterConfig, ConfigError};
use crate::constraints::{
    AnalystAction, AnalystOp, ConstraintIndex, Effect, OpError, OpRecord, UndoInfo,
};
use crate::events::{Cause, Change, ChangeEvent};
use crate::evidence::{
    Activity, EvidenceClass, EvidenceItem, EvidenceKind, Observation, canonical_value,
    display_value, value_digest,
};
use crate::ids::{ActorId, CampaignId, OpId, SourceId, Timestamp, ValueDigest, map_vec};
use crate::index::{Index, IndexKey};
use crate::link::{
    LinkRecord, LinkScore, PairKey, prior_factor, score_link, shared_evidence, to_fixed,
    trim_contributions,
};
use crate::partition::{Edge, PartitionInput, partition};
use crate::seed::PopulationSeed;
use crate::source::{EvidenceEntry, SourceState, StoredSketch, bounded_insert};
use crate::strands::Withdrawal;

/// Snapshot format understood by this crate.
pub const SNAPSHOT_FORMAT: u32 = 1;

/// Running counters (health of the clustering stage).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Observations ingested.
    pub observations: u64,
    /// Evidence items accepted.
    pub items_accepted: u64,
    /// Items dropped because their canonical value was empty (or a sequence too short).
    pub items_dropped_empty: u64,
    /// Items dropped because the value exceeded `max_value_len`.
    pub items_dropped_too_long: u64,
    /// Items beyond `max_items_per_observation`.
    pub items_dropped_over_cap: u64,
    /// Items of a kind that cannot be supplied, or missing their payload.
    pub items_dropped_invalid: u64,
    /// Values a source had to forget (per-source cap or age).
    pub evidence_evicted: u64,
    /// Values refused because a source held only strong, shared evidence.
    pub evidence_refused: u64,
    /// Behaviour sketches replaced.
    pub sketches_evicted: u64,
    /// Links dropped to make room for stronger ones.
    pub links_evicted: u64,
    /// Links not stored because their sources had no room.
    pub links_refused: u64,
    /// Links pruned by `maintain`.
    pub links_pruned: u64,
    /// Regions too large to re-cluster while ingesting (deferred to `settle`).
    pub regions_deferred: u64,
    /// Observations whose candidate list was cut at the cap.
    pub candidates_truncated: u64,
    /// Observations refused because `max_sources` was reached.
    pub sources_refused: u64,
    /// Activity strings truncated or dropped.
    pub strings_truncated: u64,
    /// Sources forgotten by `expire`.
    #[serde(default)]
    pub sources_expired: u64,
    /// Campaign values refused by `campaign.max_entries` or `max_participant_entries`.
    #[serde(default)]
    pub campaign_facts_dropped: u64,
    /// Participants turned away by `campaign.max_participants`.
    #[serde(default)]
    pub campaign_participants_dropped: u64,
    /// Campaigns forgotten for room (`campaign.max_campaigns`).
    #[serde(default)]
    pub campaigns_evicted: u64,
}

/// What one observation did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IngestReport {
    /// Changes, in order.
    pub changes: Vec<ChangeEvent>,
    /// Items accepted.
    pub accepted_items: u32,
    /// Items dropped.
    pub dropped_items: u32,
    /// Candidate sources evaluated.
    pub candidates: u32,
    /// Re-clustering was deferred to `settle` (region too large).
    pub deferred: bool,
}

/// What a `settle` call did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SettleReport {
    /// Changes, in order.
    pub changes: Vec<ChangeEvent>,
    /// Regions re-clustered.
    pub regions: u32,
    /// Sources re-clustered.
    pub sources: u32,
    /// Sources still waiting (budget exhausted).
    pub remaining: usize,
}

/// What `maintain` did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintainReport {
    /// Weak values forgotten because of age.
    pub evidence_evicted: u64,
    /// Links pruned because they no longer carry weight.
    pub links_pruned: u64,
}

/// What `expire` did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExpireReport {
    /// Sources forgotten.
    pub sources_expired: u64,
    /// Old sources kept because an analyst operation in force names them.
    pub kept_constrained: u64,
    /// Old sources left for the next call (`max_expired_per_call`).
    pub remaining: usize,
    /// Actors retired (no source left).
    pub actors_retired: Vec<ActorId>,
    /// Actors that lost sources and were re-clustered.
    pub actors_shrunk: Vec<ActorId>,
    /// Changes, in order.
    pub changes: Vec<ChangeEvent>,
}

/// Result of an analyst operation or undo.
#[derive(Clone, Debug, PartialEq)]
pub struct OpOutcome {
    /// The logged operation.
    pub op: OpId,
    /// Changes, in order (the first is the operation itself).
    pub changes: Vec<ChangeEvent>,
}

impl OpOutcome {
    /// Actors the operation created or revived (the receiver of a split, an absorbed actor
    /// restored by an undo).
    pub fn new_actors(&self) -> Vec<ActorId> {
        let mut out = Vec::new();
        for e in &self.changes {
            match &e.change {
                Change::ActorCreated { actor, .. } | Change::ActorRevived { actor, .. }
                    if !out.contains(actor) =>
                {
                    out.push(actor.clone());
                }
                _ => {}
            }
        }
        out
    }
}

/// Most actors listed in [`OpRecord::actors`].
const MAX_OP_ACTORS: usize = 64;

/// Actors named by `changes`, `first` first, without duplicates (bounded).
fn actors_in(changes: &[Change], first: Option<&ActorId>) -> Vec<ActorId> {
    let mut out: Vec<ActorId> = first.into_iter().cloned().collect();
    let mut add = |a: &ActorId| {
        if out.len() < MAX_OP_ACTORS && !out.contains(a) {
            out.push(a.clone());
        }
    };
    for c in changes {
        match c {
            Change::ActorCreated {
                actor, split_from, ..
            } => {
                add(actor);
                if let Some(p) = split_from {
                    add(p);
                }
            }
            Change::ActorRevived { actor, .. } | Change::ActorReviewRequired { actor, .. } => {
                add(actor)
            }
            Change::SourceJoined {
                actor, previous, ..
            } => {
                add(actor);
                if let Some(p) = previous {
                    add(p);
                }
            }
            Change::ActorsMerged {
                survivor, absorbed, ..
            } => {
                add(survivor);
                absorbed.iter().for_each(&mut add);
            }
            Change::ActorSplit {
                parent, children, ..
            } => {
                add(parent);
                children.iter().for_each(&mut add);
            }
            _ => {}
        }
    }
    out
}

/// Sizes and counters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Sources tracked.
    pub sources: usize,
    /// Live actors.
    pub live_actors: usize,
    /// Retired actors kept for lineage.
    pub retired_actors: usize,
    /// Stored links.
    pub links: usize,
    /// Values in the index.
    pub indexed_values: usize,
    /// Values forgotten by the index.
    pub index_evictions: u64,
    /// Values the index refused (full).
    pub index_refused: u64,
    /// Campaigns.
    pub campaigns: usize,
    /// Logged operations.
    pub ops: usize,
    /// Sources waiting for `settle`.
    pub dirty_sources: usize,
    /// Values whose population changed since the last `settle`.
    pub dirty_values: usize,
    /// Counters.
    pub counters: Counters,
}

/// Why an observation was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IngestError {
    /// `max_sources` is reached and the source is new.
    #[error("source capacity reached ({0} sources)")]
    SourceCapacity(u32),
}

/// Why a snapshot could not be restored.
#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    /// Unsupported format or inconsistent content.
    #[error("snapshot: {0}")]
    Format(String),
    /// The configuration is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The bytes are not a snapshot.
    #[error("snapshot decoding: {0}")]
    Decode(#[from] serde_json::Error),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    /// A journal entry could not be replayed.
    #[error("journal replay: {0}")]
    Replay(String),
}

/// Engine state (everything that is persisted).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct State {
    pub next_event: u64,
    pub next_op: u64,
    pub journal_seq: u64,
    pub sources: BTreeMap<SourceId, SourceState>,
    pub index: Index,
    #[serde(with = "map_vec")]
    pub links: BTreeMap<PairKey, LinkRecord>,
    pub adjacency: BTreeMap<SourceId, BTreeSet<SourceId>>,
    pub actors: Actors,
    pub ops: Vec<OpRecord>,
    pub campaigns: Campaigns,
    pub dirty_sources: BTreeSet<SourceId>,
    #[serde(with = "set_vec")]
    pub dirty_values: BTreeSet<IndexKey>,
    pub counters: Counters,
    /// Values whose population shrank (expiry, a seed taken away): what their holders share
    /// may weigh more than when their links were last scored.
    #[serde(default, with = "set_vec", skip_serializing_if = "BTreeSet::is_empty")]
    pub loosened: BTreeSet<IndexKey>,
    /// Sources among `dirty_sources` whose links are to be scored anew before re-clustering.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub relink: BTreeSet<SourceId>,
}

mod set_vec {
    use std::collections::BTreeSet;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer, T: Serialize>(
        s: &BTreeSet<T>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        ser.collect_seq(s.iter())
    }

    pub fn deserialize<'de, D, T>(d: D) -> Result<BTreeSet<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de> + Ord,
    {
        Ok(Vec::<T>::deserialize(d)?.into_iter().collect())
    }
}

/// A serialised engine state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Must equal [`SNAPSHOT_FORMAT`].
    pub format: u32,
    /// Revision of the configuration in force when taken.
    pub config_revision: String,
    /// When it was taken (processing time).
    pub taken_at: Timestamp,
    /// Last journal entry applied.
    pub journal_seq: u64,
    state: State,
}

impl Snapshot {
    /// JSON encoding.
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Decodes a snapshot (no panic on arbitrary bytes).
    pub fn from_bytes(b: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(b)
    }
}

/// A replayable command: everything that changes the engine, in journal form.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Command {
    /// Ingest an observation.
    Ingest {
        /// The observation.
        observation: Observation,
    },
    /// Apply an analyst operation at a given time.
    Apply {
        /// The operation.
        op: AnalystOp,
        /// Its time.
        at: Timestamp,
    },
    /// Undo an operation.
    Undo {
        /// The operation to undo.
        op: OpId,
        /// Author.
        author: String,
        /// Reason.
        reason: String,
        /// Time.
        at: Timestamp,
    },
    /// Settle deferred work.
    Settle {
        /// Source budget, `None` for all.
        budget: Option<u64>,
    },
    /// End quiet campaigns as of `at`.
    Tick {
        /// Time.
        at: Timestamp,
    },
    /// Forget old weak evidence as of `at`.
    Maintain {
        /// Time.
        at: Timestamp,
    },
    /// Forget sources not seen for `limits.source_ttl_secs` as of `at`.
    Expire {
        /// Time.
        at: Timestamp,
    },
    /// Seed value populations ([`Clusterer::seed_populations`]).
    Seed {
        /// The seeds.
        seeds: Vec<PopulationSeed>,
    },
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    /// Ingest refused.
    #[error(transparent)]
    Ingest(#[from] IngestError),
    /// Operation refused.
    #[error(transparent)]
    Op(#[from] OpError),
}

/// Eligibility and fixed-point strength of links scored during one re-clustering.
/// Scores computed during one re-clustering. Only looked up (never iterated in an order
/// that matters), so a hash map is safe for determinism.
type ScoreCache = HashMap<PairKey, (bool, u32)>;

struct Reclustered {
    changes: Vec<Change>,
    sources: usize,
    deferred: bool,
}

/// Links sources into actors and activity into campaigns. Single-threaded: wrap it in a
/// mutex to share it.
pub struct Clusterer {
    pub(crate) cfg: ClusterConfig,
    pub(crate) env: Arc<dyn Env>,
    pub(crate) st: State,
    pub(crate) cx: ConstraintIndex,
    /// Derived: each source's links ordered by last strength (weakest first).
    pub(crate) weak: BTreeMap<SourceId, BTreeSet<(u32, SourceId)>>,
    /// Processing time pinned for the command being executed (journal replay).
    clock: Option<Timestamp>,
    /// Changes made while restoring (trimming to smaller caps), reported by the next
    /// `settle` or `tick`.
    pub(crate) pending: Vec<Change>,
}

fn build_weak(
    links: &BTreeMap<PairKey, LinkRecord>,
) -> BTreeMap<SourceId, BTreeSet<(u32, SourceId)>> {
    let mut w: BTreeMap<SourceId, BTreeSet<(u32, SourceId)>> = BTreeMap::new();
    for (p, l) in links {
        w.entry(p.a.clone())
            .or_default()
            .insert((l.last_strength, p.b.clone()));
        w.entry(p.b.clone())
            .or_default()
            .insert((l.last_strength, p.a.clone()));
    }
    w
}

impl std::fmt::Debug for Clusterer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clusterer")
            .field("revision", &self.cfg.revision)
            .field("sources", &self.st.sources.len())
            .field("links", &self.st.links.len())
            .finish_non_exhaustive()
    }
}

fn usize_of(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// A value a source forgets to make room for a new one.
pub(crate) enum Victim {
    /// An evidence entry.
    Evidence(IndexKey),
    /// A behaviour sketch, by position.
    Sketch(usize),
}

/// Whether a tool is rare enough to tie activity together.
fn identifying_tool(cfg: &ClusterConfig, index: &Index, tool: &str) -> bool {
    if cfg
        .campaign
        .common_tools
        .iter()
        .any(|c| c.eq_ignore_ascii_case(tool))
    {
        return false;
    }
    let key = IndexKey::new(
        EvidenceKind::ToolIdentity,
        value_digest(EvidenceKind::ToolIdentity, tool.as_bytes()),
    );
    index.df(&key) <= cfg.campaign.max_tool_sources
}

/// The value to forget when a source is full: the least recently seen weak value
/// (infrastructure, fingerprint or behaviour, sketches included), else the least recently
/// seen value no other source shares. Ties break on the value's key. `None` when every value
/// held is strong and shared.
pub(crate) fn eviction_victim(st: &SourceState, index: &Index) -> Option<Victim> {
    let weak_evidence = st
        .evidence
        .iter()
        .filter(|(k, _)| k.kind.is_weak())
        .map(|(k, e)| ((e.last_seen, *k), Victim::Evidence(*k)));
    let sketches = st.sketches.iter().enumerate().map(|(i, s)| {
        (
            (
                s.last_seen,
                IndexKey::new(EvidenceKind::Behaviour, s.digest),
            ),
            Victim::Sketch(i),
        )
    });
    weak_evidence
        .chain(sketches)
        .min_by_key(|(order, _)| *order)
        .map(|(_, v)| v)
        .or_else(|| {
            st.evidence
                .iter()
                .filter(|(k, _)| index.df(k) <= 1)
                .min_by_key(|(k, e)| (e.last_seen, **k))
                .map(|(k, _)| Victim::Evidence(*k))
        })
}

/// Removes sketch `i` of `src`, and the postings of the keys no other sketch of the source
/// still derives. Returns false when there is no such sketch.
pub(crate) fn forget_sketch(
    st: &mut SourceState,
    i: usize,
    src: &SourceId,
    index: &mut Index,
) -> bool {
    if i >= st.sketches.len() {
        return false;
    }
    let gone = st.sketches.remove(i);
    let still: BTreeSet<IndexKey> = st
        .sketches
        .iter()
        .flat_map(StoredSketch::derived_keys)
        .collect();
    for k in gone.derived_keys() {
        if !still.contains(&k) {
            index.remove_posting(&k, src);
        }
    }
    true
}

/// Makes room for one more value of `src`. A source holds at most `max` values, evidence
/// entries and behaviour sketches together; while it is full, the value chosen by
/// [`eviction_victim`] is forgotten. Returns false, counting a refusal, when nothing may be
/// forgotten.
fn make_room(
    st: &mut SourceState,
    src: &SourceId,
    index: &mut Index,
    c: &mut Counters,
    max: u32,
) -> bool {
    let cap = usize_of(max);
    while st.evidence.len().saturating_add(st.sketches.len()) >= cap {
        let forgotten = match eviction_victim(st, index) {
            Some(Victim::Evidence(k)) => {
                index.remove_posting(&k, src);
                st.evidence.remove(&k).is_some()
            }
            Some(Victim::Sketch(i)) => forget_sketch(st, i, src, index),
            None => false,
        };
        if !forgotten {
            c.evidence_refused = c.evidence_refused.saturating_add(1);
            st.anomalies = st.anomalies.saturating_add(1);
            return false;
        }
        c.evidence_evicted = c.evidence_evicted.saturating_add(1);
    }
    true
}

fn clean_string(s: &str, max: usize) -> (String, bool) {
    let mut out = String::new();
    let mut changed = false;
    for ch in s.chars() {
        if ch.is_control() {
            changed = true;
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > max {
            changed = true;
            break;
        }
        out.push(ch);
    }
    (out, changed)
}

impl Clusterer {
    /// A new, empty engine.
    pub fn new(cfg: ClusterConfig, env: Arc<dyn Env>) -> Result<Self, ConfigError> {
        cfg.validate()?;
        let index = Index::new(cfg.sketch.width, cfg.sketch.depth);
        Ok(Self {
            st: State {
                next_event: 0,
                next_op: 0,
                journal_seq: 0,
                sources: BTreeMap::new(),
                index,
                links: BTreeMap::new(),
                adjacency: BTreeMap::new(),
                actors: Actors::default(),
                ops: Vec::new(),
                campaigns: Campaigns::default(),
                dirty_sources: BTreeSet::new(),
                dirty_values: BTreeSet::new(),
                loosened: BTreeSet::new(),
                relink: BTreeSet::new(),
                counters: Counters::default(),
            },
            cfg,
            env,
            cx: ConstraintIndex::default(),
            weak: BTreeMap::new(),
            clock: None,
            pending: Vec::new(),
        })
    }

    /// The configuration in force.
    pub fn config(&self) -> &ClusterConfig {
        &self.cfg
    }

    /// Processing time: the pinned command time while one executes, otherwise the clock of
    /// the environment.
    pub(crate) fn now(&self) -> Timestamp {
        self.clock
            .unwrap_or_else(|| Timestamp::from_system_time(self.env.now()))
    }

    fn emit(&mut self, changes: Vec<Change>) -> Vec<ChangeEvent> {
        let at = self.now();
        changes
            .into_iter()
            .map(|change| {
                self.st.next_event = self.st.next_event.saturating_add(1);
                ChangeEvent {
                    seq: self.st.next_event,
                    at,
                    change,
                }
            })
            .collect()
    }

    // ------------------------------------------------------------------------------------
    // Ingest
    // ------------------------------------------------------------------------------------

    /// Ingests one observation: records its evidence, evaluates links to candidate sources,
    /// re-clusters the affected region and updates campaigns. Work is bounded by the
    /// configured limits; a region larger than `max_component_sources` is deferred to
    /// [`Clusterer::settle`].
    pub fn ingest(&mut self, obs: Observation) -> Result<IngestReport, IngestError> {
        let src = obs.source.clone();
        if !self.st.sources.contains_key(&src)
            && self.st.sources.len() >= usize_of(self.cfg.limits.max_sources)
        {
            self.st.counters.sources_refused = self.st.counters.sources_refused.saturating_add(1);
            return Err(IngestError::SourceCapacity(self.cfg.limits.max_sources));
        }
        self.st.counters.observations = self.st.counters.observations.saturating_add(1);
        let mut report = IngestReport::default();
        {
            let st = self
                .st
                .sources
                .entry(src.clone())
                .or_insert_with(|| SourceState {
                    first_seen: obs.at,
                    last_seen: obs.at,
                    ..SourceState::default()
                });
            st.first_seen = st.first_seen.min(obs.at);
            st.last_seen = st.last_seen.max(obs.at);
            st.observations = st.observations.saturating_add(1);
            if let Some(h) = st.hours.get_mut(usize::from(obs.at.hour_utc())) {
                *h = h.saturating_add(1);
            }
        }
        let max_items = usize_of(self.cfg.limits.max_items_per_observation);
        let mut items = obs.items;
        if items.len() > max_items {
            let extra = items.len().saturating_sub(max_items);
            report.dropped_items = report
                .dropped_items
                .saturating_add(u32::try_from(extra).unwrap_or(u32::MAX));
            self.st.counters.items_dropped_over_cap = self
                .st
                .counters
                .items_dropped_over_cap
                .saturating_add(extra as u64);
            items.truncate(max_items);
            if let Some(st) = self.st.sources.get_mut(&src) {
                st.anomalies = st.anomalies.saturating_add(1);
            }
        }
        let mut artifacts: Vec<ValueDigest> = Vec::new();
        for item in items {
            match self.absorb_item(&src, item) {
                Some(key) => {
                    report.accepted_items = report.accepted_items.saturating_add(1);
                    if key.kind.class() == EvidenceClass::Artifact
                        && key.kind != EvidenceKind::DroppedFileName
                    {
                        artifacts.push(key.digest);
                    }
                }
                None => report.dropped_items = report.dropped_items.saturating_add(1),
            }
        }
        let activity = obs.activity.map(|a| self.sanitise_activity(a));
        if let Some(a) = &activity {
            self.record_activity(&src, a);
        }

        let (candidates, truncated) = self.candidates(&src);
        if truncated {
            self.st.counters.candidates_truncated =
                self.st.counters.candidates_truncated.saturating_add(1);
        }
        report.candidates = u32::try_from(candidates.len()).unwrap_or(u32::MAX);
        let mut changes = Vec::new();
        let mut seeds = BTreeSet::from([src.clone()]);
        let at = obs.at;
        for t in candidates {
            if self.evaluate_pair(&src, &t, at, &mut changes) {
                seeds.insert(t);
            }
        }
        let cap = usize_of(self.cfg.limits.max_component_sources);
        let r = self.recluster(&seeds, Some(cap), &Cause::Evidence, &Hint::default());
        report.deferred = r.deferred;
        changes.extend(r.changes);

        if let Some(a) = &activity {
            let actor = self.st.actors.of_source.get(&src).cloned();
            let input = ActivityInput {
                source: &src,
                actor,
                at,
                activity: a,
                artifacts,
            };
            let actors = &self.st.actors;
            let index = &self.st.index;
            let cfg = &self.cfg;
            let actor_of = |s: &SourceId| actors.of_source.get(s).cloned();
            let identifying = |tool: &str| identifying_tool(cfg, index, tool);
            let prefix = cfg.output.campaign_prefix.clone();
            let (ch, joined) = self.st.campaigns.process(
                &input,
                &cfg.campaign,
                &actor_of,
                &identifying,
                &self.cx.campaigns_apart,
                &prefix,
            );
            changes.extend(ch);
            if joined.len() > 1 {
                // One activity in several campaigns: they may be one operation.
                changes.extend(self.st.campaigns.merge_pass(
                    Some(&joined),
                    &cfg.campaign,
                    &actor_of,
                    &identifying,
                    &self.cx.campaigns_apart,
                ));
            }
        }
        report.changes = self.emit(changes);
        Ok(report)
    }

    fn sanitise_activity(&mut self, a: Activity) -> Activity {
        let max_n = usize_of(self.cfg.limits.max_activity_strings);
        let max_len = usize_of(self.cfg.limits.max_string_len);
        let mut truncated = 0u64;
        let mut clean = |v: Vec<String>| -> Vec<String> {
            if v.len() > max_n {
                truncated = truncated.saturating_add(1);
            }
            v.into_iter()
                .take(max_n)
                .filter_map(|s| {
                    let (c, changed) = clean_string(&s, max_len);
                    if changed {
                        truncated = truncated.saturating_add(1);
                    }
                    (!c.is_empty()).then_some(c)
                })
                .collect()
        };
        let out = Activity {
            products: clean(a.products),
            vulns: clean(a.vulns),
            decoy_groups: clean(a.decoy_groups),
            techniques: clean(a.techniques),
            tools: clean(a.tools),
            payload_families: clean(a.payload_families),
            stage: a.stage,
            source_class: a.source_class,
            credentials: a
                .credentials
                .into_iter()
                .take(usize_of(self.cfg.limits.max_credentials_per_source.max(1)))
                .filter(|c| c.as_bytes().len() <= usize_of(self.cfg.limits.max_value_len))
                .collect(),
            signals: a.signals,
        };
        self.st.counters.strings_truncated =
            self.st.counters.strings_truncated.saturating_add(truncated);
        out
    }

    fn record_activity(&mut self, src: &SourceId, a: &Activity) {
        let lim = self.cfg.limits;
        let Some(st) = self.st.sources.get_mut(src) else {
            return;
        };
        for (set, vals) in [
            (&mut st.products, &a.products),
            (&mut st.vulns, &a.vulns),
            (&mut st.techniques, &a.techniques),
            (&mut st.tools, &a.tools),
            (&mut st.decoy_groups, &a.decoy_groups),
            (&mut st.payload_families, &a.payload_families),
        ] {
            for v in vals {
                bounded_insert(set, v.clone(), lim.max_activity_strings);
            }
        }
        for c in &a.credentials {
            let d = ValueDigest::of("credential", &[c.as_bytes()]);
            bounded_insert(&mut st.credentials, d, lim.max_credentials_per_source);
        }
        if let Some(class) = a.source_class {
            let e = st.classes.entry(class).or_insert(0);
            *e = e.saturating_add(1);
        }
        st.max_stage = st.max_stage.max(a.stage);
        let s = &mut st.signals;
        if a.signals.reacted_to_response {
            s.reacted_to_response = s.reacted_to_response.saturating_add(1);
        }
        if a.signals.cleanup {
            s.cleanup = s.cleanup.saturating_add(1);
        }
        if a.signals.interactive {
            s.interactive = s.interactive.saturating_add(1);
        }
    }

    /// Adds `key` to the index for `src` and records population side effects.
    fn index_add(&mut self, key: IndexKey, src: &SourceId, at: Timestamp) {
        let cap = self.cfg.posting_cap(key.kind);
        let out = self
            .st
            .index
            .add(key, src, at, cap, self.cfg.limits.max_indexed_values);
        if !out.indexed {
            return;
        }
        if !out.newly_saturated.is_empty() {
            self.st.dirty_sources.extend(out.newly_saturated);
        }
        if self.cfg.discount_for(key.kind).changes_at(out.df) {
            self.st.dirty_values.insert(key);
        }
    }

    /// Records one item; returns its key when accepted.
    fn absorb_item(&mut self, src: &SourceId, item: EvidenceItem) -> Option<IndexKey> {
        let lim = self.cfg.limits;
        let c = &mut self.st.counters;
        match item.kind {
            EvidenceKind::BehaviourBand | EvidenceKind::BehaviourHash => {
                c.items_dropped_invalid = c.items_dropped_invalid.saturating_add(1);
                return None;
            }
            EvidenceKind::Behaviour => return self.absorb_behaviour(src, item),
            _ => {}
        }
        let raw = item.value.as_bytes();
        if raw.len() > usize_of(lim.max_value_len) {
            c.items_dropped_too_long = c.items_dropped_too_long.saturating_add(1);
            return None;
        }
        let Some(canonical) = canonical_value(item.kind, raw) else {
            c.items_dropped_empty = c.items_dropped_empty.saturating_add(1);
            return None;
        };
        let key = IndexKey::new(item.kind, value_digest(item.kind, &canonical));
        let prior = item
            .prior_frequency
            .filter(|p| p.is_finite())
            .map(|p| p.clamp(0.0, 1.0));
        let st = self.st.sources.get_mut(src)?;
        if let Some(e) = st.evidence.get_mut(&key) {
            e.last_seen = e.last_seen.max(item.at);
            e.first_seen = e.first_seen.min(item.at);
            e.last_event = item.event;
            e.count = e.count.saturating_add(1);
            if let Some(p) = prior {
                e.prior_frequency = Some(e.prior_frequency.map_or(p, |q| q.max(p)));
            }
            c.items_accepted = c.items_accepted.saturating_add(1);
            return Some(key);
        }
        if !make_room(st, src, &mut self.st.index, c, lim.max_evidence_per_source) {
            return None;
        }
        let display = display_value(&canonical, usize_of(lim.max_display_len));
        st.evidence.insert(
            key,
            EvidenceEntry {
                display,
                first_seen: item.at,
                last_seen: item.at,
                first_event: item.event.clone(),
                last_event: item.event,
                count: 1,
                prior_frequency: prior,
            },
        );
        c.items_accepted = c.items_accepted.saturating_add(1);
        self.index_add(key, src, item.at);
        Some(key)
    }

    fn absorb_behaviour(&mut self, src: &SourceId, item: EvidenceItem) -> Option<IndexKey> {
        let lim = self.cfg.limits;
        let c = &mut self.st.counters;
        let Some(input) = item.behaviour else {
            c.items_dropped_invalid = c.items_dropped_invalid.saturating_add(1);
            return None;
        };
        let max_len = usize_of(lim.max_value_len);
        if input.sequence.iter().any(|v| v.as_bytes().len() > max_len) {
            c.items_dropped_too_long = c.items_dropped_too_long.saturating_add(1);
            return None;
        }
        let params = self.cfg.behaviour.sketch_params();
        let Some(sketch) =
            BehaviourSketch::build(&input.sequence, &input.inter_arrival_ms, &params)
        else {
            c.items_dropped_empty = c.items_dropped_empty.saturating_add(1);
            return None;
        };
        let digest = sketch.digest();
        let key = IndexKey::new(EvidenceKind::Behaviour, digest);
        let st = self.st.sources.get_mut(src)?;
        if let Some(s) = st.sketches.iter_mut().find(|s| s.digest == digest) {
            s.last_seen = s.last_seen.max(item.at);
            c.items_accepted = c.items_accepted.saturating_add(1);
            return Some(key);
        }
        if st.sketches.len() >= usize_of(lim.max_sketches_per_source) {
            let oldest = st
                .sketches
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| (s.last_seen, s.digest))
                .map(|(i, _)| i);
            if let Some(i) = oldest
                && forget_sketch(st, i, src, &mut self.st.index)
            {
                c.sketches_evicted = c.sketches_evicted.saturating_add(1);
            }
        }
        // A sketch is one of the source's values: it counts toward the per-source cap.
        if !make_room(st, src, &mut self.st.index, c, lim.max_evidence_per_source) {
            return None;
        }
        let bands = sketch.bands(self.cfg.behaviour.bands);
        let held: BTreeSet<IndexKey> = st
            .sketches
            .iter()
            .flat_map(StoredSketch::derived_keys)
            .collect();
        let stored = StoredSketch {
            digest,
            sketch,
            bands,
            first_seen: item.at,
            last_seen: item.at,
            event: item.event,
        };
        let keys = stored.derived_keys();
        st.sketches.push(stored);
        c.items_accepted = c.items_accepted.saturating_add(1);
        let mut seen = BTreeSet::new();
        for k in keys {
            if !held.contains(&k) && seen.insert(k) {
                self.index_add(k, src, item.at);
            }
        }
        Some(key)
    }

    /// Sources sharing a candidate-generating value with `src` (rarest values first), plus
    /// its current link neighbours. Bounded by `max_candidates_per_observation`.
    fn candidates(&self, src: &SourceId) -> (Vec<SourceId>, bool) {
        let Some(st) = self.st.sources.get(src) else {
            return (Vec::new(), false);
        };
        let ix = &self.st.index;
        let cfg = &self.cfg;
        let mut keys: Vec<(u32, IndexKey)> = Vec::new();
        for (k, e) in &st.evidence {
            if !k.kind.generates_candidates() {
                continue;
            }
            let df = ix.df(k);
            match k.kind.class() {
                EvidenceClass::Honeytoken => {
                    let used = IndexKey::new(EvidenceKind::HoneytokenUsed, k.digest);
                    let issued = IndexKey::new(EvidenceKind::HoneytokenIssued, k.digest);
                    keys.push((ix.df(&used), used));
                    if k.kind == EvidenceKind::HoneytokenUsed {
                        keys.push((ix.df(&issued), issued));
                    }
                }
                EvidenceClass::Fingerprint => {
                    let Some(rule) = cfg.kind_rule(k.kind) else {
                        continue;
                    };
                    let w = rule.discount.factor(df) * prior_factor(cfg, e.prior_frequency);
                    if w >= cfg.fingerprint.min_weight {
                        keys.push((df, *k));
                    }
                }
                _ => {
                    if cfg.discount_for(k.kind).factor(df) > 0.0 {
                        keys.push((df, *k));
                    }
                }
            }
        }
        for s in &st.sketches {
            for b in &s.bands {
                let k = IndexKey::new(EvidenceKind::BehaviourBand, *b);
                let df = ix.df(&k);
                if cfg.behaviour.discount.factor(df) > 0.0 {
                    keys.push((df, k));
                }
            }
        }
        keys.sort();
        keys.dedup();
        let budget = usize_of(cfg.limits.max_candidates_per_observation);
        let mut out: BTreeSet<SourceId> = BTreeSet::new();
        let mut truncated = false;
        'outer: for (_, k) in &keys {
            for t in ix.postings(k) {
                if t == src {
                    continue;
                }
                if out.len() >= budget {
                    truncated = true;
                    break 'outer;
                }
                out.insert(t.clone());
            }
        }
        if let Some(adj) = self.st.adjacency.get(src) {
            out.extend(adj.iter().cloned());
        }
        (out.into_iter().collect(), truncated)
    }

    pub(crate) fn score(&self, record: &LinkRecord) -> LinkScore {
        let pair = PairKey {
            a: record.a.clone(),
            b: record.b.clone(),
        };
        score_link(
            &self.cfg,
            &record.contributions,
            self.cx.rejected(&pair),
            &self.st.index,
        )
    }

    pub(crate) fn score_pair(&self, pair: &PairKey) -> Option<LinkScore> {
        self.st.links.get(pair).map(|r| self.score(r))
    }

    /// Eligibility and strength of a stored link for re-clustering. A link whose last
    /// strength is below the join threshold is not re-scored: populations only grow, so its
    /// score can only have fallen since (new evidence and undone rejections refresh
    /// `last_strength`).
    fn edge_score(&self, pair: &PairKey) -> (bool, u32) {
        let Some(l) = self.st.links.get(pair) else {
            return (false, 0);
        };
        if l.last_strength < to_fixed(self.cfg.clustering.join_threshold) {
            return (false, l.last_strength);
        }
        let sc = self.score(l);
        (sc.eligible, sc.fixed)
    }

    /// Records a fresh strength for a stored link (and its place in the eviction order).
    fn set_last_strength(&mut self, pair: &PairKey, fixed: u32) {
        let Some(l) = self.st.links.get_mut(pair) else {
            return;
        };
        let old = l.last_strength;
        if old == fixed {
            return;
        }
        l.last_strength = fixed;
        self.unweak(pair, old);
        for (x, y) in [(&pair.a, &pair.b), (&pair.b, &pair.a)] {
            self.weak
                .entry(x.clone())
                .or_default()
                .insert((fixed, y.clone()));
        }
    }

    pub(crate) fn remove_link(&mut self, pair: &PairKey) {
        if let Some(l) = self.st.links.remove(pair) {
            self.unweak(pair, l.last_strength);
        }
        for (x, y) in [(&pair.a, &pair.b), (&pair.b, &pair.a)] {
            if let Some(adj) = self.st.adjacency.get_mut(x) {
                adj.remove(y);
                if adj.is_empty() {
                    self.st.adjacency.remove(x);
                }
            }
        }
        self.st.dirty_sources.insert(pair.a.clone());
        self.st.dirty_sources.insert(pair.b.clone());
    }

    fn unweak(&mut self, pair: &PairKey, strength: u32) {
        for (x, y) in [(&pair.a, &pair.b), (&pair.b, &pair.a)] {
            if let Some(set) = self.weak.get_mut(x) {
                set.remove(&(strength, y.clone()));
                if set.is_empty() {
                    self.weak.remove(x);
                }
            }
        }
    }

    /// Makes room for a new link of strength `fixed` at `s`. False when `s` is full of
    /// stronger (or analyst-protected) links.
    fn make_room(&mut self, s: &SourceId, fixed: u32) -> bool {
        let cap = usize_of(self.cfg.limits.max_links_per_source);
        let Some(adj) = self.st.adjacency.get(s) else {
            return true;
        };
        if adj.len() < cap {
            return true;
        }
        let weakest = self.weak.get(s).and_then(|set| {
            set.iter()
                .filter_map(|(w, t)| PairKey::new(s, t).map(|p| (*w, p)))
                .find(|(_, p)| !self.cx.pair_ops.contains_key(p))
        });
        match weakest {
            Some((w, p)) if w < fixed => {
                self.remove_link(&p);
                self.st.counters.links_evicted = self.st.counters.links_evicted.saturating_add(1);
                true
            }
            _ => false,
        }
    }

    /// Re-evaluates the link between `src` and `t` from everything they share now. Returns
    /// whether `t` must join the region re-clustered for `src`: the link is eligible now.
    /// (A link that stopped being eligible needs nothing: its endpoints either share an
    /// actor, which brings `t` in, or sit in different actors, which removing an edge
    /// between them cannot change.)
    fn evaluate_pair(
        &mut self,
        src: &SourceId,
        t: &SourceId,
        at: Timestamp,
        out: &mut Vec<Change>,
    ) -> bool {
        let Some(pair) = PairKey::new(src, t) else {
            return false;
        };
        let (Some(sa), Some(sb)) = (self.st.sources.get(&pair.a), self.st.sources.get(&pair.b))
        else {
            return false;
        };
        let fresh = shared_evidence(&self.cfg, sa, sb);
        let existing = self.st.links.get(&pair);
        let mut contributions = existing
            .map(|l| l.contributions.clone())
            .unwrap_or_default();
        for (k, c) in fresh {
            match contributions.get_mut(&k) {
                Some(old) => {
                    let first = old.first_seen.min(c.first_seen);
                    *old = c;
                    old.first_seen = first;
                }
                None => {
                    contributions.insert(k, c);
                }
            }
        }
        trim_contributions(
            &mut contributions,
            usize_of(self.cfg.limits.max_contributions_per_link),
        );
        if contributions.is_empty() {
            return existing.is_some();
        }
        let score = score_link(
            &self.cfg,
            &contributions,
            self.cx.rejected(&pair),
            &self.st.index,
        );
        let is_new = existing.is_none();
        if is_new {
            if score.fixed < to_fixed(self.cfg.clustering.store_threshold) || score.fixed == 0 {
                return false;
            }
            if !self.make_room(&pair.a, score.fixed) || !self.make_room(&pair.b, score.fixed) {
                self.st.counters.links_refused = self.st.counters.links_refused.saturating_add(1);
                return false;
            }
        }
        let first_seen = contributions
            .values()
            .map(|c| c.first_seen)
            .min()
            .unwrap_or(at);
        let last_seen = contributions
            .values()
            .map(|c| c.last_seen)
            .max()
            .unwrap_or(at);
        let (established_before, old_strength) = match self.st.links.get(&pair) {
            Some(l) => (l.established_at, Some(l.last_strength)),
            None => (None, None),
        };
        if let Some(old) = old_strength {
            self.unweak(&pair, old);
        }
        for (x, y) in [(&pair.a, &pair.b), (&pair.b, &pair.a)] {
            self.weak
                .entry(x.clone())
                .or_default()
                .insert((score.fixed, y.clone()));
        }
        let established_at = match established_before {
            Some(t) => Some(t),
            None if score.eligible => {
                out.push(Change::LinkEstablished {
                    a: pair.a.clone(),
                    b: pair.b.clone(),
                    strength: score.strength,
                    classes: score.contributing_classes(),
                    transitive: score.transitive,
                });
                Some(at)
            }
            None => None,
        };
        self.st.links.insert(
            pair.clone(),
            LinkRecord {
                a: pair.a.clone(),
                b: pair.b.clone(),
                contributions,
                first_seen,
                last_seen,
                established_at,
                last_strength: score.fixed,
            },
        );
        self.st
            .adjacency
            .entry(pair.a.clone())
            .or_default()
            .insert(pair.b.clone());
        self.st
            .adjacency
            .entry(pair.b.clone())
            .or_default()
            .insert(pair.a.clone());
        score.eligible
    }

    // ------------------------------------------------------------------------------------
    // Re-clustering
    // ------------------------------------------------------------------------------------

    /// The closure of `seeds` under eligible links, must-links and actor co-membership,
    /// with the eligibility and strength of every link scored on the way. `Err` when it
    /// exceeds `cap`.
    fn region_scored(
        &self,
        seeds: &BTreeSet<SourceId>,
        cap: Option<usize>,
    ) -> Result<(BTreeSet<SourceId>, ScoreCache), usize> {
        let mut visited: HashSet<SourceId> = HashSet::new();
        let mut eligible: ScoreCache = HashMap::new();
        let mut stack: Vec<SourceId> = seeds
            .iter()
            .filter(|s| self.st.sources.contains_key(*s))
            .cloned()
            .collect();
        while let Some(s) = stack.pop() {
            if visited.contains(&s) {
                continue;
            }
            visited.insert(s.clone());
            if let Some(c) = cap
                && visited.len() > c
            {
                return Err(visited.len());
            }
            if let Some(adj) = self.st.adjacency.get(&s) {
                for t in adj {
                    if visited.contains(t) {
                        continue;
                    }
                    let Some(p) = PairKey::new(&s, t) else {
                        continue;
                    };
                    let ok = match eligible.get(&p) {
                        Some(v) => v.0,
                        None => {
                            let v = self.edge_score(&p);
                            eligible.insert(p, v);
                            v.0
                        }
                    };
                    if ok {
                        stack.push(t.clone());
                    }
                }
            }
            for t in self.cx.must_partners(&s) {
                if !visited.contains(t) {
                    stack.push(t.clone());
                }
            }
            if let Some(a) = self.st.actors.of_source.get(&s)
                && let Some(rec) = self.st.actors.records.get(a)
            {
                for m in &rec.members {
                    if !visited.contains(m) {
                        stack.push(m.clone());
                    }
                }
            }
        }
        Ok((visited.into_iter().collect(), eligible))
    }

    fn partition_region(&self, region: &BTreeSet<SourceId>, cache: &ScoreCache) -> Vec<Block> {
        let ids: Vec<&SourceId> = region.iter().collect();
        let pos: BTreeMap<&SourceId, usize> =
            ids.iter().enumerate().map(|(i, s)| (*s, i)).collect();
        let mut edges = Vec::new();
        for (i, s) in ids.iter().enumerate() {
            let Some(adj) = self.st.adjacency.get(*s) else {
                continue;
            };
            for t in adj
                .range::<SourceId, _>((std::ops::Bound::Excluded(*s), std::ops::Bound::Unbounded))
            {
                let Some(&j) = pos.get(t) else { continue };
                let Some(p) = PairKey::new(s, t) else {
                    continue;
                };
                let (ok, w) = match cache.get(&p) {
                    Some(v) => *v,
                    None => self.edge_score(&p),
                };
                if ok {
                    edges.push(Edge { i, j, w });
                }
            }
        }
        let mut must = Vec::new();
        let mut groups: BTreeSet<usize> = BTreeSet::new();
        for s in &ids {
            if let Some(gs) = self.cx.group_of.get(*s) {
                groups.extend(gs.iter().copied());
            }
        }
        for g in groups {
            let Some((_, members)) = self.cx.groups.get(g) else {
                continue;
            };
            let idx: Vec<usize> = members.iter().filter_map(|m| pos.get(m).copied()).collect();
            if let Some((&first, rest)) = idx.split_first() {
                for &j in rest {
                    must.push((first, j));
                }
            }
        }
        let tags = ids
            .iter()
            .map(|s| self.cx.cannot.get(*s).cloned().unwrap_or_default())
            .collect();
        let limits = ids
            .iter()
            .map(|s| self.cx.limits.get(*s).copied().unwrap_or(0))
            .collect();
        let c = &self.cfg.clustering;
        let input = PartitionInput {
            n: ids.len(),
            edges,
            must,
            tags,
            limits,
            default_limit: c.max_sources_before_review,
            transitive: to_fixed(c.transitive_threshold),
            cohesion: to_fixed(c.cohesion_threshold),
        };
        partition(&input)
            .into_iter()
            .map(|b| Block {
                members: b
                    .members
                    .iter()
                    .filter_map(|&i| ids.get(i).map(|s| (*s).clone()))
                    .collect(),
                review: b.review,
            })
            .collect()
    }

    fn assign_params<'a>(&'a self, cause: &'a Cause) -> AssignParams<'a> {
        AssignParams {
            cause,
            at: self.now(),
            prefix: &self.cfg.output.actor_prefix,
            singleton_events: self.cfg.output.singleton_actor_events,
            default_limit: self.cfg.clustering.max_sources_before_review,
            max_retired: usize_of(self.cfg.limits.max_retired_actors),
            max_lineage: usize_of(self.cfg.limits.max_lineage_records),
        }
    }

    fn recluster_region(
        &mut self,
        region: &BTreeSet<SourceId>,
        cache: &ScoreCache,
        cause: &Cause,
        hint: &Hint,
    ) -> Vec<Change> {
        for (p, &(_, fixed)) in cache {
            self.set_last_strength(p, fixed);
        }
        let blocks = self.partition_region(region, cache);
        let mut actors = std::mem::take(&mut self.st.actors);
        let params = self.assign_params(cause);
        let changes = actors.assign(blocks, hint, &params);
        self.st.actors = actors;
        for s in region {
            self.st.dirty_sources.remove(s);
        }
        changes
    }

    fn recluster(
        &mut self,
        seeds: &BTreeSet<SourceId>,
        cap: Option<usize>,
        cause: &Cause,
        hint: &Hint,
    ) -> Reclustered {
        match self.region_scored(seeds, cap) {
            Ok((region, cache)) => {
                let changes = self.recluster_region(&region, &cache, cause, hint);
                Reclustered {
                    changes,
                    sources: region.len(),
                    deferred: false,
                }
            }
            Err(size) => {
                self.st.dirty_sources.extend(seeds.iter().cloned());
                self.st.counters.regions_deferred =
                    self.st.counters.regions_deferred.saturating_add(1);
                let mut changes = vec![Change::CapacityLimit {
                    limit: "max_component_sources".into(),
                    source: seeds.iter().next().cloned(),
                    detail: format!(
                        "region exceeds {} sources; deferred to settle",
                        size.saturating_sub(1)
                    ),
                }];
                // Every source has an actor, even while its region waits.
                let orphans: Vec<SourceId> = seeds
                    .iter()
                    .filter(|s| {
                        self.st.sources.contains_key(*s)
                            && !self.st.actors.of_source.contains_key(*s)
                    })
                    .cloned()
                    .collect();
                for o in orphans {
                    let mut actors = std::mem::take(&mut self.st.actors);
                    let params = self.assign_params(cause);
                    changes.extend(actors.assign(
                        vec![Block {
                            members: vec![o],
                            review: false,
                        }],
                        &Hint::default(),
                        &params,
                    ));
                    self.st.actors = actors;
                }
                Reclustered {
                    changes,
                    sources: 0,
                    deferred: true,
                }
            }
        }
    }

    /// Re-clusters regions whose links changed since they were last computed: populations
    /// that moved (so anything shared by many became weaker), regions deferred while
    /// ingesting, links dropped for room. After `settle(None)` the partition is a pure
    /// function of the evidence and constraints (below the caps), whatever the input order.
    pub fn settle(&mut self, budget: Option<usize>) -> SettleReport {
        let values = std::mem::take(&mut self.st.dirty_values);
        for k in values {
            let holders: Vec<SourceId> = self.st.index.postings(&k).to_vec();
            self.st.dirty_sources.extend(holders);
        }
        let loosened = std::mem::take(&mut self.st.loosened);
        self.relist(&loosened);
        for k in loosened {
            let holders: Vec<SourceId> = self.st.index.postings(&k).to_vec();
            self.st.relink.extend(holders.iter().cloned());
            self.st.dirty_sources.extend(holders);
        }
        let mut report = SettleReport::default();
        let mut changes = std::mem::take(&mut self.pending);
        let mut processed = 0usize;
        while let Some(s) = self.st.dirty_sources.first().cloned() {
            if budget.is_some_and(|b| processed >= b) {
                break;
            }
            self.st.dirty_sources.remove(&s);
            let relink = self.st.relink.remove(&s);
            if !self.st.sources.contains_key(&s) {
                continue;
            }
            if relink {
                self.relink(&s, &mut changes);
            }
            let r = self.recluster(&BTreeSet::from([s]), None, &Cause::Settle, &Hint::default());
            processed = processed.saturating_add(r.sources.max(1));
            report.regions = report.regions.saturating_add(1);
            changes.extend(r.changes);
        }
        report.sources = u32::try_from(processed).unwrap_or(u32::MAX);
        report.remaining = self.st.dirty_sources.len();
        report.changes = self.emit(changes);
        report
    }

    /// A saturated value lists nobody. One whose population fell under its posting cap is
    /// listed again (one pass over the sources for all of them).
    fn relist(&mut self, keys: &BTreeSet<IndexKey>) {
        let wanted: BTreeSet<IndexKey> = keys
            .iter()
            .filter(|k| {
                self.st
                    .index
                    .entries
                    .get(k)
                    .is_some_and(|e| e.saturated && e.df < self.cfg.posting_cap(k.kind))
            })
            .copied()
            .collect();
        if wanted.is_empty() {
            return;
        }
        let mut found: BTreeMap<IndexKey, BTreeSet<SourceId>> = BTreeMap::new();
        for (id, s) in &self.st.sources {
            let derived = s.sketches.iter().flat_map(StoredSketch::derived_keys);
            for k in s.evidence.keys().copied().chain(derived) {
                if wanted.contains(&k) {
                    found.entry(k).or_default().insert(id.clone());
                }
            }
        }
        for k in wanted {
            let cap = usize_of(self.cfg.posting_cap(k.kind));
            let holders = found.remove(&k).unwrap_or_default();
            if holders.len() >= cap {
                continue;
            }
            if let Some(e) = self.st.index.entries.get_mut(&k) {
                e.saturated = false;
                e.df = e.df.max(u32::try_from(holders.len()).unwrap_or(u32::MAX));
                e.postings = holders.into_iter().collect();
            }
        }
    }

    /// Scores the links of `src` anew (a stored strength is only a lower bound once a
    /// population has shrunk) and forms those it can now have. Bounded like an ingest.
    fn relink(&mut self, src: &SourceId, changes: &mut Vec<Change>) {
        let linked: Vec<PairKey> = self
            .st
            .adjacency
            .get(src)
            .map(|adj| adj.iter().filter_map(|t| PairKey::new(src, t)).collect())
            .unwrap_or_default();
        for pair in linked {
            if let Some(fixed) = self.st.links.get(&pair).map(|l| self.score(l).fixed) {
                self.set_last_strength(&pair, fixed);
            }
        }
        let at = self.now();
        for t in self.candidates(src).0 {
            let eligible = self.evaluate_pair(src, &t, at, changes);
            if eligible {
                self.st.dirty_sources.insert(t);
            }
        }
    }

    /// Re-clusters everything (for example after restoring with a new configuration).
    pub fn recluster_all(&mut self) -> SettleReport {
        let all: Vec<SourceId> = self.st.sources.keys().cloned().collect();
        self.st.dirty_sources.extend(all);
        self.settle(None)
    }

    /// Ends quiet campaigns (time from the environment).
    pub fn tick(&mut self) -> Vec<ChangeEvent> {
        let now = self.now();
        self.tick_at(now)
    }

    fn tick_at(&mut self, at: Timestamp) -> Vec<ChangeEvent> {
        let mut split = std::mem::take(&mut self.pending);
        split.extend(self.unmerge_campaigns(&Cause::Settle));
        split.extend(self.withdraw_from_campaigns(&Cause::Settle));
        let actors = &self.st.actors;
        let index = &self.st.index;
        let cfg = &self.cfg;
        let actor_of = |s: &SourceId| actors.of_source.get(s).cloned();
        let identifying = |tool: &str| identifying_tool(cfg, index, tool);
        // Merges first (actor merges since the last tick may reveal one operation), then
        // quiet campaigns end.
        let mut ch = self.st.campaigns.merge_pass(
            None,
            &cfg.campaign,
            &actor_of,
            &identifying,
            &self.cx.campaigns_apart,
        );
        ch.extend(self.st.campaigns.tick(at, &self.cfg.campaign));
        split.append(&mut ch);
        self.emit(split)
    }

    /// Activity whose tie to its campaign was withdrawn leaves it (and goes back when the
    /// tie does). Not while re-clustering is owed: actors may not be what they will be.
    fn withdraw_from_campaigns(&mut self, cause: &Cause) -> Vec<Change> {
        if !self.st.dirty_sources.is_empty()
            || !self.st.dirty_values.is_empty()
            || !self.st.loosened.is_empty()
        {
            return Vec::new();
        }
        let actors = &self.st.actors;
        let index = &self.st.index;
        let sources = &self.st.sources;
        let cfg = &self.cfg;
        let cx = &self.cx;
        let actor_of = |s: &SourceId| actors.of_source.get(s).cloned();
        let identifying = |tool: &str| identifying_tool(cfg, index, tool);
        let known = |s: &SourceId| sources.contains_key(s) && actors.of_source.contains_key(s);
        let exempt = |rec: &crate::campaign::CampaignRecord| {
            cx.campaigns_pinned
                .iter()
                .any(|(a, b)| *a == rec.id || *b == rec.id)
                || cx.campaigns_apart.iter().any(|(_, left, right)| {
                    rec.participants
                        .keys()
                        .any(|s| left.contains(s) || right.contains(s))
                })
        };
        self.st.campaigns.withdraw_unsupported(&Withdrawal {
            rule: &cfg.campaign,
            actor_of: &actor_of,
            identifying_tool: &identifying,
            known: &known,
            exempt: &exempt,
            prefix: &cfg.output.campaign_prefix,
            cause,
        })
    }

    /// Takes apart merged campaigns that the evidence no longer ties together.
    fn unmerge_campaigns(&mut self, cause: &Cause) -> Vec<Change> {
        let actors = &self.st.actors;
        let index = &self.st.index;
        let sources = &self.st.sources;
        let cfg = &self.cfg;
        let actor_of = |s: &SourceId| actors.of_source.get(s).cloned();
        let identifying = |tool: &str| identifying_tool(cfg, index, tool);
        let known = |s: &SourceId| sources.contains_key(s) && actors.of_source.contains_key(s);
        self.st.campaigns.unmerge_unsupported(
            &cfg.campaign,
            &actor_of,
            &identifying,
            &known,
            &self.cx.campaigns_pinned,
            cause,
        )
    }

    /// Checks a campaign merge and describes it.
    fn plan_campaign_merge(&self, campaigns: &[CampaignId]) -> Result<Effect, OpError> {
        let all = &self.st.campaigns;
        let mut ids: Vec<CampaignId> = Vec::new();
        for c in campaigns {
            let id = all
                .resolve(c)
                .ok_or_else(|| OpError::UnknownCampaign(c.clone()))?;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        let records: Vec<_> = ids.iter().filter_map(|id| all.records.get(id)).collect();
        for (i, a) in records.iter().enumerate() {
            for b in records.iter().skip(i.saturating_add(1)) {
                if let Some(op) = a.kept_apart(b, &self.cx.campaigns_apart) {
                    return Err(OpError::Conflict(op));
                }
            }
        }
        let strands = |id: &CampaignId| -> Vec<CampaignId> {
            let mut out: Vec<CampaignId> = match all.records.get(id) {
                Some(r) if !r.strands.is_empty() => r.strands.keys().cloned().collect(),
                _ => vec![id.clone()],
            };
            // With its own and earlier identifiers that have no sources left: a split that is
            // undone later puts sources back into them.
            for name in std::iter::once(id.clone()).chain(all.aliases_of(id)) {
                if !out.contains(&name) {
                    out.push(name);
                }
            }
            out
        };
        match ids.split_first() {
            Some((survivor, others)) if !others.is_empty() => Ok(Effect::CampaignMerge {
                survivor: survivor.clone(),
                strands: strands(survivor),
                parts: others.iter().map(|o| (o.clone(), strands(o))).collect(),
            }),
            _ => Err(OpError::Invalid(
                "merge needs two or more distinct campaigns".into(),
            )),
        }
    }

    /// Checks a campaign split and describes it, naming the new campaign.
    fn plan_campaign_split(
        &mut self,
        campaign: &CampaignId,
        sources: &[SourceId],
    ) -> Result<Effect, OpError> {
        let id = self
            .st
            .campaigns
            .resolve(campaign)
            .ok_or_else(|| OpError::UnknownCampaign(campaign.clone()))?;
        let rec = self
            .st
            .campaigns
            .records
            .get(&id)
            .ok_or_else(|| OpError::UnknownCampaign(campaign.clone()))?;
        let moved: BTreeSet<SourceId> = sources.iter().cloned().collect();
        if moved.is_empty()
            || moved.len() >= rec.participants.len()
            || !moved.iter().all(|s| rec.participants.contains_key(s))
        {
            return Err(OpError::Invalid(
                "split needs a non-empty proper subset of the campaign's sources".into(),
            ));
        }
        let stayed: Vec<SourceId> = rec
            .participants
            .keys()
            .filter(|s| !moved.contains(*s))
            .cloned()
            .collect();
        self.st.campaigns.next = self.st.campaigns.next.saturating_add(1);
        let new_campaign = CampaignId::new(format!(
            "{}{:06}",
            self.cfg.output.campaign_prefix, self.st.campaigns.next
        ))
        .map_err(|e| OpError::Invalid(format!("campaign identifier: {e}")))?;
        Ok(Effect::CampaignSplit {
            campaign: id,
            new_campaign,
            moved: moved.into_iter().collect(),
            stayed,
            origins: Vec::new(),
        })
    }

    /// Carries out the campaign side of an operation just logged.
    fn perform_campaign_effect(&mut self, effect: &Effect, op: &OpId) -> Vec<Change> {
        let actors = &self.st.actors;
        let actor_of = |s: &SourceId| actors.of_source.get(s).cloned();
        let rule = &self.cfg.campaign;
        let mut changes = Vec::new();
        match effect {
            Effect::CampaignMerge {
                survivor, parts, ..
            } => {
                for (id, _) in parts {
                    changes.extend(self.st.campaigns.absorb(survivor, id, rule, &actor_of));
                }
            }
            Effect::CampaignSplit {
                campaign,
                new_campaign,
                moved,
                ..
            } => {
                let got =
                    self.st
                        .campaigns
                        .split_off(campaign, new_campaign, moved, rule, &actor_of);
                if let Some(OpRecord {
                    effect: Effect::CampaignSplit { origins, .. },
                    ..
                }) = self.st.ops.last_mut()
                {
                    *origins = got;
                }
                changes.push(Change::CampaignSplit {
                    campaign: campaign.clone(),
                    split_off: vec![new_campaign.clone()],
                    cause: Cause::Analyst { op: op.clone() },
                });
            }
            _ => {}
        }
        changes
    }

    /// Reverses the campaign side of an operation.
    fn undo_campaign_effect(&mut self, effect: &Effect, op: &OpId) -> Vec<Change> {
        let actors = &self.st.actors;
        let actor_of = |s: &SourceId| actors.of_source.get(s).cloned();
        let rule = &self.cfg.campaign;
        let mut changes = Vec::new();
        match effect {
            Effect::CampaignMerge { parts, .. } => {
                for (id, strands) in parts.iter().rev() {
                    let Some(holder) = self.st.campaigns.holder_of(id) else {
                        continue;
                    };
                    if self
                        .st
                        .campaigns
                        .detach(&holder, id, strands, rule, &actor_of)
                    {
                        changes.push(Change::CampaignSplit {
                            campaign: holder,
                            split_off: vec![id.clone()],
                            cause: Cause::Undo { op: op.clone() },
                        });
                    }
                }
            }
            Effect::CampaignSplit {
                campaign,
                new_campaign,
                moved,
                origins,
                ..
            } => {
                // A later split of these sources recorded the campaign that now goes away as
                // where they came from: they came, before that, from where this split found
                // them. Without this, undoing oldest first would leave them together.
                for later in self.st.ops.iter_mut().filter(|o| o.is_active()) {
                    let Effect::CampaignSplit {
                        origins: theirs, ..
                    } = &mut later.effect
                    else {
                        continue;
                    };
                    for (source, strand) in theirs.iter_mut() {
                        if strand == new_campaign
                            && let Some((_, mine)) = origins.iter().find(|(s, _)| s == source)
                        {
                            strand.clone_from(mine);
                        }
                    }
                }
                let all = &mut self.st.campaigns;
                let (Some(from), Some(to)) = (all.resolve(new_campaign), all.resolve(campaign))
                else {
                    return changes;
                };
                // Also when the two have been merged again (`from == to`): the sources still
                // go back into the strands they came from.
                let mut taken = all.extract(&from, moved, rule, &actor_of);
                for (source, strand, _) in &mut taken {
                    if let Some((_, origin)) = origins.iter().find(|(s, _)| s == source) {
                        strand.clone_from(origin);
                    }
                }
                // A strand that has left the campaign since (its merge was undone) gets its
                // sources back where it is now.
                let mut by_home: BTreeMap<CampaignId, Vec<_>> = BTreeMap::new();
                for mut item in taken {
                    let home = match all.holder_of(&item.1) {
                        Some(home) if home != from => home,
                        // The strand is the dissolved campaign itself, or nowhere.
                        Some(_) if from != to => {
                            if item.1 == from {
                                item.1.clone_from(&to);
                            }
                            to.clone()
                        }
                        _ => to.clone(),
                    };
                    by_home.entry(home).or_default().push(item);
                }
                for (home, items) in by_home {
                    all.insert(&home, items, rule, &actor_of);
                }
                if from != to {
                    changes.extend(all.retire_if_empty(&from, &to));
                }
            }
            _ => {}
        }
        changes
    }

    /// Forgets sources not seen for `limits.source_ttl_secs` (time from the environment):
    /// their evidence, links and actor membership go; actors left without sources are
    /// retired as expired, and the remaining members of the others are re-clustered (a
    /// forgotten source may have bridged them). Sources named by an analyst operation in
    /// force are kept. Campaign participation is kept as history.
    pub fn expire(&mut self) -> ExpireReport {
        let now = self.now();
        self.expire_at(now)
    }

    /// Sources an analyst operation in force names.
    pub(crate) fn constrained_sources(&self) -> BTreeSet<SourceId> {
        let mut out = BTreeSet::new();
        for o in self.st.ops.iter().filter(|o| o.is_active()) {
            match &o.effect {
                Effect::MustLink { sources } => out.extend(sources.iter().cloned()),
                Effect::CannotLink { left, right } => {
                    out.extend(left.iter().cloned());
                    out.extend(right.iter().cloned());
                }
                Effect::Reject { pair, .. } => {
                    out.insert(pair.a.clone());
                    out.insert(pair.b.clone());
                }
                Effect::ReviewLimit { sources, .. } => out.extend(sources.iter().cloned()),
                Effect::CampaignSplit { moved, stayed, .. } => {
                    out.extend(moved.iter().cloned());
                    out.extend(stayed.iter().cloned());
                }
                Effect::Name { .. }
                | Effect::Annotate { .. }
                | Effect::CampaignMerge { .. }
                | Effect::None => {}
            }
        }
        out
    }

    /// Removes one source's evidence, links and state, and takes it out of the populations
    /// of the values it holds. A value that is rarer now weighs more in the links of those
    /// that still hold it: `settle` re-clusters them.
    pub(crate) fn forget_source(&mut self, s: &SourceId) {
        let Some(state) = self.st.sources.remove(s) else {
            return;
        };
        let mut keys: BTreeSet<IndexKey> = state.evidence.keys().copied().collect();
        for sk in &state.sketches {
            keys.extend(sk.derived_keys());
        }
        for k in keys {
            if let Some((before, _)) = self.st.index.forget(&k, s)
                && (self.cfg.discount_for(k.kind).changes_at(before)
                    || self.st.index.entries.get(&k).is_some_and(|e| e.saturated))
            {
                self.st.loosened.insert(k);
            }
        }
        let neighbours: Vec<SourceId> = self
            .st
            .adjacency
            .get(s)
            .map(|a| a.iter().cloned().collect())
            .unwrap_or_default();
        for n in neighbours {
            if let Some(p) = PairKey::new(s, &n) {
                self.remove_link(&p);
            }
        }
        self.st.adjacency.remove(s);
        self.weak.remove(s);
        self.st.dirty_sources.remove(s);
        self.st.relink.remove(s);
    }

    fn expire_at(&mut self, at: Timestamp) -> ExpireReport {
        let mut report = ExpireReport::default();
        let ttl = self.cfg.limits.source_ttl_secs;
        if ttl == 0 {
            return report;
        }
        let cutoff = Timestamp(at.millis().saturating_sub(ttl.saturating_mul(1000)));
        let constrained = self.constrained_sources();
        let mut old: Vec<(Timestamp, SourceId)> = Vec::new();
        for (s, st) in &self.st.sources {
            if st.last_seen >= cutoff {
                continue;
            }
            if constrained.contains(s) {
                report.kept_constrained = report.kept_constrained.saturating_add(1);
                continue;
            }
            old.push((st.last_seen, s.clone()));
        }
        old.sort();
        let max = usize_of(self.cfg.limits.max_expired_per_call);
        report.remaining = old.len().saturating_sub(max);
        let gone: BTreeSet<SourceId> = old.into_iter().take(max).map(|(_, s)| s).collect();
        if gone.is_empty() {
            return report;
        }
        for s in &gone {
            self.forget_source(s);
        }
        let (affected, mut changes) = self.st.actors.forget(
            &gone,
            at,
            usize_of(self.cfg.limits.max_retired_actors),
            usize_of(self.cfg.limits.max_lineage_records),
            32,
        );
        // Re-cluster what is left of each actor that lost sources, keeping its identifier.
        let cap = usize_of(self.cfg.limits.max_component_sources);
        for (actor, lost, retired) in &affected {
            if *retired {
                report.actors_retired.push(actor.clone());
                continue;
            }
            report.actors_shrunk.push(actor.clone());
            let Some(members) = self.st.actors.records.get(actor).map(|r| r.members.clone()) else {
                continue;
            };
            let cause = Cause::Expiry {
                sources: lost.iter().take(32).cloned().collect(),
                total: lost.len(),
            };
            let hint = Hint {
                prior: BTreeMap::new(),
                preferred: Some(actor.clone()),
            };
            let r = self.recluster(&members, Some(cap), &cause, &hint);
            changes.extend(r.changes);
        }
        report.sources_expired = u64::try_from(gone.len()).unwrap_or(u64::MAX);
        self.st.counters.sources_expired = self
            .st
            .counters
            .sources_expired
            .saturating_add(report.sources_expired);
        report.changes = self.emit(changes);
        report
    }

    /// Forgets weak evidence older than `weak_evidence_ttl_secs` and prunes links that no
    /// longer carry any weight (time from the environment).
    pub fn maintain(&mut self) -> MaintainReport {
        let now = self.now();
        self.maintain_at(now)
    }

    fn maintain_at(&mut self, at: Timestamp) -> MaintainReport {
        let mut report = MaintainReport::default();
        let ttl = self.cfg.limits.weak_evidence_ttl_secs.saturating_mul(1000);
        let cutoff = Timestamp(at.millis().saturating_sub(ttl));
        let mut removals: Vec<(SourceId, IndexKey)> = Vec::new();
        for (s, st) in self.st.sources.iter_mut() {
            let old: Vec<IndexKey> = st
                .evidence
                .iter()
                .filter(|(k, e)| k.kind.is_weak() && e.last_seen < cutoff)
                .map(|(k, _)| *k)
                .collect();
            for k in old {
                st.evidence.remove(&k);
                removals.push((s.clone(), k));
            }
            let before = st.sketches.len();
            let mut gone_keys = Vec::new();
            st.sketches.retain(|sk| {
                let keep = sk.last_seen >= cutoff;
                if !keep {
                    gone_keys.extend(sk.derived_keys());
                }
                keep
            });
            let still: BTreeSet<IndexKey> = st
                .sketches
                .iter()
                .flat_map(StoredSketch::derived_keys)
                .collect();
            for k in gone_keys {
                if !still.contains(&k) {
                    removals.push((s.clone(), k));
                }
            }
            report.evidence_evicted = report
                .evidence_evicted
                .saturating_add(before.saturating_sub(st.sketches.len()) as u64);
        }
        for (s, k) in removals {
            if !matches!(
                k.kind,
                EvidenceKind::BehaviourBand | EvidenceKind::BehaviourHash
            ) {
                report.evidence_evicted = report.evidence_evicted.saturating_add(1);
            }
            self.st.index.remove_posting(&k, &s);
        }
        let store = to_fixed(self.cfg.clustering.store_threshold);
        let weak: Vec<PairKey> = self
            .st
            .links
            .iter()
            .filter(|(p, _)| !self.cx.pair_ops.contains_key(*p))
            .filter(|(_, l)| {
                let sc = self.score(l);
                sc.fixed < store || sc.fixed == 0
            })
            .map(|(p, _)| p.clone())
            .collect();
        for p in weak {
            self.remove_link(&p);
            // Pruned links carried no weight: the partition is unaffected.
            self.st.dirty_sources.remove(&p.a);
            self.st.dirty_sources.remove(&p.b);
            report.links_pruned = report.links_pruned.saturating_add(1);
        }
        let c = &mut self.st.counters;
        c.evidence_evicted = c.evidence_evicted.saturating_add(report.evidence_evicted);
        c.links_pruned = c.links_pruned.saturating_add(report.links_pruned);
        report
    }

    // ------------------------------------------------------------------------------------
    // Analyst operations
    // ------------------------------------------------------------------------------------

    fn new_op_id(&mut self) -> OpId {
        loop {
            self.st.next_op = self.st.next_op.saturating_add(1);
            let s = format!("{}{:06}", self.cfg.output.op_prefix, self.st.next_op);
            if let Ok(id) = OpId::new(&s)
                && !self.st.ops.iter().any(|o| o.id == id)
            {
                return id;
            }
        }
    }

    fn known(&self, s: &SourceId) -> Result<(), OpError> {
        if self.st.sources.contains_key(s) {
            Ok(())
        } else {
            Err(OpError::UnknownSource(s.clone()))
        }
    }

    fn live_actor(&self, a: &ActorId) -> Result<&ActorRecord, OpError> {
        self.st
            .actors
            .records
            .get(a)
            .filter(|r| r.is_live())
            .ok_or_else(|| OpError::UnknownActor(a.clone()))
    }

    /// The operation of a must-link group that joins `x`'s closure to a member of `y`.
    fn must_conflict(&self, x: &BTreeSet<SourceId>, y: &BTreeSet<SourceId>) -> Option<OpId> {
        let mut closure = BTreeSet::new();
        for s in x {
            closure.extend(self.cx.closure(s));
        }
        if closure.is_disjoint(y) {
            return None;
        }
        self.cx
            .groups
            .iter()
            .find(|(_, m)| m.iter().any(|s| y.contains(s)) && m.iter().all(|s| closure.contains(s)))
            .map(|(op, _)| op.clone())
            .or_else(|| self.cx.groups.first().map(|(op, _)| op.clone()))
    }

    fn check_can_join(&self, a: &SourceId, b: &SourceId) -> Result<(), OpError> {
        let (ca, cb) = (self.cx.closure(a), self.cx.closure(b));
        let (ta, tb) = (self.cx.tags_of(&ca), self.cx.tags_of(&cb));
        match self.cx.separating_op(&ta, &tb) {
            Some(op) => Err(OpError::Conflict(op)),
            None => Ok(()),
        }
    }

    fn check_text(s: &str, max: usize, what: &str) -> Result<(), OpError> {
        if s.len() > max || s.chars().any(|c| c.is_control() && c != '\n') {
            Err(OpError::Invalid(format!(
                "{what}: at most {max} bytes, no control characters"
            )))
        } else {
            Ok(())
        }
    }

    /// Applies an analyst operation (time from the environment). Analyst constraints
    /// override automatic decisions and survive re-clustering until undone.
    pub fn apply(&mut self, op: AnalystOp) -> Result<OpOutcome, OpError> {
        let now = self.now();
        self.apply_at(op, now)
    }

    fn apply_at(&mut self, op: AnalystOp, at: Timestamp) -> Result<OpOutcome, OpError> {
        Self::check_text(&op.author, 256, "author")?;
        Self::check_text(&op.reason, 4096, "reason")?;
        if self.st.ops.len() >= usize_of(self.cfg.limits.max_ops) {
            return Err(OpError::LogFull);
        }
        let mut seeds: BTreeSet<SourceId> = BTreeSet::new();
        let mut preferred = None;
        let effect = match &op.action {
            AnalystAction::Merge { actors } => {
                let distinct: BTreeSet<&ActorId> = actors.iter().collect();
                if actors.len() < 2 || distinct.len() != actors.len() {
                    return Err(OpError::Invalid(
                        "merge needs two or more distinct actors".into(),
                    ));
                }
                let mut sources = BTreeSet::new();
                for a in actors {
                    sources.extend(self.live_actor(a)?.members.iter().cloned());
                }
                let tags = self.cx.tags_of(&sources);
                if let Some(&(k, _)) = tags.iter().find(|&&(k, side)| tags.contains(&(k, !side)))
                    && let Some(op) = self.cx.cannot_ops.get(usize_of(k))
                {
                    return Err(OpError::Conflict(op.clone()));
                }
                seeds.extend(sources.iter().cloned());
                preferred = actors.first().cloned();
                Effect::MustLink {
                    sources: sources.into_iter().collect(),
                }
            }
            AnalystAction::Split {
                actor,
                sources,
                name,
            } => {
                if let Some(n) = name {
                    Self::check_text(n, 128, "name")?;
                }
                let rec = self.live_actor(actor)?;
                let moved: BTreeSet<SourceId> = sources.iter().cloned().collect();
                if moved.is_empty()
                    || !moved.is_subset(&rec.members)
                    || moved.len() == rec.members.len()
                {
                    return Err(OpError::Invalid(
                        "split needs a non-empty proper subset of the actor's sources".into(),
                    ));
                }
                let remaining: BTreeSet<SourceId> =
                    rec.members.difference(&moved).cloned().collect();
                if let Some(op) = self.must_conflict(&moved, &remaining) {
                    return Err(OpError::Conflict(op));
                }
                seeds.extend(rec.members.iter().cloned());
                Effect::CannotLink {
                    left: moved.into_iter().collect(),
                    right: remaining.into_iter().collect(),
                }
            }
            AnalystAction::PinTogether { a, b } | AnalystAction::ConfirmLink { a, b } => {
                self.known(a)?;
                self.known(b)?;
                let pair = PairKey::new(a, b).ok_or_else(|| {
                    OpError::Invalid("a source cannot be pinned to itself".into())
                })?;
                if matches!(op.action, AnalystAction::ConfirmLink { .. })
                    && !self.st.links.contains_key(&pair)
                {
                    return Err(OpError::NoSuchLink(a.clone(), b.clone()));
                }
                self.check_can_join(a, b)?;
                seeds.extend([a.clone(), b.clone()]);
                Effect::MustLink {
                    sources: vec![pair.a, pair.b],
                }
            }
            AnalystAction::PinApart { a, b } => {
                self.known(a)?;
                self.known(b)?;
                if a == b {
                    return Err(OpError::Invalid(
                        "a source cannot be kept apart from itself".into(),
                    ));
                }
                if let Some(op) =
                    self.must_conflict(&BTreeSet::from([a.clone()]), &BTreeSet::from([b.clone()]))
                {
                    return Err(OpError::Conflict(op));
                }
                seeds.extend([a.clone(), b.clone()]);
                Effect::CannotLink {
                    left: vec![a.clone()],
                    right: vec![b.clone()],
                }
            }
            AnalystAction::RejectLink { a, b } => {
                self.known(a)?;
                self.known(b)?;
                let pair =
                    PairKey::new(a, b).ok_or_else(|| OpError::NoSuchLink(a.clone(), b.clone()))?;
                let link = self
                    .st
                    .links
                    .get(&pair)
                    .ok_or_else(|| OpError::NoSuchLink(a.clone(), b.clone()))?;
                seeds.extend([a.clone(), b.clone()]);
                Effect::Reject {
                    keys: link.contributions.keys().copied().collect(),
                    pair,
                }
            }
            AnalystAction::Name { actor, name } => {
                if let Some(n) = name {
                    Self::check_text(n, 128, "name")?;
                }
                let previous = self.live_actor(actor)?.name.clone();
                Effect::Name {
                    actor: actor.clone(),
                    previous,
                }
            }
            AnalystAction::Annotate { actor, note } => {
                Self::check_text(note, 4096, "note")?;
                let rec = self.live_actor(actor)?;
                if rec.notes.len() >= usize_of(self.cfg.limits.max_notes_per_actor) {
                    return Err(OpError::Invalid("too many notes on this actor".into()));
                }
                Effect::Annotate {
                    actor: actor.clone(),
                }
            }
            AnalystAction::RaiseReviewLimit { actor, limit } => {
                let rec = self.live_actor(actor)?;
                if (*limit as usize) < rec.members.len() || *limit < 2 {
                    return Err(OpError::Invalid("limit below the actor's size".into()));
                }
                seeds.extend(rec.members.iter().cloned());
                Effect::ReviewLimit {
                    sources: rec.members.iter().cloned().collect(),
                    limit: *limit,
                    actor: actor.clone(),
                    previous_flag: rec.review_required,
                }
            }
            AnalystAction::MergeCampaigns { campaigns } => self.plan_campaign_merge(campaigns)?,
            AnalystAction::SplitCampaign { campaign, sources } => {
                self.plan_campaign_split(campaign, sources)?
            }
            AnalystAction::Undo { .. } => {
                return Err(OpError::Invalid("use Clusterer::undo".into()));
            }
        };
        let id = self.new_op_id();
        // Immediate effects on annotations.
        match (&op.action, &effect) {
            (AnalystAction::Name { actor, name }, _) => {
                if let Some(r) = self.st.actors.records.get_mut(actor) {
                    r.name = name.clone();
                    r.touch();
                }
            }
            (AnalystAction::Annotate { actor, note }, _) => {
                if let Some(r) = self.st.actors.records.get_mut(actor) {
                    r.notes.push(Note {
                        author: op.author.clone(),
                        text: note.clone(),
                        at,
                        op: id.clone(),
                    });
                    r.touch();
                }
            }
            (_, Effect::ReviewLimit { actor, .. }) => {
                if let Some(r) = self.st.actors.records.get_mut(actor) {
                    r.review_required = false;
                    r.touch();
                }
            }
            _ => {}
        }
        let context = match &op.action {
            AnalystAction::Merge { actors } => actors.first().cloned(),
            AnalystAction::Split { actor, .. }
            | AnalystAction::Name { actor, .. }
            | AnalystAction::Annotate { actor, .. }
            | AnalystAction::RaiseReviewLimit { actor, .. } => Some(actor.clone()),
            AnalystAction::PinTogether { a, .. }
            | AnalystAction::PinApart { a, .. }
            | AnalystAction::ConfirmLink { a, .. }
            | AnalystAction::RejectLink { a, .. } => self.st.actors.of_source.get(a).cloned(),
            AnalystAction::Undo { .. } => None,
            AnalystAction::MergeCampaigns { campaigns } => {
                campaigns.first().and_then(|c| self.campaign_actor(c))
            }
            AnalystAction::SplitCampaign { campaign, .. } => self.campaign_actor(campaign),
        };
        let campaign_effect = matches!(
            effect,
            Effect::CampaignMerge { .. } | Effect::CampaignSplit { .. }
        )
        .then(|| effect.clone());
        self.st.ops.push(OpRecord {
            id: id.clone(),
            at,
            author: op.author.clone(),
            reason: op.reason.clone(),
            action: op.action.clone(),
            effect,
            prior: Vec::new(),
            undone: None,
            actors: Vec::new(),
            new_actor: None,
        });
        self.cx = ConstraintIndex::build(&self.st.ops);
        let mut changes = vec![Change::AnalystOperation {
            op: id.clone(),
            action: op.action.name().into(),
            author: op.author.clone(),
            reason: op.reason.clone(),
        }];
        if !seeds.is_empty() {
            let (region, cache) = self.region_scored(&seeds, None).unwrap_or_default();
            let prior: Vec<(SourceId, ActorId)> = region
                .iter()
                .filter_map(|s| {
                    self.st
                        .actors
                        .of_source
                        .get(s)
                        .map(|a| (s.clone(), a.clone()))
                })
                .collect();
            if let Some(rec) = self.st.ops.last_mut() {
                rec.prior = prior;
            }
            let cause = Cause::Analyst { op: id.clone() };
            let hint = Hint {
                prior: BTreeMap::new(),
                preferred,
            };
            changes.extend(self.recluster_region(&region, &cache, &cause, &hint));
        }
        match &campaign_effect {
            Some(effect) => changes.extend(self.perform_campaign_effect(effect, &id)),
            // Actors changed: a campaign merge may have lost what justified it.
            None => changes.extend(self.unmerge_campaigns(&Cause::Analyst { op: id.clone() })),
        }
        // A split: the actor that received the moved sources, named as asked.
        let mut new_actor = None;
        if let AnalystAction::Split {
            actor,
            sources,
            name,
        } = &op.action
        {
            new_actor = sources
                .first()
                .and_then(|s| self.st.actors.of_source.get(s))
                .filter(|a| *a != actor)
                .cloned();
            if let (Some(n), Some(a)) = (name, &new_actor)
                && let Some(r) = self.st.actors.records.get_mut(a)
            {
                r.name = Some(n.clone());
                r.touch();
            }
        }
        let touched = actors_in(&changes, context.as_ref());
        if let Some(rec) = self.st.ops.last_mut() {
            rec.actors = touched;
            rec.new_actor = new_actor;
        }
        let changes = self.emit(changes);
        Ok(OpOutcome { op: id, changes })
    }

    /// The first actor taking part in a campaign.
    fn campaign_actor(&self, campaign: &CampaignId) -> Option<ActorId> {
        let id = self.st.campaigns.resolve(campaign)?;
        let rec = self.st.campaigns.records.get(&id)?;
        rec.participants
            .keys()
            .find_map(|s| self.st.actors.of_source.get(s).cloned())
    }

    /// Applies an analyst operation only if `actor` is still at `revision` (the revision the
    /// caller read, [`ActorRecord::revision`]); otherwise refuses with [`OpError::Stale`] and
    /// changes nothing.
    pub fn apply_expecting(
        &mut self,
        op: AnalystOp,
        actor: &ActorId,
        revision: u64,
    ) -> Result<OpOutcome, OpError> {
        let current = self
            .st
            .actors
            .records
            .get(actor)
            .map(|r| r.revision)
            .ok_or_else(|| OpError::UnknownActor(actor.clone()))?;
        if current != revision {
            return Err(OpError::Stale {
                actor: actor.clone(),
                expected: revision,
                current,
            });
        }
        self.apply(op)
    }

    /// Undoes an operation (time from the environment). The undo is itself logged; when
    /// nothing else changed in between, the partition and actor identifiers return exactly
    /// to their state before the operation.
    pub fn undo(&mut self, op: &OpId, author: &str, reason: &str) -> Result<OpOutcome, OpError> {
        let now = self.now();
        self.undo_at(op, author, reason, now)
    }

    fn undo_at(
        &mut self,
        target: &OpId,
        author: &str,
        reason: &str,
        at: Timestamp,
    ) -> Result<OpOutcome, OpError> {
        Self::check_text(author, 256, "author")?;
        Self::check_text(reason, 4096, "reason")?;
        let idx = self
            .st
            .ops
            .iter()
            .position(|o| &o.id == target)
            .ok_or_else(|| OpError::UnknownOp(target.clone()))?;
        let rec = self
            .st
            .ops
            .get(idx)
            .cloned()
            .ok_or_else(|| OpError::UnknownOp(target.clone()))?;
        if rec.undone.is_some() {
            return Err(OpError::AlreadyUndone(target.clone()));
        }
        if matches!(rec.action, AnalystAction::Undo { .. }) {
            return Err(OpError::Invalid(
                "an undo cannot be undone; re-apply the operation".into(),
            ));
        }
        if self.st.ops.len() >= usize_of(self.cfg.limits.max_ops) {
            return Err(OpError::LogFull);
        }
        let id = self.new_op_id();
        if let Some(r) = self.st.ops.get_mut(idx) {
            r.undone = Some(UndoInfo {
                op: id.clone(),
                author: author.into(),
                reason: reason.into(),
                at,
            });
        }
        self.st.ops.push(OpRecord {
            id: id.clone(),
            at,
            author: author.into(),
            reason: reason.into(),
            action: AnalystAction::Undo { op: target.clone() },
            effect: Effect::None,
            prior: Vec::new(),
            undone: None,
            actors: Vec::new(),
            new_actor: None,
        });
        self.cx = ConstraintIndex::build(&self.st.ops);
        let mut seeds: BTreeSet<SourceId> = BTreeSet::new();
        match &rec.effect {
            Effect::Name { actor, previous } => {
                if let Some(r) = self.st.actors.records.get_mut(actor) {
                    r.name = previous.clone();
                    r.touch();
                }
            }
            Effect::Annotate { actor } => {
                if let Some(r) = self.st.actors.records.get_mut(actor) {
                    r.notes.retain(|n| &n.op != target);
                    r.touch();
                }
            }
            Effect::ReviewLimit {
                actor,
                previous_flag,
                sources,
                ..
            } => {
                if let Some(r) = self.st.actors.records.get_mut(actor) {
                    r.review_required = *previous_flag;
                    r.touch();
                }
                seeds.extend(sources.iter().cloned());
            }
            Effect::MustLink { sources } => seeds.extend(sources.iter().cloned()),
            Effect::CannotLink { left, right } => {
                seeds.extend(left.iter().cloned());
                seeds.extend(right.iter().cloned());
            }
            Effect::Reject { pair, .. } => {
                // The rejected evidence counts again: the link may be stronger than recorded.
                if let Some(sc) = self.score_pair(pair) {
                    self.set_last_strength(pair, sc.fixed);
                }
                seeds.extend([pair.a.clone(), pair.b.clone()]);
            }
            Effect::CampaignMerge { .. } | Effect::CampaignSplit { .. } | Effect::None => {}
        }
        seeds.extend(rec.prior.iter().map(|(s, _)| s.clone()));
        // Sources forgotten since (expiry) cannot be re-clustered.
        seeds.retain(|s| self.st.sources.contains_key(s));
        let mut changes = vec![Change::AnalystUndo {
            op: id.clone(),
            undone: target.clone(),
            author: author.into(),
            reason: reason.into(),
        }];
        if !seeds.is_empty() {
            let (region, cache) = self.region_scored(&seeds, None).unwrap_or_default();
            let prior: BTreeMap<SourceId, ActorId> = rec
                .prior
                .iter()
                .filter(|(s, _)| region.contains(s))
                .cloned()
                .collect();
            let cause = Cause::Undo { op: id.clone() };
            let hint = Hint {
                prior,
                preferred: None,
            };
            changes.extend(self.recluster_region(&region, &cache, &cause, &hint));
        }
        match &rec.effect {
            effect @ (Effect::CampaignMerge { .. } | Effect::CampaignSplit { .. }) => {
                changes.extend(self.undo_campaign_effect(effect, &id));
            }
            _ => changes.extend(self.unmerge_campaigns(&Cause::Undo { op: id.clone() })),
        }
        let mut touched = actors_in(&changes, rec.actors.first());
        for a in &rec.actors {
            if touched.len() < MAX_OP_ACTORS && !touched.contains(a) {
                touched.push(a.clone());
            }
        }
        if let Some(r) = self.st.ops.last_mut() {
            r.actors = touched;
        }
        let changes = self.emit(changes);
        Ok(OpOutcome { op: id, changes })
    }

    // ------------------------------------------------------------------------------------
    // Commands, snapshots
    // ------------------------------------------------------------------------------------

    /// Executes a command at the current processing time.
    pub fn execute(&mut self, cmd: Command) -> Result<Vec<ChangeEvent>, CommandError> {
        let at = self.now();
        self.execute_at(cmd, at)
    }

    /// Executes a command with the processing time pinned to `at` (the time recorded in its
    /// journal entry). Replaying the same entries on the same snapshot yields the same state.
    pub fn execute_at(
        &mut self,
        cmd: Command,
        at: Timestamp,
    ) -> Result<Vec<ChangeEvent>, CommandError> {
        let saved = self.clock.replace(at);
        let out = self.run(cmd);
        self.clock = saved;
        out
    }

    fn run(&mut self, cmd: Command) -> Result<Vec<ChangeEvent>, CommandError> {
        Ok(match cmd {
            Command::Ingest { observation } => self.ingest(observation)?.changes,
            Command::Apply { op, at } => self.apply_at(op, at)?.changes,
            Command::Undo {
                op,
                author,
                reason,
                at,
            } => self.undo_at(&op, &author, &reason, at)?.changes,
            Command::Settle { budget } => {
                self.settle(budget.map(|b| usize::try_from(b).unwrap_or(usize::MAX)))
                    .changes
            }
            Command::Tick { at } => self.tick_at(at),
            Command::Maintain { at } => {
                self.maintain_at(at);
                Vec::new()
            }
            Command::Expire { at } => self.expire_at(at).changes,
            Command::Seed { seeds } => {
                self.seed_populations(&seeds);
                Vec::new()
            }
        })
    }

    /// The whole state, for persistence.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            format: SNAPSHOT_FORMAT,
            config_revision: self.cfg.revision.clone(),
            taken_at: self.now(),
            journal_seq: self.st.journal_seq,
            state: self.st.clone(),
        }
    }

    /// Restores an engine from a snapshot. A different configuration is accepted (call
    /// [`Clusterer::recluster_all`] to apply its thresholds everywhere). What the snapshot
    /// holds beyond the configured caps is trimmed, the oldest first; what that changes in
    /// actors is reported by the next `settle` or `tick`.
    pub fn restore(
        cfg: ClusterConfig,
        env: Arc<dyn Env>,
        snapshot: Snapshot,
    ) -> Result<Self, RestoreError> {
        cfg.validate()?;
        if snapshot.format != SNAPSHOT_FORMAT {
            return Err(RestoreError::Format(format!(
                "format {} is not supported (expected {SNAPSHOT_FORMAT})",
                snapshot.format
            )));
        }
        let st = snapshot.state;
        if !st.index.is_consistent() {
            return Err(RestoreError::Format("value index is malformed".into()));
        }
        // Populations cannot be resized: the configured sketch must have the shape of the
        // stored one, or a snapshot and a full replay would disagree.
        if st.index.sketch.shape() != (cfg.sketch.width.max(1), cfg.sketch.depth.max(1)) {
            return Err(RestoreError::Format(
                "frequency sketch shape differs from the configuration".into(),
            ));
        }
        for (s, a) in &st.actors.of_source {
            let ok = st
                .actors
                .records
                .get(a)
                .is_some_and(|r| r.is_live() && r.members.contains(s));
            if !ok || !st.sources.contains_key(s) {
                return Err(RestoreError::Format(format!(
                    "source {s} has an inconsistent actor"
                )));
            }
        }
        let mut adjacency: BTreeMap<SourceId, BTreeSet<SourceId>> = BTreeMap::new();
        for (p, l) in &st.links {
            if l.a != p.a
                || l.b != p.b
                || p.a >= p.b
                || !st.sources.contains_key(&p.a)
                || !st.sources.contains_key(&p.b)
            {
                return Err(RestoreError::Format("link keys are inconsistent".into()));
            }
            adjacency
                .entry(p.a.clone())
                .or_default()
                .insert(p.b.clone());
            adjacency
                .entry(p.b.clone())
                .or_default()
                .insert(p.a.clone());
        }
        if adjacency != st.adjacency {
            return Err(RestoreError::Format(
                "link adjacency is inconsistent".into(),
            ));
        }
        let cx = ConstraintIndex::build(&st.ops);
        let weak = build_weak(&st.links);
        let mut st = st;
        st.journal_seq = snapshot.journal_seq;
        let mut out = Self {
            cfg,
            env,
            st,
            cx,
            weak,
            clock: None,
            pending: Vec::new(),
        };
        out.trim_to_caps();
        Ok(out)
    }

    pub(crate) fn set_journal_seq(&mut self, seq: u64) {
        self.st.journal_seq = seq;
    }

    /// Sequence number of the last journal entry applied (0 when none).
    pub fn journal_seq(&self) -> u64 {
        self.st.journal_seq
    }

    // ------------------------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------------------------

    /// The actor a source belongs to.
    pub fn actor_of(&self, s: &SourceId) -> Option<&ActorId> {
        self.st.actors.of_source.get(s)
    }

    /// An actor record (live or retired).
    pub fn actor(&self, id: &ActorId) -> Option<&ActorRecord> {
        self.st.actors.records.get(id)
    }

    /// Live actors, by identifier.
    pub fn actors(&self) -> Vec<&ActorRecord> {
        self.st.actors.live().collect()
    }

    /// The current partition: sorted sources of every live actor, sorted by first source.
    pub fn partition(&self) -> Vec<Vec<SourceId>> {
        let mut out: Vec<Vec<SourceId>> = self
            .st
            .actors
            .live()
            .map(|r| r.members.iter().cloned().collect())
            .collect();
        out.sort();
        out
    }

    /// Lineage records concerning an actor, oldest first.
    pub fn lineage(&self, id: &ActorId) -> Vec<LineageRecord> {
        self.st
            .actors
            .lineage
            .iter()
            .filter(|l| l.involves(id))
            .cloned()
            .collect()
    }

    /// The operation log, oldest first.
    pub fn op_log(&self) -> &[OpRecord] {
        &self.st.ops
    }

    /// One logged operation.
    pub fn op(&self, id: &OpId) -> Option<&OpRecord> {
        self.st.ops.iter().find(|o| &o.id == id)
    }

    /// Logged operations that changed `actor` (see [`OpRecord::actors`]), oldest first.
    pub fn operations_of(&self, actor: &ActorId) -> Vec<&OpRecord> {
        self.st
            .ops
            .iter()
            .filter(|o| o.actors.contains(actor))
            .collect()
    }

    /// Stored link between two sources.
    pub fn link_record(&self, a: &SourceId, b: &SourceId) -> Option<&LinkRecord> {
        PairKey::new(a, b).and_then(|p| self.st.links.get(&p))
    }

    /// Sources linked to `s`.
    pub fn neighbours(&self, s: &SourceId) -> Vec<SourceId> {
        self.st
            .adjacency
            .get(s)
            .map(|a| a.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Known sources.
    pub fn sources(&self) -> impl Iterator<Item = &SourceId> {
        self.st.sources.keys()
    }

    /// Number of values a source currently holds (evidence plus sketches).
    pub fn evidence_count(&self, s: &SourceId) -> usize {
        self.st
            .sources
            .get(s)
            .map(|st| st.evidence.len().saturating_add(st.sketches.len()))
            .unwrap_or(0)
    }

    /// All campaigns, oldest first.
    pub fn campaigns(&self) -> Vec<CampaignView> {
        let actor_of = |s: &SourceId| self.st.actors.of_source.get(s).cloned();
        let mut v: Vec<CampaignView> = self
            .st
            .campaigns
            .records
            .values()
            .map(|r| r.view(&actor_of))
            .collect();
        v.sort_by(|a, b| a.start.cmp(&b.start).then(a.id.cmp(&b.id)));
        v
    }

    /// One campaign. The identifier of a campaign merged into another resolves to the one
    /// that absorbed it.
    pub fn campaign(&self, id: &CampaignId) -> Option<CampaignView> {
        let actor_of = |s: &SourceId| self.st.actors.of_source.get(s).cloned();
        let id = self.st.campaigns.resolve(id)?;
        self.st
            .campaigns
            .records
            .get(&id)
            .map(|r| r.view(&actor_of))
    }

    /// The campaign an identifier names now: itself, or the campaign it was merged into.
    pub fn resolve_campaign(&self, id: &CampaignId) -> Option<CampaignId> {
        self.st.campaigns.resolve(id)
    }

    /// Sizes and counters.
    pub fn stats(&self) -> Stats {
        let live = self.st.actors.live().count();
        Stats {
            sources: self.st.sources.len(),
            live_actors: live,
            retired_actors: self.st.actors.records.len().saturating_sub(live),
            links: self.st.links.len(),
            indexed_values: self.st.index.len(),
            index_evictions: self.st.index.evictions,
            index_refused: self.st.index.refused,
            campaigns: self.st.campaigns.records.len(),
            ops: self.st.ops.len(),
            dirty_sources: self.st.dirty_sources.len(),
            dirty_values: self.st.dirty_values.len(),
            counters: Counters {
                campaign_facts_dropped: self.st.campaigns.drops.values,
                campaign_participants_dropped: self.st.campaigns.drops.participants,
                campaigns_evicted: self.st.campaigns.drops.campaigns,
                ..self.st.counters.clone()
            },
        }
    }
}
