//! The `cluster` stage: rsh-cluster links sessions (or addresses) into actors and
//! campaigns; links and findings become pipeline records.
//!
//! **Input.** Every active event contributes evidence (client fingerprints, honeytoken trips
//! and emissions, keyed credential hashes, files, callbacks, tool, address, activity) to the
//! window of its unit (`source_unit`: the session, or the source address). A unit is ingested
//! as one [`rsh_cluster::Observation`] when it closes (closed session record, or closed visit
//! for addresses; `ingest: on_close`), or every event is ingested at once
//! (`ingest: per_event`). Which data becomes which evidence, the engine calibration, link
//! types and finding severities come from the descriptor file; without it the stage changes
//! nothing.
//!
//! **Output.** `link_established` changes become [`DerivedRecord::Link`] records (ends
//! `session:<id>` or `source:<ip>`, strength, evidence event keys); other changes become
//! [`DerivedRecord::Finding`] records when the descriptor gives their type a severity. Keys
//! are `cluster:<change seq>:<type>`.
//!
//! **Partition.** `Single`: links join any two units, whatever their address, session or decoy;
//! one engine sees everything, in the pipeline's global order, so its sequence numbers,
//! actor identifiers and records are the same after a restart, and after a replay that brings
//! the items in the same order.
//!
//! **Maintenance.** Every `maintain_every_secs` (lane time) the engine forgets old weak
//! evidence (`maintain`) and then sources past their retention (`expire`, continued on the
//! next ticks while sources remain); the changes expiry causes become records like any other.
//!
//! **Analyst operations.** Actor operations requested through the API are queued as keyed
//! documents in rsh-store (namespace `cluster_ops`) and applied by this stage at most once
//! ([`ops`]).

mod changes;
mod clock;
mod evidence;
pub mod ops;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use rsh_cluster::{
    ChangeEvent, ClusterConfig, Clusterer, EvidenceClass, EvidenceKind, IngestError, Observation,
    Snapshot as EngineSnapshot, SourceId, Timestamp as ClusterTime,
};
use rsh_core::Severity;
use serde::{Deserialize, Serialize};

use crate::error::WorkerError;
use crate::item::{WorkItem, caps};
use crate::partition::{Partition, PartitionHints};
use crate::records::DerivedRecord;
use crate::stage::{
    FailurePolicy, LaneInfo, PassThrough, Stage, StageContext, StageError, StageRegistration,
    StageSpec,
};
use crate::stages::sessionise::{activity_time, arrival_time};

use self::changes::{ADDRESS_PREFIX, FINDING_TYPES, Output, SESSION_PREFIX};
use self::clock::LaneClock;
use self::evidence::{Bounds, EvidenceMap, Extract, Window, extract};
pub use self::ops::{ClusterOpsStore, OPS_NAMESPACE, OpStatus, OpsQueueConfig};
use self::ops::{OpResult, OpsQueue, OpsTally};

/// Stage name.
pub const NAME: &str = "cluster";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "links sessions into actors and campaigns (rsh-cluster)",
    needs: &[caps::SESSION],
    produces: &[],
    after: &["visits"],
    before: &[],
    partition: Partition::Single,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: true,
    placeholder: false,
};

/// The clustering engine, shared through [`crate::stage::Services`]: register an
/// `Arc<parking_lot::Mutex<Option<rsh_cluster::Clusterer>>>` and the stage keeps its engine
/// there, so that other components (analyst operations, explanations) use the same one.
/// The stage replaces the content when it starts or restores.
pub type ClusterHandle = Arc<Mutex<Option<Clusterer>>>;

/// What a source of rsh-cluster is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceUnit {
    /// A session (`session:<id>`), ingested when its closed record arrives.
    #[default]
    Session,
    /// A source address (`source:<ip>`), ingested when its visit closes.
    Address,
}

/// When evidence is ingested.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestMode {
    /// One observation per unit, when it closes (late events: one more each).
    #[default]
    OnClose,
    /// One observation per event, at once.
    PerEvent,
}

/// `stages.cluster`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterStageConfig {
    /// Descriptor (YAML): engine calibration, evidence mapping, link types, finding
    /// severities. Absent: the stage changes nothing.
    pub descriptor_file: Option<PathBuf>,
    /// What a source is.
    pub source_unit: SourceUnit,
    /// When evidence is ingested.
    pub ingest: IngestMode,
    /// Open windows (beyond, the oldest is ingested early).
    pub max_pending: usize,
    /// Evidence values per window.
    pub max_items_per_window: usize,
    /// Longest evidence value, bytes (longer ones are skipped and counted).
    pub max_value_bytes: usize,
    /// Strings per activity set (vulnerabilities, techniques…).
    pub max_activity_strings: usize,
    /// A window with no event for this long (lane time) is ingested on a tick.
    pub pending_ttl_secs: u64,
    /// Units already ingested, remembered so that their late events are ingested at once.
    pub max_recent: usize,
    /// Sources re-clustered per tick (`settle`).
    pub settle_budget: usize,
    /// Weak-evidence maintenance interval, lane time.
    pub maintain_every_secs: u64,
    /// On a tick the lane clock advances to at least `now` minus this.
    pub tick_lag_secs: u64,
    /// Evidence references per link and list entries per finding detail.
    pub max_listed: usize,
    /// Publish link records on the live feed.
    pub publish_links: bool,
    /// Publish finding records on the live feed.
    pub publish_findings: bool,
    /// The analyst operation queue.
    pub ops: OpsQueueConfig,
}

impl Default for ClusterStageConfig {
    fn default() -> Self {
        Self {
            descriptor_file: None,
            source_unit: SourceUnit::Session,
            ingest: IngestMode::OnClose,
            max_pending: 10_000,
            max_items_per_window: 128,
            max_value_bytes: 1024,
            max_activity_strings: 32,
            pending_ttl_secs: 86_400,
            max_recent: 100_000,
            settle_budget: 512,
            maintain_every_secs: 3600,
            tick_lag_secs: 60,
            max_listed: 32,
            publish_links: true,
            publish_findings: true,
            ops: OpsQueueConfig::default(),
        }
    }
}

impl ClusterStageConfig {
    fn validate(&self) -> Result<(), String> {
        let ranges: [(&str, u64, u64, u64); 9] = [
            ("max_pending", self.max_pending as u64, 1, 1_000_000),
            (
                "max_items_per_window",
                self.max_items_per_window as u64,
                1,
                4096,
            ),
            ("max_value_bytes", self.max_value_bytes as u64, 1, 65_536),
            (
                "max_activity_strings",
                self.max_activity_strings as u64,
                1,
                1024,
            ),
            ("pending_ttl_secs", self.pending_ttl_secs, 1, 30 * 86_400),
            ("max_recent", self.max_recent as u64, 0, 10_000_000),
            ("settle_budget", self.settle_budget as u64, 1, 1_000_000),
            (
                "maintain_every_secs",
                self.maintain_every_secs,
                1,
                30 * 86_400,
            ),
            ("max_listed", self.max_listed as u64, 1, 1024),
        ];
        for (name, v, lo, hi) in ranges {
            if v < lo || v > hi {
                return Err(format!("{name} must be between {lo} and {hi}"));
            }
        }
        self.ops.validate()
    }
}

fn default_link_type() -> String {
    "cluster_link".into()
}

/// The descriptor file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    /// Must be 1.
    format: u32,
    /// rsh-cluster calibration (absent: rsh-cluster's defaults).
    #[serde(default)]
    engine: Option<ClusterConfig>,
    /// What becomes evidence.
    #[serde(default)]
    evidence: EvidenceMap,
    /// Strongest evidence class of a link → link type.
    #[serde(default)]
    link_types: BTreeMap<EvidenceClass, String>,
    /// Link type when the strongest class is not listed.
    #[serde(default = "default_link_type")]
    default_link_type: String,
    /// Change type → finding severity (unlisted types raise no finding).
    #[serde(default)]
    findings: BTreeMap<String, Severity>,
}

fn valid_type_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl Descriptor {
    fn validate(&self) -> Result<(), String> {
        if self.format != 1 {
            return Err(format!(
                "format {} is not supported (expected 1)",
                self.format
            ));
        }
        if let Some(e) = &self.engine {
            e.validate().map_err(|e| format!("engine: {e}"))?;
        }
        self.evidence.validate()?;
        for t in self
            .link_types
            .values()
            .chain(std::iter::once(&self.default_link_type))
        {
            if !valid_type_name(t) {
                return Err(format!("link type {t:?}: expected [a-z0-9_]{{1,64}}"));
            }
        }
        for k in self.findings.keys() {
            if !FINDING_TYPES.contains(&k.as_str()) {
                return Err(format!(
                    "findings: unknown change type {k:?} (one of {})",
                    FINDING_TYPES.join(", ")
                ));
            }
        }
        Ok(())
    }
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// What every lane shares.
struct Shared {
    cfg: ClusterStageConfig,
    engine_cfg: ClusterConfig,
    map: EvidenceMap,
    output: Output,
}

impl Shared {
    fn bounds(&self) -> Bounds {
        Bounds {
            max_items: self.cfg.max_items_per_window,
            max_value_bytes: self.cfg.max_value_bytes,
            max_strings: self.cfg.max_activity_strings,
        }
    }
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: ClusterStageConfig = setup.parse_config()?;
        let fail = |m: String| WorkerError::setup(NAME, m);
        cfg.validate().map_err(fail)?;
        let Some(path) = cfg.descriptor_file.clone() else {
            tracing::warn!(
                stage = NAME,
                "no descriptor_file configured: the cluster stage links nothing"
            );
            let factory = |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(PassThrough))
            };
            return Ok(Arc::new(factory) as Arc<dyn crate::stage::LaneFactory>);
        };
        let desc: Descriptor = serde_yaml_ng::from_str(&read(&path).map_err(fail)?)
            .map_err(|e| fail(format!("{}: {e}", path.display())))?;
        desc.validate()
            .map_err(|e| fail(format!("{}: {e}", path.display())))?;
        let engine_cfg = desc.engine.clone().unwrap_or_default();
        // Builds an engine once, so that `--check` reports what rsh-cluster refuses.
        Clusterer::new(engine_cfg.clone(), setup.env.clone())
            .map_err(|e| fail(format!("{}: engine: {e}", path.display())))?;
        tracing::info!(
            stage = NAME,
            unit = ?cfg.source_unit,
            ingest = ?cfg.ingest,
            "cluster descriptor loaded"
        );
        let output = Output {
            link_types: desc.link_types.clone(),
            default_link_type: desc.default_link_type.clone(),
            findings: desc.findings.clone(),
            publish_links: cfg.publish_links,
            publish_findings: cfg.publish_findings,
            max_listed: cfg.max_listed,
        };
        let shared = Arc::new(Shared {
            cfg,
            engine_cfg,
            map: desc.evidence,
            output,
        });
        let handle: ClusterHandle = setup.services.get::<ClusterHandle>().unwrap_or_default();
        let ops_store = if shared.cfg.ops.enabled {
            match setup.services.get::<ClusterOpsStore>() {
                Some(s) if s.0.supports_revisions() => Some(s.0),
                Some(_) => {
                    return Err(fail(
                        "ops: the operation-queue store does not support revisions".to_owned(),
                    ));
                }
                None => {
                    tracing::info!(
                        stage = NAME,
                        "no store for the analyst operation queue: queued operations are not applied"
                    );
                    None
                }
            }
        } else {
            None
        };
        let env = setup.env.clone();
        let factory = move |lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            let clock = Arc::new(LaneClock::new(env.clone()));
            let engine = Clusterer::new(shared.engine_cfg.clone(), clock.clone())
                .map_err(|e| WorkerError::setup(NAME, format!("engine: {e}")))?;
            *handle.lock() = Some(engine);
            Ok(Box::new(ClusterStage {
                shared: shared.clone(),
                handle: handle.clone(),
                clock,
                windows: BTreeMap::new(),
                by_age: BTreeSet::new(),
                recent: VecDeque::new(),
                recent_set: BTreeSet::new(),
                last_maintain_ms: 0,
                expire_backlog: false,
                ops: ops_store
                    .clone()
                    .map(|store| OpsQueue::new(shared.cfg.ops.clone(), store, lane)),
            }))
        };
        Ok(Arc::new(factory) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// Snapshot format written by this build.
const SNAPSHOT_FORMAT: u32 = 1;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    format: u32,
    clock_ms: u64,
    last_maintain_ms: u64,
    windows: BTreeMap<String, Window>,
    recent: Vec<String>,
    engine: Option<EngineSnapshot>,
    /// Analyst operation outcomes not yet written back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ops: Vec<OpResult>,
    /// Sources left to expire.
    #[serde(default)]
    expire_backlog: bool,
}

/// The stage instance (one lane).
struct ClusterStage {
    shared: Arc<Shared>,
    handle: ClusterHandle,
    clock: Arc<LaneClock>,
    /// Open windows by unit key.
    windows: BTreeMap<String, Window>,
    /// (last event time, unit key) of every open window, oldest first.
    by_age: BTreeSet<(u64, String)>,
    /// Units already ingested, oldest first (bounded).
    recent: VecDeque<String>,
    recent_set: BTreeSet<String>,
    last_maintain_ms: u64,
    /// `expire` left sources for the next tick.
    expire_backlog: bool,
    /// The analyst operation queue (absent without a store).
    ops: Option<OpsQueue>,
}

fn ms_of(t: rsh_core::Timestamp) -> u64 {
    u64::try_from(t.unix_millis()).unwrap_or(0)
}

/// Counters of one call, reported at its end.
#[derive(Default)]
struct Tally {
    observations: u64,
    refused: u64,
    items_dropped: u64,
    deferred: u64,
    evicted: u64,
    expired: u64,
    late: u64,
    placements: u64,
    too_long: u64,
}

impl Tally {
    fn report(&self, cx: &StageContext<'_>) {
        for (name, n) in [
            ("observations", self.observations),
            ("sources_refused", self.refused),
            ("items_dropped", self.items_dropped),
            ("regions_deferred", self.deferred),
            ("windows_evicted", self.evicted),
            ("windows_expired", self.expired),
            ("late_supplements", self.late),
            ("placements", self.placements),
            ("values_too_long", self.too_long),
        ] {
            if n > 0 {
                cx.count(name, n);
            }
        }
    }
}

impl ClusterStage {
    fn cfg(&self) -> &ClusterStageConfig {
        &self.shared.cfg
    }

    fn source_id(&self, key: &str) -> Option<SourceId> {
        let prefix = match self.cfg().source_unit {
            SourceUnit::Session => SESSION_PREFIX,
            SourceUnit::Address => ADDRESS_PREFIX,
        };
        SourceId::new(format!("{prefix}{key}")).ok()
    }

    /// The unit of an event item.
    fn unit_key(&self, item: &WorkItem) -> Option<String> {
        let ev = item.event.as_ref()?;
        let key = match self.cfg().source_unit {
            SourceUnit::Session => item
                .annotations
                .session
                .as_ref()
                .map(|s| s.session_id.clone())
                .or_else(|| ev.rshoney.session.as_ref().and_then(|s| s.id.clone())),
            SourceUnit::Address => ev
                .source
                .as_ref()
                .and_then(|s| s.ip)
                .map(|ip| ip.to_string()),
        };
        key.filter(|k| !k.is_empty())
    }

    fn ingest(engine: &mut Clusterer, obs: Observation, t: &mut Tally) -> Vec<ChangeEvent> {
        match engine.ingest(obs) {
            Ok(r) => {
                t.observations += 1;
                t.items_dropped += u64::from(r.dropped_items);
                if r.deferred {
                    t.deferred += 1;
                }
                r.changes
            }
            Err(IngestError::SourceCapacity(_)) => {
                t.refused += 1;
                Vec::new()
            }
        }
    }

    fn remember(&mut self, key: &str) {
        if self.cfg().max_recent == 0 || self.recent_set.contains(key) {
            return;
        }
        self.recent_set.insert(key.to_owned());
        self.recent.push_back(key.to_owned());
        while self.recent.len() > self.cfg().max_recent {
            if let Some(old) = self.recent.pop_front() {
                self.recent_set.remove(&old);
            }
        }
    }

    /// Ingests and forgets the window of `key` (if any), and remembers `key` as ingested.
    fn flush(
        &mut self,
        engine: &mut Clusterer,
        key: &str,
        event: &str,
        t: &mut Tally,
    ) -> Vec<ChangeEvent> {
        self.remember(key);
        let Some(w) = self.windows.remove(key) else {
            return Vec::new();
        };
        self.by_age.remove(&(w.arrived_ms, key.to_owned()));
        t.items_dropped = t.items_dropped.saturating_add(w.dropped);
        let map = &self.shared.map;
        if w.is_empty(map) {
            return Vec::new();
        }
        let Some(src) = self.source_id(key) else {
            return Vec::new();
        };
        let obs = w.observation(src, w.last_ms, event, map);
        Self::ingest(engine, obs, t)
    }

    /// Adds `x` to the window of `key`, ingesting the oldest windows early when full.
    fn accumulate(
        &mut self,
        engine: &mut Clusterer,
        key: &str,
        x: &Extract,
        (at_ms, arrived_ms): (u64, u64),
        t: &mut Tally,
    ) -> Vec<ChangeEvent> {
        let b = self.shared.bounds();
        let mut changes = Vec::new();
        if let Some(w) = self.windows.get_mut(key) {
            self.by_age.remove(&(w.arrived_ms, key.to_owned()));
            w.merge(x, at_ms, b);
            w.arrived_ms = w.arrived_ms.max(arrived_ms);
            self.by_age.insert((w.arrived_ms, key.to_owned()));
            return changes;
        }
        while self.windows.len() >= self.cfg().max_pending {
            let Some((_, old)) = self.by_age.first().cloned() else {
                break;
            };
            t.evicted += 1;
            changes.extend(self.flush(engine, &old, "", t));
        }
        let mut w = Window::of(x, at_ms, b);
        w.arrived_ms = arrived_ms;
        self.by_age.insert((w.arrived_ms, key.to_owned()));
        self.windows.insert(key.to_owned(), w);
        changes
    }

    /// Units closed by records on the item: (unit key, record key).
    fn closes(&self, item: &WorkItem) -> Vec<(String, String)> {
        let unit = self.cfg().source_unit;
        item.derived
            .iter()
            .filter_map(|d| match (&d.record, unit) {
                (DerivedRecord::Session(s), SourceUnit::Session) if s.summary.closed => {
                    Some((s.summary.session_id.clone(), d.key.clone()))
                }
                (DerivedRecord::Visit(v), SourceUnit::Address) if v.closed => {
                    Some((v.source_ip.clone(), d.key.clone()))
                }
                _ => None,
            })
            .filter(|(k, _)| !k.is_empty())
            .collect()
    }

    fn tick_lag_ms(&self) -> u64 {
        self.cfg().tick_lag_secs.saturating_mul(1000)
    }
}

#[async_trait]
impl Stage for ClusterStage {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if !item.is_active() {
            return Ok(());
        }
        let shared = self.shared.clone();
        let handle = self.handle.clone();
        let mut guard = handle.lock();
        let Some(engine) = guard.as_mut() else {
            return Ok(());
        };
        let mut t = Tally::default();
        let mut changes = Vec::new();
        if item.is_active_event()
            && let Some(ev) = item.event.as_ref()
        {
            let at_ms = activity_time(item)
                .map(ms_of)
                .unwrap_or_else(|| self.clock.now_ms());
            let arrived_ms = arrival_time(item).map(ms_of).unwrap_or(at_ms);
            let floor = item.bus_floor_ms.map(|ms| u64::try_from(ms).unwrap_or(0));
            self.clock.advance_to(floor.unwrap_or(arrived_ms));
            let own_session = item
                .annotations
                .session
                .as_ref()
                .map(|s| s.session_id.as_str());
            let x = extract(item, ev, at_ms, own_session, &shared.map, shared.bounds());
            t.too_long += x.too_long;
            if self.cfg().source_unit == SourceUnit::Session {
                for (sid, token) in &x.issued_elsewhere {
                    let Some(src) = self.source_id(sid) else {
                        continue;
                    };
                    let mut obs = Observation::new(src, ClusterTime(at_ms));
                    obs.event = rsh_cluster::EventRef::new(&item.key).unwrap_or_default();
                    let obs = obs.with(EvidenceKind::HoneytokenIssued, token.as_str());
                    t.placements += 1;
                    changes.extend(Self::ingest(engine, obs, &mut t));
                }
            }
            if let Some(key) = self.unit_key(item) {
                let immediate =
                    self.cfg().ingest == IngestMode::PerEvent || self.recent_set.contains(&key);
                if immediate {
                    if self.cfg().ingest == IngestMode::OnClose {
                        t.late += 1;
                    }
                    let w = Window::of(&x, at_ms, shared.bounds());
                    if !w.is_empty(&shared.map)
                        && let Some(src) = self.source_id(&key)
                    {
                        let obs = w.observation(src, at_ms, &item.key, &shared.map);
                        changes.extend(Self::ingest(engine, obs, &mut t));
                    }
                } else {
                    changes.extend(self.accumulate(engine, &key, &x, (at_ms, arrived_ms), &mut t));
                }
            }
        }
        if self.cfg().ingest == IngestMode::OnClose {
            for (key, rec_key) in self.closes(item) {
                changes.extend(self.flush(engine, &key, &rec_key, &mut t));
            }
        }
        let records = shared.output.records(&changes, engine);
        drop(guard);
        t.report(cx);
        let links = records
            .iter()
            .filter(|d| matches!(d.record, DerivedRecord::Link(_)))
            .count() as u64;
        if links > 0 {
            cx.count("links", links);
        }
        let findings = records.len() as u64 - links;
        if findings > 0 {
            cx.count("findings", findings);
        }
        cx.gauge("pending_windows", self.windows.len() as f64);
        item.derived.extend(records);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        let shared = self.shared.clone();
        // Store calls first, without the engine lock.
        let mut ot = OpsTally::default();
        let polled = match self.ops.as_mut() {
            Some(q) => {
                ot = std::mem::take(&mut q.carried);
                q.write_back(&mut ot).await;
                if q.poll_due(cx.now().unix_millis()) {
                    Some(q.poll(&mut ot).await)
                } else {
                    None
                }
            }
            None => None,
        };
        let handle = self.handle.clone();
        let mut guard = handle.lock();
        let Some(engine) = guard.as_mut() else {
            return Ok(());
        };
        // A floor before the epoch, unknown included, moves nothing.
        let floor = u64::try_from(cx.tick_floor_ms()).unwrap_or(0);
        self.clock
            .advance_to(floor.saturating_sub(self.tick_lag_ms()));
        let now = self.clock.now_ms();
        let ttl = self.cfg().pending_ttl_secs.saturating_mul(1000);
        let mut t = Tally::default();
        let mut changes = Vec::new();
        if let (Some(q), Some(p)) = (self.ops.as_mut(), polled) {
            changes.extend(q.apply(engine, p, &mut ot));
        }
        while let Some((last, key)) = self.by_age.first().cloned()
            && last.saturating_add(ttl) < now
        {
            t.expired += 1;
            changes.extend(self.flush(engine, &key, "", &mut t));
        }
        changes.extend(engine.settle(Some(self.cfg().settle_budget)).changes);
        changes.extend(engine.tick());
        let every = self.cfg().maintain_every_secs.saturating_mul(1000);
        let mut maint = (0u64, 0u64);
        let mut expired = (0u64, 0u64);
        let maintain_due = now >= self.last_maintain_ms.saturating_add(every);
        if maintain_due {
            let m = engine.maintain();
            maint = (m.evidence_evicted, m.links_pruned);
            self.last_maintain_ms = now;
        }
        if maintain_due || self.expire_backlog {
            let r = engine.expire();
            expired = (
                r.sources_expired,
                u64::try_from(r.actors_retired.len()).unwrap_or(u64::MAX),
            );
            self.expire_backlog = r.remaining > 0;
            changes.extend(r.changes);
        }
        let records = shared.output.records(&changes, engine);
        drop(guard);
        t.report(cx);
        for (name, n) in [
            ("evidence_evicted", maint.0),
            ("links_pruned", maint.1),
            ("sources_expired", expired.0),
            ("actors_retired", expired.1),
            ("ops_applied", ot.applied),
            ("ops_refused", ot.refused),
            ("ops_written_back", ot.written_back),
            ("ops_write_conflicts", ot.write_conflicts),
            ("ops_store_errors", ot.store_errors),
            ("ops_malformed", ot.malformed),
        ] {
            if n > 0 {
                cx.count(name, n);
            }
        }
        if let Some(q) = &self.ops {
            cx.gauge("ops_backlog", q.backlog() as f64);
            cx.gauge(
                "ops_listing_truncated",
                if ot.listing_truncated { 1.0 } else { 0.0 },
            );
        }
        cx.gauge("pending_windows", self.windows.len() as f64);
        for d in records {
            cx.emit(d.key.clone(), PartitionHints::default(), vec![d]);
        }
        Ok(())
    }

    fn before_snapshot(&mut self, checkpoint: u64) {
        if let Some(q) = self.ops.as_mut() {
            q.before_snapshot(checkpoint);
        }
    }

    async fn on_checkpoint_committed(&mut self, checkpoint: u64) {
        if let Some(q) = self.ops.as_mut() {
            q.committed(checkpoint);
            let mut ot = std::mem::take(&mut q.carried);
            q.write_back(&mut ot).await;
            q.carried = ot;
        }
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        let engine = self.handle.lock().as_ref().map(Clusterer::snapshot);
        let snap = Snapshot {
            format: SNAPSHOT_FORMAT,
            clock_ms: self.clock.ms(),
            last_maintain_ms: self.last_maintain_ms,
            windows: self.windows.clone(),
            recent: self.recent.iter().cloned().collect(),
            engine,
            ops: self
                .ops
                .as_ref()
                .map(OpsQueue::snapshot)
                .unwrap_or_default(),
            expire_backlog: self.expire_backlog,
        };
        serde_json::to_vec(&snap)
            .map(Some)
            .map_err(|e| StageError::State(format!("cluster snapshot: {e}")))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let snap: Snapshot = serde_json::from_slice(snapshot)
            .map_err(|e| StageError::State(format!("cluster snapshot: {e}")))?;
        if snap.format != SNAPSHOT_FORMAT {
            return Err(StageError::State(format!(
                "cluster snapshot format {} (this build reads {SNAPSHOT_FORMAT})",
                snap.format
            )));
        }
        if let Some(es) = snap.engine {
            let engine = Clusterer::restore(self.shared.engine_cfg.clone(), self.clock.clone(), es)
                .map_err(|e| StageError::State(format!("cluster engine snapshot: {e}")))?;
            *self.handle.lock() = Some(engine);
        }
        self.clock.set(snap.clock_ms);
        self.last_maintain_ms = snap.last_maintain_ms;
        self.expire_backlog = snap.expire_backlog;
        if let Some(q) = self.ops.as_mut() {
            q.restore(snap.ops);
        } else if !snap.ops.is_empty() {
            tracing::warn!(
                stage = NAME,
                outcomes = snap.ops.len(),
                "analyst operation outcomes in the checkpoint, but no queue store: not written back"
            );
        }
        let mut windows = snap.windows;
        for w in windows.values_mut() {
            if w.arrived_ms == 0 {
                w.arrived_ms = w.last_ms;
            }
        }
        self.by_age = windows
            .iter()
            .map(|(k, w)| (w.arrived_ms, k.clone()))
            .collect();
        self.windows = windows;
        self.recent.clear();
        self.recent_set.clear();
        for k in snap.recent {
            self.remember(&k);
        }
        Ok(())
    }
}
