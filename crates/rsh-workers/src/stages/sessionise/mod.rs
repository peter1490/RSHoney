//! Sessionise: sessions from transactions, for the console's session view and the live feed.
//!
//! The farm supplies the session identifier (`rshoney.session.id`); this stage folds every
//! event of a session into a [`SessionSummary`] and emits versioned `session` records:
//! `opened` on the first event, `updated` at most once per `update_interval_ms` of lane time
//! while it changes, and `closed` with a [`CloseReason`]. Records are keyed
//! `session:<id>:<opening time ms>:v<version>`, so a re-run produces the same keys.
//!
//! **Lane clock.** Bus time: when the messages reached the bus, whatever their events' own
//! times. The clock of a lane is the oldest stamp still to come
//! ([`WorkItem::bus_floor_ms`]); a tick advances it to the tick floor less `tick_lag_secs`, so
//! quiet lanes still close sessions. First and last seen are event times.
//!
//! **Closing.** Every connection closed and `connection_grace_secs` passed; no event for
//! `inactivity_secs`; `max_duration_secs` reached; or evicted when the lane holds
//! `max_open_per_lane` sessions (oldest activity first). Closed summaries stay in a bounded
//! recently-closed set: a late event updates its closed summary (counted as late, record
//! `updated` with `closed: true`) instead of opening a new session.
//!
//! **State.** Open sessions, the recently-closed set and the lane clock are checkpointed, so a
//! session spanning a restart continues with the same version sequence.

pub mod summary;

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use rsh_core::Timestamp;
use rsh_core::event::ConnectionPhase;
use serde::{Deserialize, Serialize};

use crate::annotations::SessionAnnotation;
use crate::error::WorkerError;
use crate::idempotency::sanitize_key_part;
use crate::item::{ItemKind, WorkItem, caps};
use crate::metrics::Metrics;
use crate::partition::{Partition, PartitionHints};
use crate::records::{
    CloseReason, Derived, DerivedRecord, SessionPhase, SessionRecord, SessionSummary,
};
use crate::stage::{
    FailurePolicy, LaneInfo, Stage, StageContext, StageError, StageRegistration, StageSpec,
};

/// Stage name.
pub const NAME: &str = "sessionise";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "sessions from transactions: summaries, closing, live-feed records",
    needs: &[caps::EVENT],
    produces: &[caps::SESSION],
    after: &["credentials", "attribute", "novelty"],
    before: &[],
    partition: Partition::Session,
    budget: Duration::from_secs(1),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: true,
    placeholder: false,
};

/// Stage configuration (`stages.sessionise`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessioniseConfig {
    /// No event for this long closes a session.
    pub inactivity_secs: u64,
    /// After every connection of a session closed, wait this long for stragglers.
    pub connection_grace_secs: u64,
    /// A session open this long is closed.
    pub max_duration_secs: u64,
    /// Open sessions per lane; beyond, the least recently active is closed.
    pub max_open_per_lane: usize,
    /// Closed summaries kept per lane for late events.
    pub recent_closed_per_lane: usize,
    /// Least lane time between two `updated` records of one session.
    pub update_interval_ms: u64,
    /// On a tick the lane clock advances to at least `now` minus this.
    pub tick_lag_secs: u64,
    /// Samples kept per list (paths, user names, files).
    pub samples: usize,
    /// Tags kept per list (vulnerabilities, techniques, protocols).
    pub tags: usize,
    /// Characters kept per sample.
    pub sample_chars: usize,
}

impl Default for SessioniseConfig {
    fn default() -> Self {
        Self {
            inactivity_secs: 900,
            connection_grace_secs: 60,
            max_duration_secs: 86_400,
            max_open_per_lane: 50_000,
            recent_closed_per_lane: 4096,
            update_interval_ms: 5000,
            tick_lag_secs: 60,
            samples: 8,
            tags: 16,
            sample_chars: 256,
        }
    }
}

impl SessioniseConfig {
    fn limits(&self) -> summary::ListLimits {
        summary::ListLimits {
            samples: self.samples,
            tags: self.tags,
            sample_chars: self.sample_chars,
        }
    }
}

/// The time an event counts for: its own timestamp, or its ingest time when the ingest stage
/// flagged its clock as implausible.
pub fn activity_time(item: &WorkItem) -> Option<Timestamp> {
    let ev = item.event.as_ref()?;
    let skewed =
        item.annotations.has_flag("clock_future") || item.annotations.has_flag("clock_past");
    if skewed {
        Some(ev.event.ingested.unwrap_or(ev.timestamp))
    } else {
        Some(ev.timestamp)
    }
}

/// When an item reached the bus: the stamp its message was stored with, or, without a bus
/// (files, tests), the time the event counts for. Sessions, visits and evidence windows stay
/// open by this time: a farm or a worker that is behind delivers old event times, which say
/// nothing about what is still to come. A replay sees the same stamps.
pub fn arrival_time(item: &WorkItem) -> Option<Timestamp> {
    item.origin
        .as_ref()
        .and_then(|o| o.published)
        .and_then(Timestamp::from_system_time)
        .or_else(|| activity_time(item))
}

/// The least version of a summary that holds a message of this arrival: the time in
/// microseconds. A store keeps the highest version, so a summary must be newer than any that
/// holds less, whichever run wrote it: one of a session opened again after it was forgotten,
/// and one of a replay that emits other records than the run that crashed.
pub(crate) fn version_base(arrival: Timestamp) -> u64 {
    arrival
        .to_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

fn secs_ms(s: u64) -> i64 {
    i64::try_from(s)
        .unwrap_or(i64::MAX / 1000)
        .saturating_mul(1000)
}

fn ms_i64(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: SessioniseConfig = setup.parse_config()?;
        if cfg.max_open_per_lane == 0 {
            return Err(WorkerError::setup(NAME, "max_open_per_lane must be > 0"));
        }
        let cfg = Arc::new(cfg);
        let metrics = setup.metrics.clone();
        let factory = move |lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            Ok(Box::new(Sessionise::new(
                cfg.clone(),
                metrics.clone(),
                lane,
            )))
        };
        Ok(Arc::new(factory) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// An open session.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Open {
    summary: SessionSummary,
    epoch: i64,
    first_ms: i64,
    last_ms: i64,
    /// Latest arrival (bus time). Absent in snapshots written before it was kept.
    #[serde(default)]
    arrived_ms: i64,
    last_emit_ms: Option<i64>,
    dirty: bool,
}

impl Open {
    fn all_connections_closed(&self) -> bool {
        let c = &self.summary.counts;
        c.connections_opened > 0 && c.connections_closed >= c.connections_opened
    }
}

/// A recently closed session.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Closed {
    summary: SessionSummary,
    epoch: i64,
    last_emit_ms: Option<i64>,
    dirty: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct Snapshot {
    clock_ms: i64,
    open: Vec<(String, Open)>,
    closed: Vec<(String, Closed)>,
}

/// The stage instance of one lane.
struct Sessionise {
    cfg: Arc<SessioniseConfig>,
    metrics: Arc<Metrics>,
    #[allow(dead_code)]
    lane: LaneInfo,
    clock_ms: i64,
    open: HashMap<String, Open>,
    by_activity: BTreeSet<(i64, String)>,
    graceful: BTreeSet<(i64, String)>,
    closed: HashMap<String, Closed>,
    closed_order: VecDeque<String>,
    dirty: BTreeSet<String>,
}

/// Where the records produced while handling one item go.
#[derive(Default)]
struct Out {
    /// Records of the item's own session (attached to the item).
    own: Vec<Derived>,
    /// Records of other sessions (emitted as carriers).
    other: Vec<(PartitionHints, Derived)>,
}

/// Record key. `epoch` (the lane time the session was opened at) tells apart two lifetimes of
/// one identifier (a session reopened after its closed summary left the recently-closed set).
fn record_key(sid: &str, epoch: i64, version: u64) -> String {
    format!("session:{}:{epoch}:v{version}", sanitize_key_part(sid))
}

fn record(summary: &mut SessionSummary, epoch: i64, phase: SessionPhase) -> Derived {
    summary.version = summary.version.saturating_add(1);
    Derived {
        revision: None,
        key: record_key(&summary.session_id, epoch, summary.version),
        publish: true,
        record: DerivedRecord::Session(Box::new(SessionRecord {
            phase,
            summary: summary.clone(),
        })),
    }
}

fn hints_of(s: &SessionSummary) -> PartitionHints {
    PartitionHints {
        session: Some(s.session_id.clone()),
        source: s.source.ip.clone(),
        decoy: s.decoy.id.clone(),
        ..PartitionHints::default()
    }
}

impl Sessionise {
    fn new(cfg: Arc<SessioniseConfig>, metrics: Arc<Metrics>, lane: LaneInfo) -> Self {
        Self {
            cfg,
            metrics,
            lane,
            clock_ms: i64::MIN,
            open: HashMap::new(),
            by_activity: BTreeSet::new(),
            graceful: BTreeSet::new(),
            closed: HashMap::new(),
            closed_order: VecDeque::new(),
            dirty: BTreeSet::new(),
        }
    }

    fn unindex(&mut self, sid: &str, arrived_ms: i64) {
        self.by_activity.remove(&(arrived_ms, sid.to_owned()));
        self.graceful.remove(&(arrived_ms, sid.to_owned()));
    }

    fn index(&mut self, sid: &str) {
        if let Some(o) = self.open.get(sid) {
            self.by_activity.insert((o.arrived_ms, sid.to_owned()));
            if o.all_connections_closed() {
                self.graceful.insert((o.arrived_ms, sid.to_owned()));
            }
        }
    }

    /// Closes `sid` with `reason`: the closed record goes into `out`, and so do the changes of
    /// a closed session it pushes out of the remembered ones that had not been emitted.
    fn close(&mut self, sid: &str, reason: CloseReason, own: Option<&str>, out: &mut Out) {
        let Some(o) = self.open.remove(sid) else {
            return;
        };
        self.unindex(sid, o.arrived_ms);
        self.dirty.remove(sid);
        self.metrics.sessions_open.fetch_sub(1, Ordering::Relaxed);
        let mut summary = o.summary;
        summary.closed = true;
        summary.close_reason = Some(reason);
        // Newer than every update of the same content (those enrichments gave).
        if let Some(t) = Timestamp::from_unix_millis(o.arrived_ms.saturating_add(1)) {
            summary.version = summary.version.max(version_base(t));
        }
        let rec = record(&mut summary, o.epoch, SessionPhase::Closed);
        let cap = self.cfg.recent_closed_per_lane;
        if cap > 0 {
            while self.closed_order.len() >= cap {
                if let Some(old) = self.closed_order.pop_front() {
                    self.dirty.remove(&old);
                    if let Some(mut c) = self.closed.remove(&old)
                        && c.dirty
                    {
                        let last = record(&mut c.summary, c.epoch, SessionPhase::Updated);
                        self.route(own, &old, last, out);
                    }
                }
            }
            self.closed_order.push_back(sid.to_owned());
            self.closed.insert(
                sid.to_owned(),
                Closed {
                    summary,
                    epoch: o.epoch,
                    last_emit_ms: Some(self.clock_ms),
                    dirty: false,
                },
            );
        }
        self.route(own, sid, rec, out);
    }

    /// Closes every session the lane clock has expired.
    fn expire(&mut self, own: Option<&str>, out: &mut Out) {
        let inactivity = secs_ms(self.cfg.inactivity_secs);
        let grace = secs_ms(self.cfg.connection_grace_secs);
        let mut due: Vec<(String, CloseReason)> = Vec::new();
        let mut graceful: HashSet<&str> = HashSet::new();
        for (t, sid) in &self.graceful {
            if t.saturating_add(grace) > self.clock_ms {
                break;
            }
            due.push((sid.clone(), CloseReason::ConnectionsClosed));
            graceful.insert(sid);
        }
        for (t, sid) in &self.by_activity {
            if t.saturating_add(inactivity) > self.clock_ms {
                break;
            }
            if !graceful.contains(sid.as_str()) {
                due.push((sid.clone(), CloseReason::Inactivity));
            }
        }
        for (sid, reason) in due {
            self.close(&sid, reason, own, out);
        }
    }

    fn route(&self, own: Option<&str>, sid: &str, rec: Derived, out: &mut Out) {
        if own == Some(sid) {
            out.own.push(rec);
        } else {
            let hints = match &rec.record {
                DerivedRecord::Session(s) => hints_of(&s.summary),
                _ => PartitionHints::default(),
            };
            out.other.push((hints, rec));
        }
    }

    fn rate_ok(&self, at: i64, last_emit: Option<i64>) -> bool {
        last_emit.is_none_or(|l| at.saturating_sub(l) >= ms_i64(self.cfg.update_interval_ms))
    }

    /// Emits an `updated` record for `sid` if it changed and the rate allows at time `clock`
    /// (the lane clock while processing events; on a tick, the later of the lane clock and
    /// the environment's clock, so that pending changes of quiet sessions are flushed).
    fn maybe_update(&mut self, sid: &str, clock: i64) -> Option<Derived> {
        let (dirty, last_emit) = match self.open.get(sid) {
            Some(o) => (o.dirty, o.last_emit_ms),
            None => {
                let c = self.closed.get(sid)?;
                (c.dirty, c.last_emit_ms)
            }
        };
        if !dirty || !self.rate_ok(clock, last_emit) {
            return None;
        }
        self.dirty.remove(sid);
        if let Some(o) = self.open.get_mut(sid) {
            o.dirty = false;
            o.last_emit_ms = Some(clock);
            return Some(record(&mut o.summary, o.epoch, SessionPhase::Updated));
        }
        let c = self.closed.get_mut(sid)?;
        c.dirty = false;
        c.last_emit_ms = Some(clock);
        Some(record(&mut c.summary, c.epoch, SessionPhase::Updated))
    }

    fn on_event(&mut self, item: &mut WorkItem, cx: &StageContext<'_>) -> Out {
        let mut out = Out::default();
        let Some(ev) = item.event.as_ref() else {
            return out;
        };
        let Some(sid) = ev.rshoney.session.as_ref().and_then(|s| s.id.clone()) else {
            return out;
        };
        let Some(at) = activity_time(item) else {
            return out;
        };
        let at_ms = at.unix_millis();
        let arrived = arrival_time(item).unwrap_or(at);
        let arrived_ms = arrived.unix_millis();
        self.clock_ms = self.clock_ms.max(item.bus_floor_ms.unwrap_or(arrived_ms));
        self.expire(Some(&sid), &mut out);
        let lim = self.cfg.limits();
        let mut ann = SessionAnnotation {
            session_id: sid.clone(),
            ..SessionAnnotation::default()
        };

        if let Some(c) = self.closed.get_mut(&sid) {
            // Late: the session was already closed.
            ann.late = true;
            ann.position = c.summary.counts.events;
            ann.out_of_order = at < c.summary.last_seen;
            summary::apply(&mut c.summary, ev, &item.annotations, at, lim);
            c.summary.counts.late_events = c.summary.counts.late_events.saturating_add(1);
            c.summary.version = c.summary.version.max(version_base(arrived));
            c.dirty = true;
            self.dirty.insert(sid.clone());
            self.metrics.late_events.fetch_add(1, Ordering::Relaxed);
            if let Some(rec) = self.maybe_update(&sid, self.clock_ms) {
                out.own.push(rec);
            }
        } else if let Some(mut o) = self.open.remove(&sid) {
            self.unindex(&sid, o.arrived_ms);
            ann.position = o.summary.counts.events;
            if at < o.summary.last_seen {
                ann.out_of_order = true;
                o.summary.counts.out_of_order = o.summary.counts.out_of_order.saturating_add(1);
            }
            summary::apply(&mut o.summary, ev, &item.annotations, at, lim);
            o.last_ms = o.last_ms.max(at_ms);
            o.first_ms = o.first_ms.min(at_ms);
            o.arrived_ms = o.arrived_ms.max(arrived_ms);
            o.summary.version = o.summary.version.max(version_base(arrived));
            o.dirty = true;
            let too_long =
                o.last_ms.saturating_sub(o.first_ms) >= secs_ms(self.cfg.max_duration_secs);
            self.open.insert(sid.clone(), o);
            self.index(&sid);
            self.dirty.insert(sid.clone());
            if too_long {
                self.close(&sid, CloseReason::MaxDuration, Some(&sid), &mut out);
            } else if let Some(rec) = self.maybe_update(&sid, self.clock_ms) {
                out.own.push(rec);
            }
        } else {
            // New session; make room first.
            while self.open.len() >= self.cfg.max_open_per_lane {
                let Some((_, victim)) = self.by_activity.iter().next().cloned() else {
                    break;
                };
                self.close(&victim, CloseReason::Capacity, Some(&sid), &mut out);
            }
            let mut s = summary::new_summary(&sid, at);
            s.version = version_base(arrived);
            summary::apply(&mut s, ev, &item.annotations, at, lim);
            let mut o = Open {
                summary: s,
                epoch: at_ms,
                first_ms: at_ms,
                last_ms: at_ms,
                arrived_ms,
                last_emit_ms: Some(self.clock_ms),
                dirty: false,
            };
            out.own
                .push(record(&mut o.summary, o.epoch, SessionPhase::Opened));
            ann.opened = true;
            self.open.insert(sid.clone(), o);
            self.index(&sid);
            self.metrics.sessions_open.fetch_add(1, Ordering::Relaxed);
        }
        // A connection close may make the session closable at once (grace 0).
        if summary::connection_phase(ev) == Some(ConnectionPhase::Close) {
            self.expire(Some(&sid), &mut out);
        }
        item.annotations.session = Some(ann);
        let _ = cx;
        out
    }

    fn on_carrier(&mut self, item: &mut WorkItem) {
        let mut produced = Vec::new();
        for d in &item.derived {
            let DerivedRecord::EnrichmentUpdate(u) = &d.record else {
                continue;
            };
            let Some(sid) = u.session_id.as_deref() else {
                continue;
            };
            let changed = if let Some(o) = self.open.get_mut(sid) {
                let c = summary::apply_enrichment(&mut o.summary, &u.context);
                o.dirty |= c;
                c
            } else if let Some(c) = self.closed.get_mut(sid) {
                let ch = summary::apply_enrichment(&mut c.summary, &u.context);
                c.dirty |= ch;
                ch
            } else {
                false
            };
            if changed {
                self.dirty.insert(sid.to_owned());
                if let Some(rec) = self.maybe_update(sid, self.clock_ms) {
                    produced.push(rec);
                }
            }
        }
        item.derived.extend(produced);
    }

    fn emit(cx: &mut StageContext<'_>, out: Out) {
        for (hints, d) in out.other {
            cx.emit(d.key.clone(), hints, vec![d]);
        }
    }
}

#[async_trait]
impl Stage for Sessionise {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if item.kind == ItemKind::Carrier {
            self.on_carrier(item);
            return Ok(());
        }
        if !item.is_active_event() {
            return Ok(());
        }
        let out = self.on_event(item, cx);
        let Out { own, other } = out;
        item.derived.extend(own);
        Self::emit(
            cx,
            Out {
                own: Vec::new(),
                other,
            },
        );
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        let now = cx.now().unix_millis();
        self.clock_ms = self.clock_ms.max(
            cx.tick_floor_ms()
                .saturating_sub(secs_ms(self.cfg.tick_lag_secs)),
        );
        let mut out = Out::default();
        self.expire(None, &mut out);
        let flush_clock = self.clock_ms.max(now);
        let dirty: Vec<String> = self.dirty.iter().cloned().collect();
        for sid in dirty {
            if let Some(rec) = self.maybe_update(&sid, flush_clock) {
                self.route(None, &sid, rec, &mut out);
            }
        }
        Self::emit(cx, out);
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        if self.open.is_empty() && self.closed.is_empty() && self.clock_ms == i64::MIN {
            return Ok(None);
        }
        let mut open: Vec<(String, Open)> = self
            .open
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        open.sort_by(|a, b| a.0.cmp(&b.0));
        let closed: Vec<(String, Closed)> = self
            .closed_order
            .iter()
            .filter_map(|k| self.closed.get(k).map(|v| (k.clone(), v.clone())))
            .collect();
        serde_json::to_vec(&Snapshot {
            clock_ms: self.clock_ms,
            open,
            closed,
        })
        .map(Some)
        .map_err(|e| StageError::State(e.to_string()))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let snap: Snapshot =
            serde_json::from_slice(snapshot).map_err(|e| StageError::State(e.to_string()))?;
        let before = i64::try_from(self.open.len()).unwrap_or(0);
        self.open.clear();
        self.by_activity.clear();
        self.graceful.clear();
        self.closed.clear();
        self.closed_order.clear();
        self.dirty.clear();
        self.clock_ms = snap.clock_ms;
        for (sid, mut o) in snap.open {
            if o.arrived_ms == 0 {
                o.arrived_ms = o.last_ms;
            }
            let dirty = o.dirty;
            self.open.insert(sid.clone(), o);
            self.index(&sid);
            if dirty {
                self.dirty.insert(sid);
            }
        }
        for (sid, c) in snap.closed {
            if c.dirty {
                self.dirty.insert(sid.clone());
            }
            self.closed_order.push_back(sid.clone());
            self.closed.insert(sid, c);
        }
        let after = i64::try_from(self.open.len()).unwrap_or(0);
        self.metrics
            .sessions_open
            .fetch_add(after.saturating_sub(before), Ordering::Relaxed);
        Ok(())
    }
}
