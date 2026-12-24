//! Visits: the sessions of one source across decoys, grouped within a window.
//!
//! A visit opens with the first session of a source and stays open while the source keeps
//! being active: `gap_secs` of lane time without any event of the visit arriving closes it (as
//! does `max_duration_secs` of event time). An event joins the visit that lists its session,
//! else an open visit of its source whose events are within `gap_secs` of it, else it opens a
//! visit of its own: a farm delivering old events does not join what the source does now. A
//! source holds up to `max_open_per_source` visits. The visit identifier is derived from the
//! source and the first session (`vis_` + 26 hexadecimal digits), so a re-run gives the same one.
//! A versioned `visit` record is emitted when the visit opens, when a new session or a new
//! decoy joins, and when it closes; keys are `visit:<id>:v<version>`.
//!
//! **After a crash.** A replay may process the messages in another order than the run that
//! crashed, give a visit another first session (so another identifier) and even group the
//! sessions otherwise. What that run stored must not stay: for every redelivered event the
//! replay notes the identifier a visit would have had with this session first, and when the
//! visit it did join closes, it retracts those other identifiers (a `superseded` record, which
//! stores apply only to what they hold). Retractions and the closed records of replayed visits
//! carry a rank above the arrival time in their version: they replace whatever a run that had
//! seen fewer deliveries wrote, however late the events it had seen.
//!
//! Lane time follows the same rule as sessionise: the arrival (bus) time of the events,
//! advanced on ticks to the tick floor less `tick_lag_secs`. First and last seen are event
//! times (ingest time for events flagged with clock skew).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::annotations::VisitAnnotation;
use crate::error::WorkerError;
use crate::idempotency::sha256;
use crate::item::{WorkItem, caps};
use crate::partition::{Partition, PartitionHints};
use crate::records::{CloseReason, Derived, DerivedRecord, VisitSummary};
use crate::stage::{
    FailurePolicy, LaneInfo, Stage, StageContext, StageError, StageRegistration, StageSpec,
};
use crate::stages::sessionise::{activity_time, arrival_time, summary::protocols_of, version_base};

/// Stage name.
pub const NAME: &str = "visits";

/// Bits of a version below the rank of the run that wrote it (an arrival time in
/// microseconds stays below them for another century).
const RANK_SHIFT: u32 = 52;
/// Highest redelivery depth ranked (a ranked version stays a positive `i64`).
const MAX_DEPTH: u32 = 500;

/// The version floor of a record of a replay that saw redelivery `depth`: `retracts` ranks a
/// retraction just below the closed records of the same depth and above all of lower ones.
fn ranked(depth: u32, retracts: bool, at_ms: i64) -> u64 {
    let rank = u64::from(depth.min(MAX_DEPTH)) * 2 + u64::from(!retracts);
    let at = Timestamp::from_unix_millis(at_ms).map_or(0, version_base);
    (rank << RANK_SHIFT).saturating_add(at)
}

/// The record that says `visit_id` is not a visit.
fn retraction(
    visit_id: &str,
    source: &str,
    (first_seen, last_seen): (Timestamp, Timestamp),
    depth: u32,
    at_ms: i64,
) -> Derived {
    record(&mut VisitSummary {
        visit_id: visit_id.to_owned(),
        version: ranked(depth, true, at_ms),
        closed: true,
        close_reason: Some(CloseReason::Superseded),
        source_ip: source.to_owned(),
        first_seen,
        last_seen,
        sessions: Vec::new(),
        session_count: 0,
        decoys: Vec::new(),
        decoy_count: 0,
        protocols: Vec::new(),
    })
}

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "visits: sessions of one source across decoys within a window",
    needs: &[caps::SESSION],
    produces: &[caps::VISIT],
    after: &["sessionise"],
    before: &[],
    partition: Partition::Source,
    budget: Duration::from_secs(1),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

/// Stage configuration (`stages.visits`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VisitsConfig {
    /// Lane time without an event of the visit arriving that closes it; also the furthest
    /// an event's time may lie from a visit's events to join it by time.
    pub gap_secs: u64,
    /// A visit open this long is closed (the next session opens a new one).
    pub max_duration_secs: u64,
    /// Open visits per lane; beyond, the least recently active is closed.
    pub max_open_per_lane: usize,
    /// Open visits of one source (several only while old and current events interleave);
    /// beyond, the one that received nothing for longest is closed.
    pub max_open_per_source: usize,
    /// Sessions listed in a record (the count stays exact).
    pub max_sessions_listed: usize,
    /// Distinct sessions remembered per visit to count them exactly.
    pub max_sessions_tracked: usize,
    /// Decoys listed (and counted exactly).
    pub max_decoys: usize,
    /// Protocols listed.
    pub max_protocols: usize,
    /// Sessions of recently closed visits remembered (late events keep their visit).
    pub recent_sessions: usize,
    /// On a tick the lane clock advances to at least the tick floor minus this.
    pub tick_lag_secs: u64,
}

impl Default for VisitsConfig {
    fn default() -> Self {
        Self {
            gap_secs: 1800,
            max_duration_secs: 7 * 86_400,
            max_open_per_lane: 50_000,
            max_open_per_source: 4,
            max_sessions_listed: 64,
            max_sessions_tracked: 4096,
            max_decoys: 64,
            max_protocols: 16,
            recent_sessions: 65_536,
            tick_lag_secs: 60,
        }
    }
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: VisitsConfig = setup.parse_config()?;
        if cfg.max_open_per_lane == 0 || cfg.max_open_per_source == 0 {
            return Err(WorkerError::setup(
                NAME,
                "max_open_per_lane and max_open_per_source must be > 0",
            ));
        }
        let cfg = Arc::new(cfg);
        let factory = move |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            Ok(Box::new(Visits::new(cfg.clone())))
        };
        Ok(Arc::new(factory) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// Visit identifier from the source and its first session.
pub fn visit_id(source: &str, first_session: &str) -> String {
    let mut m = Vec::with_capacity(source.len() + first_session.len() + 8);
    m.extend_from_slice(b"visit\0");
    m.extend_from_slice(source.as_bytes());
    m.push(0);
    m.extend_from_slice(first_session.as_bytes());
    let h = hex::encode(sha256(&m));
    format!("vis_{}", h.get(..26).unwrap_or(&h))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OpenVisit {
    summary: VisitSummary,
    first_ms: i64,
    last_ms: i64,
    /// Latest arrival (bus time). Absent in snapshots written before it was kept.
    #[serde(default)]
    arrived_ms: i64,
    sessions: BTreeSet<String>,
    /// Most redeliveries of an event of the visit that an earlier run may have processed.
    #[serde(default)]
    depth: u32,
    /// Identifiers an earlier run may have given a visit of these sessions: retracted when
    /// this one closes.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    retract: BTreeSet<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Snapshot {
    clock_ms: i64,
    open: Vec<(String, OpenVisit)>,
    recent: Vec<(String, String)>,
}

struct Visits {
    cfg: Arc<VisitsConfig>,
    clock_ms: i64,
    /// Open visits by source.
    open: HashMap<String, Vec<OpenVisit>>,
    /// Open visits by latest arrival: (arrival, source, visit id).
    by_arrival: BTreeSet<(i64, String, String)>,
    recent: HashMap<String, String>,
    recent_order: VecDeque<String>,
    /// Identifiers retracted for late events (not repeated for each of them).
    retracted_late: BTreeSet<String>,
}

fn secs_ms(s: u64) -> i64 {
    i64::try_from(s)
        .unwrap_or(i64::MAX / 1000)
        .saturating_mul(1000)
}

fn record(v: &mut VisitSummary) -> Derived {
    v.version = v.version.saturating_add(1);
    Derived {
        revision: None,
        key: format!("visit:{}:v{}", v.visit_id, v.version),
        publish: true,
        record: DerivedRecord::Visit(v.clone()),
    }
}

impl Visits {
    fn new(cfg: Arc<VisitsConfig>) -> Self {
        Self {
            cfg,
            clock_ms: i64::MIN,
            open: HashMap::new(),
            by_arrival: BTreeSet::new(),
            recent: HashMap::new(),
            recent_order: VecDeque::new(),
            retracted_late: BTreeSet::new(),
        }
    }

    fn remember_closed(&mut self, sessions: &BTreeSet<String>, visit: &str) {
        let cap = self.cfg.recent_sessions;
        if cap == 0 {
            return;
        }
        for s in sessions {
            while self.recent_order.len() >= cap {
                if let Some(old) = self.recent_order.pop_front() {
                    self.recent.remove(&old);
                }
            }
            if self.recent.insert(s.clone(), visit.to_owned()).is_none() {
                self.recent_order.push_back(s.clone());
            }
        }
    }

    /// Takes an open visit out of both indexes.
    fn take(&mut self, source: &str, visit_id: &str) -> Option<OpenVisit> {
        let list = self.open.get_mut(source)?;
        let at = list.iter().position(|v| v.summary.visit_id == visit_id)?;
        let v = list.remove(at);
        if list.is_empty() {
            self.open.remove(source);
        }
        self.by_arrival
            .remove(&(v.arrived_ms, source.to_owned(), visit_id.to_owned()));
        Some(v)
    }

    fn put(&mut self, source: &str, v: OpenVisit) {
        self.by_arrival
            .insert((v.arrived_ms, source.to_owned(), v.summary.visit_id.clone()));
        self.open.entry(source.to_owned()).or_default().push(v);
    }

    /// Closes a visit: the retractions it owes, then its closed record. Nothing when there
    /// is no such visit.
    fn close(&mut self, source: &str, visit_id: &str, reason: CloseReason) -> Vec<Derived> {
        let Some(mut v) = self.take(source, visit_id) else {
            return Vec::new();
        };
        v.summary.closed = true;
        v.summary.close_reason = Some(reason);
        let at_ms = v.arrived_ms.saturating_add(1);
        if v.depth > 0 {
            v.summary.version = v.summary.version.max(ranked(v.depth, false, at_ms));
        }
        let seen = (v.summary.first_seen, v.summary.last_seen);
        let mut out: Vec<Derived> = v
            .retract
            .iter()
            .map(|other| retraction(other, source, seen, v.depth, at_ms))
            .collect();
        out.push(record(&mut v.summary));
        let id = v.summary.visit_id.clone();
        self.remember_closed(&v.sessions, &id);
        out
    }

    fn expire(&mut self) -> Vec<(String, Derived)> {
        let gap = secs_ms(self.cfg.gap_secs);
        let due: Vec<(String, String)> = self
            .by_arrival
            .iter()
            .take_while(|(t, _, _)| t.saturating_add(gap) <= self.clock_ms)
            .map(|(_, s, id)| (s.clone(), id.clone()))
            .collect();
        let mut out = Vec::new();
        for (s, id) in due {
            let records = self.close(&s, &id, CloseReason::Inactivity);
            out.extend(records.into_iter().map(|r| (s.clone(), r)));
        }
        out
    }

    /// The open visit of `source` an event of session `sid` at `at_ms` belongs to: the one
    /// listing the session, else (unless a closed visit had it) one whose events are within
    /// the gap of it, the most recently fed first.
    fn matching(&self, source: &str, sid: &str, at_ms: i64) -> Option<String> {
        let list = self.open.get(source)?;
        let gap = secs_ms(self.cfg.gap_secs);
        list.iter()
            .find(|v| v.sessions.contains(sid))
            .or_else(|| {
                if self.recent.contains_key(sid) {
                    return None;
                }
                list.iter()
                    .filter(|v| {
                        at_ms >= v.first_ms.saturating_sub(gap)
                            && at_ms <= v.last_ms.saturating_add(gap)
                    })
                    .max_by_key(|v| v.arrived_ms)
            })
            .map(|v| v.summary.visit_id.clone())
    }

    /// The open visit that received nothing for longest, of `source` or of the lane.
    fn oldest(&self, source: Option<&str>) -> Option<(String, String)> {
        match source {
            Some(source) => self
                .open
                .get(source)?
                .iter()
                .min_by_key(|v| (v.arrived_ms, &v.summary.visit_id))
                .map(|v| (source.to_owned(), v.summary.visit_id.clone())),
            None => self
                .by_arrival
                .iter()
                .next()
                .map(|(_, s, id)| (s.clone(), id.clone())),
        }
    }

    fn route(
        cx: &mut StageContext<'_>,
        item_source: Option<&str>,
        recs: Vec<(String, Derived)>,
        own: &mut Vec<Derived>,
    ) {
        for (source, d) in recs {
            if Some(source.as_str()) == item_source {
                own.push(d);
            } else {
                let hints = PartitionHints {
                    source: Some(source),
                    ..PartitionHints::default()
                };
                cx.emit(d.key.clone(), hints, vec![d]);
            }
        }
    }
}

#[async_trait]
impl Stage for Visits {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if !item.is_active_event() {
            return Ok(());
        }
        let Some(sid) = item
            .annotations
            .session
            .as_ref()
            .map(|s| s.session_id.clone())
        else {
            return Ok(());
        };
        let Some(ev) = item.event.as_ref() else {
            return Ok(());
        };
        let Some(source) = ev
            .source
            .as_ref()
            .and_then(|s| s.ip)
            .map(|ip| ip.to_string())
        else {
            return Ok(());
        };
        let Some(at) = activity_time(item) else {
            return Ok(());
        };
        let at_ms = at.unix_millis();
        let arrived = arrival_time(item).unwrap_or(at);
        let arrived_ms = arrived.unix_millis();
        self.clock_ms = self.clock_ms.max(item.bus_floor_ms.unwrap_or(arrived_ms));
        let mut own = Vec::new();
        let expired = self.expire();
        Self::route(cx, Some(&source), expired, &mut own);

        // How often the bus delivered this message before, when an earlier run may have
        // processed it; and the identifier that run gave a visit this session came first in.
        let depth = match &item.origin {
            Some(o) if item.replayed => o.delivery_count.saturating_sub(1).min(MAX_DEPTH),
            _ => 0,
        };
        let other = (depth > 0).then(|| visit_id_for(&source, &sid));

        let decoy = ev.rshoney.decoy.as_ref().and_then(|d| d.id.clone());
        let protocols = protocols_of(ev);
        let cfg = self.cfg.clone();
        let visit_id;
        let joined = self
            .matching(&source, &sid, at_ms)
            .and_then(|id| self.take(&source, &id));
        if let Some(mut v) = joined {
            let mut changed = false;
            // Counts are exact up to the tracking bounds, lower bounds beyond (an untracked
            // session cannot be told apart from a new one).
            if !v.sessions.contains(&sid) && v.sessions.len() < cfg.max_sessions_tracked {
                v.summary.session_count = v.summary.session_count.saturating_add(1);
                v.sessions.insert(sid.clone());
                if v.summary.sessions.len() < cfg.max_sessions_listed {
                    v.summary.sessions.push(sid.clone());
                }
                changed = true;
            }
            if let Some(d) = &decoy
                && !v.summary.decoys.contains(d)
                && v.summary.decoys.len() < cfg.max_decoys
            {
                v.summary.decoy_count = v.summary.decoy_count.saturating_add(1);
                v.summary.decoys.push(d.clone());
                changed = true;
            }
            for p in protocols {
                if !v.summary.protocols.contains(&p)
                    && v.summary.protocols.len() < cfg.max_protocols
                {
                    v.summary.protocols.push(p);
                    v.summary.protocols.sort();
                }
            }
            if at > v.summary.last_seen {
                v.summary.last_seen = at;
            }
            if at < v.summary.first_seen {
                v.summary.first_seen = at;
            }
            v.last_ms = v.last_ms.max(at_ms);
            v.first_ms = v.first_ms.min(at_ms);
            v.arrived_ms = v.arrived_ms.max(arrived_ms);
            v.summary.version = v.summary.version.max(version_base(arrived));
            visit_id = v.summary.visit_id.clone();
            v.depth = v.depth.max(depth);
            if let Some(other) = other
                && other != visit_id
                && v.retract.len() < cfg.max_sessions_tracked
            {
                v.retract.insert(other);
            }
            let too_long = v.last_ms.saturating_sub(v.first_ms) >= secs_ms(cfg.max_duration_secs);
            if changed {
                own.push(record(&mut v.summary));
            }
            self.put(&source, v);
            if too_long {
                own.extend(self.close(&source, &visit_id, CloseReason::MaxDuration));
            }
        } else if let Some(id) = self.recent.get(&sid) {
            // A late event of a session whose visit already closed.
            visit_id = id.clone();
            if let Some(other) = other
                && other != visit_id
                && !self.retracted_late.contains(&other)
            {
                if self.retracted_late.len() >= cfg.recent_sessions {
                    self.retracted_late.clear();
                }
                self.retracted_late.insert(other.clone());
                let at_ms = arrived_ms.saturating_add(1);
                own.push(retraction(&other, &source, (at, at), depth, at_ms));
            }
        } else {
            loop {
                let of_source = self.open.get(&source).map_or(0, Vec::len);
                let victim = if of_source >= cfg.max_open_per_source {
                    self.oldest(Some(&source))
                } else if self.by_arrival.len() >= cfg.max_open_per_lane {
                    self.oldest(None)
                } else {
                    None
                };
                let Some((victim, id)) = victim else {
                    break;
                };
                let records = self.close(&victim, &id, CloseReason::Capacity);
                if records.is_empty() {
                    break;
                }
                let records = records.into_iter().map(|r| (victim.clone(), r));
                Self::route(cx, Some(&source), records.collect(), &mut own);
            }
            let id = visit_id_for(&source, &sid);
            let mut protos = protocols;
            protos.truncate(cfg.max_protocols);
            protos.sort();
            let mut v = OpenVisit {
                summary: VisitSummary {
                    visit_id: id.clone(),
                    version: version_base(arrived),
                    closed: false,
                    close_reason: None,
                    source_ip: source.clone(),
                    first_seen: at,
                    last_seen: at,
                    sessions: vec![sid.clone()],
                    session_count: 1,
                    decoys: decoy.into_iter().collect(),
                    decoy_count: 0,
                    protocols: protos,
                },
                first_ms: at_ms,
                last_ms: at_ms,
                arrived_ms,
                sessions: BTreeSet::from([sid.clone()]),
                depth,
                retract: BTreeSet::new(),
            };
            v.summary.decoy_count = u64::try_from(v.summary.decoys.len()).unwrap_or(0);
            own.push(record(&mut v.summary));
            self.put(&source, v);
            visit_id = id;
        }
        item.annotations.visit = Some(VisitAnnotation { visit_id });
        item.derived.extend(own);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        self.clock_ms = self.clock_ms.max(
            cx.tick_floor_ms()
                .saturating_sub(secs_ms(self.cfg.tick_lag_secs)),
        );
        let expired = self.expire();
        let mut own = Vec::new();
        Self::route(cx, None, expired, &mut own);
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        if self.open.is_empty() && self.recent.is_empty() && self.clock_ms == i64::MIN {
            return Ok(None);
        }
        let mut open: Vec<(String, OpenVisit)> = self
            .open
            .iter()
            .flat_map(|(k, list)| list.iter().map(|v| (k.clone(), v.clone())))
            .collect();
        open.sort_by(|a, b| (&a.0, &a.1.summary.visit_id).cmp(&(&b.0, &b.1.summary.visit_id)));
        let recent = self
            .recent_order
            .iter()
            .filter_map(|s| self.recent.get(s).map(|v| (s.clone(), v.clone())))
            .collect();
        serde_json::to_vec(&Snapshot {
            clock_ms: self.clock_ms,
            open,
            recent,
        })
        .map(Some)
        .map_err(|e| StageError::State(e.to_string()))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let snap: Snapshot =
            serde_json::from_slice(snapshot).map_err(|e| StageError::State(e.to_string()))?;
        self.clock_ms = snap.clock_ms;
        self.open.clear();
        self.by_arrival.clear();
        self.recent.clear();
        self.recent_order.clear();
        for (source, mut v) in snap.open {
            if v.arrived_ms == 0 {
                v.arrived_ms = v.last_ms;
            }
            self.put(&source, v);
        }
        for (s, v) in snap.recent {
            self.recent_order.push_back(s.clone());
            self.recent.insert(s, v);
        }
        Ok(())
    }
}

fn visit_id_for(source: &str, first_session: &str) -> String {
    visit_id(source, first_session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visit_ids_are_stable_and_shaped() {
        let a = visit_id("192.0.2.1", "ses_x");
        assert_eq!(a, visit_id("192.0.2.1", "ses_x"));
        assert_ne!(a, visit_id("192.0.2.2", "ses_x"));
        assert_eq!(a.len(), 4 + 26);
        assert!(a.starts_with("vis_"));
    }
}
