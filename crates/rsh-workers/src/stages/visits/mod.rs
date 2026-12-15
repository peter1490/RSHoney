//! Visits: the sessions of one source across decoys, grouped within a window.
//!
//! A visit opens with the first session of a source and stays open while the source keeps
//! being active: a gap of `gap_secs` of lane time without any event from it closes the visit
//! (or `max_duration_secs` since it opened). The visit identifier is derived from the source
//! and the first session (`vis_` + 26 hexadecimal digits), so a re-run gives the same one.
//! A versioned `visit` record is emitted when the visit opens, when a new session or a new
//! decoy joins, and when it closes; keys are `visit:<id>:v<version>`.
//!
//! Lane time follows the same rule as sessionise: event time (ingest time for events flagged
//! with clock skew), advanced on ticks to at least `now − tick_lag_secs`.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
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
use crate::stages::sessionise::{activity_time, summary::protocols_of};

/// Stage name.
pub const NAME: &str = "visits";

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
    /// Lane time without an event from the source that closes its visit.
    pub gap_secs: u64,
    /// A visit open this long is closed (the next session opens a new one).
    pub max_duration_secs: u64,
    /// Open visits per lane; beyond, the least recently active is closed.
    pub max_open_per_lane: usize,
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
    /// On a tick the lane clock advances to at least `now` minus this.
    pub tick_lag_secs: u64,
}

impl Default for VisitsConfig {
    fn default() -> Self {
        Self {
            gap_secs: 1800,
            max_duration_secs: 7 * 86_400,
            max_open_per_lane: 50_000,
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
        if cfg.max_open_per_lane == 0 {
            return Err(WorkerError::setup(NAME, "max_open_per_lane must be > 0"));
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
    sessions: BTreeSet<String>,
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
    open: HashMap<String, OpenVisit>,
    by_last: BTreeSet<(i64, String)>,
    recent: HashMap<String, String>,
    recent_order: VecDeque<String>,
}

fn secs_ms(s: u64) -> i64 {
    i64::try_from(s).unwrap_or(i64::MAX / 1000).saturating_mul(1000)
}

fn record(v: &mut VisitSummary) -> Derived {
    v.version = v.version.saturating_add(1);
    Derived {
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
            by_last: BTreeSet::new(),
            recent: HashMap::new(),
            recent_order: VecDeque::new(),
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

    fn close(&mut self, source: &str, reason: CloseReason) -> Option<Derived> {
        let mut v = self.open.remove(source)?;
        self.by_last.remove(&(v.last_ms, source.to_owned()));
        v.summary.closed = true;
        v.summary.close_reason = Some(reason);
        let rec = record(&mut v.summary);
        let id = v.summary.visit_id.clone();
        self.remember_closed(&v.sessions, &id);
        Some(rec)
    }

    fn expire(&mut self) -> Vec<(String, Derived)> {
        let gap = secs_ms(self.cfg.gap_secs);
        let due: Vec<String> = self
            .by_last
            .iter()
            .take_while(|(t, _)| t.saturating_add(gap) <= self.clock_ms)
            .map(|(_, s)| s.clone())
            .collect();
        due.into_iter()
            .filter_map(|s| self.close(&s, CloseReason::Inactivity).map(|r| (s, r)))
            .collect()
    }

    fn route(cx: &mut StageContext<'_>, item_source: Option<&str>, recs: Vec<(String, Derived)>, own: &mut Vec<Derived>) {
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
        let Some(sid) = item.annotations.session.as_ref().map(|s| s.session_id.clone()) else {
            return Ok(());
        };
        let Some(ev) = item.event.as_ref() else {
            return Ok(());
        };
        let Some(source) = ev.source.as_ref().and_then(|s| s.ip).map(|ip| ip.to_string()) else {
            return Ok(());
        };
        let Some(at) = activity_time(item) else {
            return Ok(());
        };
        let at_ms = at.unix_millis();
        self.clock_ms = self.clock_ms.max(at_ms);
        let mut own = Vec::new();
        let expired = self.expire();
        Self::route(cx, Some(&source), expired, &mut own);

        let decoy = ev.rshoney.decoy.as_ref().and_then(|d| d.id.clone());
        let protocols = protocols_of(ev);
        let cfg = self.cfg.clone();
        let visit_id;
        if let Some(mut v) = self.open.remove(&source) {
            self.by_last.remove(&(v.last_ms, source.clone()));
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
            if let Some(d) = &decoy && !v.summary.decoys.contains(d) && v.summary.decoys.len() < cfg.max_decoys {
                v.summary.decoy_count = v.summary.decoy_count.saturating_add(1);
                v.summary.decoys.push(d.clone());
                changed = true;
            }
            for p in protocols {
                if !v.summary.protocols.contains(&p) && v.summary.protocols.len() < cfg.max_protocols {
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
            visit_id = v.summary.visit_id.clone();
            let too_long = self.clock_ms.saturating_sub(v.first_ms) >= secs_ms(cfg.max_duration_secs);
            if changed {
                own.push(record(&mut v.summary));
            }
            self.by_last.insert((v.last_ms, source.clone()));
            self.open.insert(source.clone(), v);
            if too_long && let Some(r) = self.close(&source, CloseReason::MaxDuration) {
                own.push(r);
            }
        } else if let Some(id) = self.recent.get(&sid) {
            // A late event of a session whose visit already closed.
            visit_id = id.clone();
        } else {
            while self.open.len() >= cfg.max_open_per_lane {
                let Some((_, victim)) = self.by_last.iter().next().cloned() else {
                    break;
                };
                if let Some(r) = self.close(&victim, CloseReason::Capacity) {
                    Self::route(cx, Some(&source), vec![(victim, r)], &mut own);
                }
            }
            let id = visit_id_for(&source, &sid);
            let mut protos = protocols;
            protos.truncate(cfg.max_protocols);
            protos.sort();
            let mut v = OpenVisit {
                summary: VisitSummary {
                    visit_id: id.clone(),
                    version: 0,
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
                sessions: BTreeSet::from([sid.clone()]),
            };
            v.summary.decoy_count = u64::try_from(v.summary.decoys.len()).unwrap_or(0);
            own.push(record(&mut v.summary));
            self.by_last.insert((at_ms, source.clone()));
            self.open.insert(source.clone(), v);
            visit_id = id;
        }
        item.annotations.visit = Some(VisitAnnotation { visit_id });
        item.derived.extend(own);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        let now = cx.now().unix_millis();
        self.clock_ms = self
            .clock_ms
            .max(now.saturating_sub(secs_ms(self.cfg.tick_lag_secs)));
        let expired = self.expire();
        let mut own = Vec::new();
        Self::route(cx, None, expired, &mut own);
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        if self.open.is_empty() && self.recent.is_empty() && self.clock_ms == i64::MIN {
            return Ok(None);
        }
        let mut open: Vec<(String, OpenVisit)> =
            self.open.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        open.sort_by(|a, b| a.0.cmp(&b.0));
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
        self.by_last.clear();
        self.recent.clear();
        self.recent_order.clear();
        for (source, v) in snap.open {
            self.by_last.insert((v.last_ms, source.clone()));
            self.open.insert(source, v);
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
