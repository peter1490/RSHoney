//! Per-lane state: rsh-attrib session states and per-source behaviour, bounded and
//! checkpointed.
//!
//! The stage is partitioned by source, so every session and every event of a source reach the
//! same lane, in order. Two maps, each with a cap and an explicit policy:
//!
//! * **sessions** (`max_sessions`): rsh-attrib's [`SessionState`] (multi-step rules, tool
//!   indicators, timing, furthest stage) plus the finding keys already raised. When full, the
//!   least recently active session is dropped (`sessions_evicted`); a session idle for
//!   `session_idle_secs` of lane time is dropped (`sessions_expired`).
//! * **sources** (`max_sources`): the class decided last for a source (a change is reported
//!   once) and its request count. Same policy (`sources_evicted`, `sources_expired`). The
//!   per-source sets (decoys, behaviours, exploits, user agents) are only read from
//!   checkpoints of earlier versions, capped at `max_set`; features now come from the trackers.
//! * **feature trackers** (`max_feature_trackers`): rsh-attrib's [`FeatureTracker`] of each
//!   session (or of a source address, for events without a session), from which the
//!   classifier takes its features. Bounded by [`FeatureTrackers`] (least recently updated
//!   evicted); a tracker goes with its session or source when that expires or is evicted.
//!
//! The lane clock is the latest event time seen; it never goes back. Eviction order is
//! `(last activity, key)`, so it does not depend on hash order and a restored lane evicts
//! exactly as the original would.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rsh_attrib::{
    Attributor, FeatureTracker, FeatureTrackers, SessionSnapshot, SessionState, SourceClass, Stage,
};
use serde::{Deserialize, Serialize};

use super::config::StateConfig;

/// Version of the lane snapshot.
const SNAPSHOT_VERSION: u32 = 1;

/// Counters of what the caps and windows did, drained into metrics after each call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Overflow {
    /// Sessions dropped because the lane was full.
    pub sessions_evicted: u64,
    /// Sessions dropped after their idle window.
    pub sessions_expired: u64,
    /// Sources dropped because the lane was full.
    pub sources_evicted: u64,
    /// Sources dropped after their idle window.
    pub sources_expired: u64,
    /// Values not remembered because a per-source set was full.
    pub source_set_overflow: u64,
    /// Finding keys not remembered because a session's set was full.
    pub reported_overflow: u64,
}

/// One session.
pub struct SessionTrack {
    /// rsh-attrib's state.
    pub state: SessionState,
    /// Latest event time, ms.
    pub last_ms: i64,
    /// Finding keys raised in this session, with the stage rank they were raised at.
    pub reported: BTreeMap<String, i8>,
}

/// One source.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceTrack {
    /// First event time, ms.
    pub first_ms: i64,
    /// Latest event time, ms.
    pub last_ms: i64,
    /// Events.
    pub requests: u64,
    /// Decoys touched.
    pub decoys: BTreeSet<String>,
    /// Of which branded.
    pub branded: BTreeSet<String>,
    /// Distinct behaviours (finding keys).
    pub behaviours: BTreeSet<String>,
    /// Distinct vulnerabilities attempted.
    pub exploits: BTreeSet<String>,
    /// User agents seen (first few).
    pub user_agents: Vec<String>,
    /// Interactive commands.
    pub interactive_commands: u64,
    /// Furthest stage over its sessions.
    pub furthest: Option<Stage>,
    /// Most confident tool so far.
    pub tool: Option<String>,
    /// Class decided last (to report changes once).
    pub class: Option<SourceClass>,
}

impl SourceTrack {
    /// Re-applies the per-source caps (after a restore with smaller caps).
    pub fn clamp(&mut self, cfg: &StateConfig) {
        for set in [
            &mut self.decoys,
            &mut self.branded,
            &mut self.behaviours,
            &mut self.exploits,
        ] {
            while set.len() > cfg.max_set {
                set.pop_last();
            }
        }
        self.user_agents.truncate(cfg.max_user_agents);
    }
}

#[derive(Serialize, Deserialize)]
struct SessionSnap {
    state: SessionSnapshot,
    last_ms: i64,
    #[serde(default)]
    reported: Vec<(String, i8)>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    clock_ms: i64,
    sessions: Vec<(String, SessionSnap)>,
    sources: Vec<(String, SourceTrack)>,
    /// Feature trackers (absent in checkpoints of earlier versions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trackers: Option<FeatureTrackers>,
}

/// Key of the feature tracker of an event: its session, else its source address.
pub fn tracker_key(session: Option<&str>, source: Option<&str>) -> Option<String> {
    match (session.filter(|s| !s.is_empty()), source) {
        (Some(s), _) => Some(s.to_owned()),
        (None, Some(ip)) => Some(source_tracker_key(ip)),
        (None, None) => None,
    }
}

fn source_tracker_key(ip: &str) -> String {
    format!("source:{ip}")
}

/// The restored trackers under the configured cap: a snapshot carries the cap it was taken
/// with. Trackers over a smaller one go, least recently updated first, when the next new one
/// is made.
fn recapped(trackers: FeatureTrackers, cap: usize) -> Result<FeatureTrackers, String> {
    let mut v = serde_json::to_value(&trackers).map_err(|e| e.to_string())?;
    if let Some(m) = v.as_object_mut() {
        m.insert("cap".to_owned(), cap.max(1).into());
    }
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// The state of one lane.
pub struct LaneState {
    cfg: StateConfig,
    /// Lane clock (latest event time), ms.
    pub clock_ms: i64,
    sessions: HashMap<String, SessionTrack>,
    session_lru: BTreeSet<(i64, String)>,
    sources: HashMap<String, SourceTrack>,
    source_lru: BTreeSet<(i64, String)>,
    trackers: FeatureTrackers,
    trackers_evicted_seen: u64,
    /// What the caps did since the last drain.
    pub overflow: Overflow,
}

fn secs_ms(s: u64) -> i64 {
    i64::try_from(s)
        .unwrap_or(i64::MAX / 1000)
        .saturating_mul(1000)
}

impl LaneState {
    /// An empty lane.
    pub fn new(cfg: StateConfig) -> Self {
        Self {
            clock_ms: i64::MIN,
            sessions: HashMap::new(),
            session_lru: BTreeSet::new(),
            sources: HashMap::new(),
            source_lru: BTreeSet::new(),
            trackers: FeatureTrackers::new(cfg.max_feature_trackers),
            trackers_evicted_seen: 0,
            overflow: Overflow::default(),
            cfg,
        }
    }

    /// The feature tracker of `key`, created when absent.
    pub fn tracker(&mut self, key: &str) -> &mut FeatureTracker {
        self.trackers.entry(key)
    }

    /// Trackers evicted (least recently updated, lane full) since the last call.
    pub fn take_tracker_evictions(&mut self) -> u64 {
        let n = self
            .trackers
            .evicted
            .saturating_sub(self.trackers_evicted_seen);
        self.trackers_evicted_seen = self.trackers.evicted;
        n
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
            && self.sources.is_empty()
            && self.trackers.is_empty()
            && self.clock_ms == i64::MIN
    }

    /// Advances the lane clock to `at_ms` (never back) and drops what went idle.
    pub fn advance(&mut self, at_ms: i64) {
        self.clock_ms = self.clock_ms.max(at_ms);
        let s_cut = self
            .clock_ms
            .saturating_sub(secs_ms(self.cfg.session_idle_secs));
        while let Some((t, k)) = self.session_lru.first().cloned() {
            if t >= s_cut {
                break;
            }
            self.session_lru.remove(&(t, k.clone()));
            self.sessions.remove(&k);
            self.trackers.remove(&k);
            self.overflow.sessions_expired = self.overflow.sessions_expired.saturating_add(1);
        }
        let o_cut = self
            .clock_ms
            .saturating_sub(secs_ms(self.cfg.source_idle_secs));
        while let Some((t, k)) = self.source_lru.first().cloned() {
            if t >= o_cut {
                break;
            }
            self.source_lru.remove(&(t, k.clone()));
            self.sources.remove(&k);
            self.trackers.remove(&source_tracker_key(&k));
            self.overflow.sources_expired = self.overflow.sources_expired.saturating_add(1);
        }
    }

    /// Takes the session `sid` out of the lane (or a new one), making room first when the
    /// lane is full. Put it back with [`LaneState::put_session`].
    pub fn take_session(&mut self, sid: &str, attributor: &Attributor) -> SessionTrack {
        if let Some(t) = self.sessions.remove(sid) {
            self.session_lru.remove(&(t.last_ms, sid.to_owned()));
            return t;
        }
        while self.sessions.len() >= self.cfg.max_sessions.max(1) {
            let Some((t, k)) = self.session_lru.first().cloned() else {
                break;
            };
            self.session_lru.remove(&(t, k.clone()));
            self.sessions.remove(&k);
            self.trackers.remove(&k);
            self.overflow.sessions_evicted = self.overflow.sessions_evicted.saturating_add(1);
        }
        SessionTrack {
            state: attributor.new_session(),
            last_ms: i64::MIN,
            reported: BTreeMap::new(),
        }
    }

    /// Puts a session back, active at `at_ms`.
    pub fn put_session(&mut self, sid: &str, mut t: SessionTrack, at_ms: i64) {
        t.last_ms = t.last_ms.max(at_ms);
        self.session_lru.insert((t.last_ms, sid.to_owned()));
        self.sessions.insert(sid.to_owned(), t);
    }

    /// Takes the source `src` out of the lane (or a new one), making room first.
    pub fn take_source(&mut self, src: &str) -> SourceTrack {
        if let Some(t) = self.sources.remove(src) {
            self.source_lru.remove(&(t.last_ms, src.to_owned()));
            return t;
        }
        while self.sources.len() >= self.cfg.max_sources.max(1) {
            let Some((t, k)) = self.source_lru.first().cloned() else {
                break;
            };
            self.source_lru.remove(&(t, k.clone()));
            self.sources.remove(&k);
            self.trackers.remove(&source_tracker_key(&k));
            self.overflow.sources_evicted = self.overflow.sources_evicted.saturating_add(1);
        }
        SourceTrack {
            first_ms: i64::MAX,
            last_ms: i64::MIN,
            ..SourceTrack::default()
        }
    }

    /// Puts a source back, active at `at_ms`.
    pub fn put_source(&mut self, src: &str, mut t: SourceTrack, at_ms: i64) {
        t.last_ms = t.last_ms.max(at_ms);
        t.first_ms = t.first_ms.min(at_ms);
        self.source_lru.insert((t.last_ms, src.to_owned()));
        self.sources.insert(src.to_owned(), t);
    }

    /// Records that `key` was raised in session `t` at stage rank `rank`. Returns whether it
    /// is new or further than before; a full set remembers nothing more and refuses.
    pub fn report(&mut self, t: &mut SessionTrack, key: &str, rank: i8) -> bool {
        match t.reported.get_mut(key) {
            Some(r) if *r >= rank => false,
            Some(r) => {
                *r = rank;
                true
            }
            None => {
                if t.reported.len() >= self.cfg.max_reported_per_session {
                    self.overflow.reported_overflow =
                        self.overflow.reported_overflow.saturating_add(1);
                    return false;
                }
                t.reported.insert(key.to_owned(), rank);
                true
            }
        }
    }

    /// The whole lane, as JSON. Sessions and sources in key order.
    pub fn snapshot(&self, attributor: Option<&Attributor>) -> Result<Vec<u8>, String> {
        let mut sessions: Vec<(String, SessionSnap)> = match attributor {
            Some(a) => self
                .sessions
                .iter()
                .map(|(k, t)| {
                    (
                        k.clone(),
                        SessionSnap {
                            state: a.snapshot_session(&t.state),
                            last_ms: t.last_ms,
                            reported: t.reported.iter().map(|(k, v)| (k.clone(), *v)).collect(),
                        },
                    )
                })
                .collect(),
            None => Vec::new(),
        };
        sessions.sort_by(|a, b| a.0.cmp(&b.0));
        let mut sources: Vec<(String, SourceTrack)> = self
            .sources
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        sources.sort_by(|a, b| a.0.cmp(&b.0));
        serde_json::to_vec(&Snapshot {
            version: SNAPSHOT_VERSION,
            clock_ms: self.clock_ms,
            sessions,
            sources,
            trackers: (!self.trackers.is_empty()).then(|| self.trackers.clone()),
        })
        .map_err(|e| e.to_string())
    }

    /// Replaces the lane with a snapshot. Returns how many entries could not be restored
    /// (unreadable session states, entries beyond the caps).
    pub fn restore(
        &mut self,
        bytes: &[u8],
        attributor: Option<&Attributor>,
    ) -> Result<u64, String> {
        let snap: Snapshot = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if snap.version != SNAPSHOT_VERSION {
            return Err(format!(
                "attribute lane snapshot version {} (this build reads {SNAPSHOT_VERSION})",
                snap.version
            ));
        }
        self.sessions.clear();
        self.session_lru.clear();
        self.sources.clear();
        self.source_lru.clear();
        self.trackers = match snap.trackers {
            Some(t) => recapped(t, self.cfg.max_feature_trackers)?,
            None => FeatureTrackers::new(self.cfg.max_feature_trackers),
        };
        self.trackers_evicted_seen = self.trackers.evicted;
        self.clock_ms = snap.clock_ms;
        let mut dropped = 0u64;
        // Most recent first, so that a smaller cap keeps those.
        let mut sessions = snap.sessions;
        sessions.sort_by(|a, b| b.1.last_ms.cmp(&a.1.last_ms).then_with(|| a.0.cmp(&b.0)));
        for (sid, s) in sessions {
            let state = attributor
                .filter(|_| self.sessions.len() < self.cfg.max_sessions.max(1))
                .and_then(|a| a.restore_session(&s.state).ok());
            let Some(state) = state else {
                // A tracker goes with its session.
                self.trackers.remove(&sid);
                dropped = dropped.saturating_add(1);
                continue;
            };
            let mut reported = BTreeMap::new();
            for (k, v) in s.reported {
                if reported.len() >= self.cfg.max_reported_per_session {
                    break;
                }
                reported.insert(k, v);
            }
            self.session_lru.insert((s.last_ms, sid.clone()));
            self.sessions.insert(
                sid,
                SessionTrack {
                    state,
                    last_ms: s.last_ms,
                    reported,
                },
            );
        }
        let mut sources = snap.sources;
        sources.sort_by(|a, b| b.1.last_ms.cmp(&a.1.last_ms).then_with(|| a.0.cmp(&b.0)));
        for (src, mut t) in sources {
            if self.sources.len() >= self.cfg.max_sources.max(1) {
                self.trackers.remove(&source_tracker_key(&src));
                dropped = dropped.saturating_add(1);
                continue;
            }
            t.clamp(&self.cfg);
            self.source_lru.insert((t.last_ms, src.clone()));
            self.sources.insert(src, t);
        }
        Ok(dropped)
    }
}

#[cfg(test)]
mod tests;
