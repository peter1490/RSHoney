//! The overview's own seams.
//!
//! * [`ActivityStats`]: session aggregates over a time window. The default,
//!   [`SessionActivity`], scans the session store (bounded); the events-store adapter answers
//!   with aggregations instead.
//! * [`PlatformSignals`]: counts the overview shows but other components own (internal-decoy
//!   hits, honeytoken trips, alerts by severity) and the platform's state (decoy health,
//!   fidelity). [`MemorySignals`] holds recorded signals and a settable state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::vocab::Severity;
use rsh_core::{ActorId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::list::ListQuery;
use crate::list::filter::{Cmp, Filter, Predicate, Term};
use crate::macros::api_enum;
use crate::modules::sessions::model::{SessionStore, session_fields};
use crate::store::StoreError;

/// Session aggregates over one window.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ActivityFigures {
    /// Sessions started in the window.
    pub sessions: u64,
    /// Distinct source addresses.
    pub distinct_sources: u64,
    /// Sessions per product (profile name).
    pub by_product: BTreeMap<String, u64>,
    /// Sessions per attributed vulnerability.
    pub by_vuln: BTreeMap<String, u64>,
    /// Sessions per severity.
    pub by_severity: BTreeMap<String, u64>,
    /// Sessions per source class.
    pub by_source_class: BTreeMap<String, u64>,
    /// Sessions per actor.
    pub by_actor: BTreeMap<ActorId, u64>,
    /// The scan stopped at its cap: counts are lower bounds.
    pub truncated: bool,
}

/// Session aggregates over a window `[from, to)`.
pub trait ActivityStats: Send + Sync + 'static {
    /// Aggregates sessions started in `[from, to)`.
    fn window<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<ActivityFigures, StoreError>>;
}

/// [`ActivityStats`] over the session store: pages through the window's sessions, at most
/// `max_scan` of them, with bounded counters.
pub struct SessionActivity {
    sessions: Arc<dyn SessionStore>,
    max_scan: usize,
}

/// Keys kept per counter.
const MAX_KEYS: usize = 10_000;
/// Distinct sources counted exactly.
const MAX_DISTINCT: usize = 100_000;
/// Page size of the scan.
const PAGE: usize = 500;

impl SessionActivity {
    /// Aggregates over `sessions`, reading at most `max_scan` sessions per window.
    pub fn new(sessions: Arc<dyn SessionStore>, max_scan: usize) -> Self {
        Self { sessions, max_scan }
    }
}

fn bump<K: Ord>(map: &mut BTreeMap<K, u64>, key: K) {
    if map.len() < MAX_KEYS || map.contains_key(&key) {
        let n = map.entry(key).or_insert(0);
        *n = n.saturating_add(1);
    }
}

fn time_term(cmp: Cmp, at: Timestamp) -> Option<Filter> {
    session_fields().get("started_at").map(|(i, _)| {
        Filter::Term(Term {
            field: Some(i),
            predicate: Predicate::Date(cmp, at),
        })
    })
}

impl ActivityStats for SessionActivity {
    fn window<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<ActivityFigures, StoreError>> {
        Box::pin(async move {
            let mut query = ListQuery::all(session_fields(), PAGE);
            query.filter = Filter::and_opt(time_term(Cmp::Ge, from), time_term(Cmp::Lt, to));
            let mut out = ActivityFigures::default();
            let mut sources = BTreeSet::new();
            let mut read = 0usize;
            loop {
                let page = self.sessions.search(&query).await?;
                for s in page.items {
                    if read >= self.max_scan {
                        out.truncated = true;
                        break;
                    }
                    read = read.saturating_add(1);
                    out.sessions = out.sessions.saturating_add(1);
                    if let Some(ip) = s.source_ip {
                        if sources.len() < MAX_DISTINCT {
                            sources.insert(ip);
                        } else if !sources.contains(&ip) {
                            out.truncated = true;
                        }
                    }
                    if let Some(p) = &s.profile {
                        let product = p.split('@').next().unwrap_or(p);
                        bump(&mut out.by_product, crate::error::clip(product, 128));
                    }
                    let vulns: BTreeSet<&String> = s.vulns.iter().collect();
                    for v in vulns {
                        bump(&mut out.by_vuln, crate::error::clip(v, 64));
                    }
                    if let Some(sev) = s.severity {
                        bump(&mut out.by_severity, sev.as_str().to_owned());
                    }
                    if let Some(c) = s.source_class {
                        bump(&mut out.by_source_class, c.as_str().to_owned());
                    }
                    if let Some(a) = s.actor_id {
                        bump(&mut out.by_actor, a);
                    }
                }
                match page.next {
                    Some(next) if !out.truncated => query.after = Some(next),
                    _ => break,
                }
            }
            out.distinct_sources = u64::try_from(sources.len()).unwrap_or(u64::MAX);
            Ok(out)
        })
    }
}

api_enum! {
    /// A signal counted by the overview.
    pub enum SignalKind {
        /// A session on an internal decoy (not a declared scanner).
        InternalHit => "internal_hit",
        /// A honeytoken used on a production system.
        TokenTrip => "token_trip",
        /// An alert raised.
        Alert => "alert",
    }
}

api_enum! {
    /// Overall fidelity status.
    pub enum FidelityLevel {
        /// Every deployed profile passes its gate.
        Ok => "ok",
        /// Some profiles are below their gate or misses are open.
        Warning => "warning",
        /// A deployed profile fails its gate.
        Failing => "failing",
        /// No fidelity data.
        Unknown => "unknown",
    }
}

/// One recorded signal (in-memory port).
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signal {
    /// When.
    pub at: Timestamp,
    /// Kind.
    pub kind: SignalKind,
    /// Severity (alerts).
    #[serde(default)]
    pub severity: Option<Severity>,
}

/// Signal counts over one window.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SignalFigures {
    /// Sessions on internal decoys.
    pub internal_hits: u64,
    /// Honeytoken trips.
    pub token_trips: u64,
    /// Alerts per severity.
    pub alerts_by_severity: BTreeMap<String, u64>,
}

/// Decoy health.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecoyHealth {
    /// Decoys deployed.
    pub total: u64,
    /// Answering normally.
    pub healthy: u64,
    /// Answering in degraded mode.
    pub degraded: u64,
    /// Not answering.
    pub down: u64,
    /// Identified as decoys by a public source (burn monitor).
    pub burned: u64,
}

/// Fidelity status (profile studio and fidelity lab).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FidelityStatus {
    /// Overall level.
    pub level: FidelityLevel,
    /// Deployed profiles below their fidelity gate.
    #[serde(default)]
    pub profiles_below_gate: u64,
    /// Misses awaiting a fix.
    #[serde(default)]
    pub open_misses: u64,
    /// Freshness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<Timestamp>,
}

impl Default for FidelityStatus {
    fn default() -> Self {
        Self {
            level: FidelityLevel::Unknown,
            profiles_below_gate: 0,
            open_misses: 0,
            as_of: None,
        }
    }
}

/// The platform's current state.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlatformStatus {
    /// Decoy health.
    pub decoys: DecoyHealth,
    /// Fidelity.
    pub fidelity: FidelityStatus,
}

/// Counts and state owned by other components (honeytokens, detection, fleet, profiles).
pub trait PlatformSignals: Send + Sync + 'static {
    /// Counts over `[from, to)`.
    fn window<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<SignalFigures, StoreError>>;
    /// Current state.
    fn status<'a>(&'a self) -> BoxFuture<'a, Result<PlatformStatus, StoreError>>;
}

/// In-memory [`PlatformSignals`] (tests, development), bounded.
pub struct MemorySignals {
    signals: RwLock<Vec<Signal>>,
    status: RwLock<PlatformStatus>,
    unavailable: std::sync::atomic::AtomicBool,
    capacity: usize,
}

impl Default for MemorySignals {
    fn default() -> Self {
        Self::new(1_000_000)
    }
}

impl MemorySignals {
    /// A store holding at most `capacity` signals.
    pub fn new(capacity: usize) -> Self {
        Self {
            signals: RwLock::new(Vec::new()),
            status: RwLock::new(PlatformStatus::default()),
            unavailable: std::sync::atomic::AtomicBool::new(false),
            capacity,
        }
    }

    /// Records a signal.
    pub fn record(&self, signal: Signal) -> Result<(), StoreError> {
        let mut s = self.signals.write();
        if s.len() >= self.capacity {
            return Err(StoreError::Full);
        }
        s.push(signal);
        Ok(())
    }

    /// Sets the platform state.
    pub fn set_status(&self, status: PlatformStatus) {
        *self.status.write() = status;
    }

    /// Makes every later call fail with `Unavailable` (tests).
    pub fn set_unavailable(&self, v: bool) {
        self.unavailable
            .store(v, std::sync::atomic::Ordering::SeqCst);
    }

    fn check(&self) -> Result<(), StoreError> {
        if self.unavailable.load(std::sync::atomic::Ordering::SeqCst) {
            Err(StoreError::Unavailable("marked unavailable".into()))
        } else {
            Ok(())
        }
    }
}

impl PlatformSignals for MemorySignals {
    fn window<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<SignalFigures, StoreError>> {
        Box::pin(async move {
            self.check()?;
            let mut out = SignalFigures::default();
            for s in self
                .signals
                .read()
                .iter()
                .filter(|s| s.at >= from && s.at < to)
            {
                match s.kind {
                    SignalKind::InternalHit => {
                        out.internal_hits = out.internal_hits.saturating_add(1)
                    }
                    SignalKind::TokenTrip => out.token_trips = out.token_trips.saturating_add(1),
                    SignalKind::Alert => {
                        let key = s
                            .severity
                            .map(|v| v.as_str().to_owned())
                            .unwrap_or_else(|| "unknown".into());
                        bump(&mut out.alerts_by_severity, key);
                    }
                }
            }
            Ok(out)
        })
    }

    fn status<'a>(&'a self) -> BoxFuture<'a, Result<PlatformStatus, StoreError>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.status.read().clone())
        })
    }
}
