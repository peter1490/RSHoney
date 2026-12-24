//! The alert engine: evaluates rules over events, deduplicates firings into alerts,
//! suppresses declared noise, re-notifies, auto-closes, and routes.

mod reload;

pub use reload::{ConfigDocument, MAX_DOCUMENT_BYTES, ReloadReport};

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::SystemTime;

use rsh_base::Env;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::absence::{AbsenceState, synthetic_doc};
use crate::alert::{
    Alert, AlertAction, AlertStatus, CloseReason, Entities, EventRef, NotifyReason, RoutedAlert,
    SuppressedFiring, base32, extract_entities, renotify_due,
};
use crate::condition::EvalCtx;
use crate::config::EngineConfig;
use crate::error::{ConfigError, LoadError, LoadIssue, SnapshotError};
use crate::lru::LruMap;
use crate::path::{FieldPath, cap_key_part, scalar_string};
use crate::route::Router;
use crate::rule::{FirstSeenMode, Rule, RuleKind, RulePack};
use crate::sequence::{SequenceState, StepEvent};
use crate::state::{
    ImportMode, ImportReport, StateExport, StateStore, StateWrite, export_store, import_store,
};
use crate::suppress::{MaintenanceSpec, MuteSpec, SuppressionReport, Suppressor};
use crate::template::{ENTITY_KINDS, VarSource};
use crate::throttle::{DestinationStats, Throttle};
use crate::time::{Millis, Timestamp};
use crate::window::{Entry, ThresholdState, WindowLimits};

/// Snapshot format version written by this build.
pub const SNAPSHOT_FORMAT: u32 = 1;

/// Counters for one rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleStats {
    /// Events the rule looked at.
    pub evaluated: u64,
    /// Events that passed its filter (or a step).
    pub matched: u64,
    /// Firings produced.
    pub fired: u64,
    /// Firings suppressed.
    pub suppressed: u64,
    /// Firings dropped because a more severe rule of the same exclusive group fired.
    pub superseded: u64,
    /// Alerts opened.
    pub opened: u64,
    /// Events too late for the rule's windows.
    pub late_events: u64,
    /// Groups evicted to respect the group cap.
    pub groups_evicted: u64,
    /// Window or step entries evicted (cap or expiry).
    pub entries_evicted: u64,
    /// New groups refused (absence rules at capacity).
    pub groups_refused: u64,
    /// State-store errors.
    pub state_errors: u64,
}

/// Engine counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStats {
    /// Events received.
    pub events: u64,
    /// Events that were not JSON objects.
    pub events_rejected: u64,
    /// Events ignored by dataset.
    pub events_ignored: u64,
    /// Events without a usable timestamp (engine clock used).
    pub timestamps_missing: u64,
    /// Events whose timestamp was too far ahead and was clamped.
    pub timestamps_clamped: u64,
    /// Firings produced.
    pub firings: u64,
    /// Alerts opened.
    pub opened: u64,
    /// Firings merged into open alerts.
    pub updated: u64,
    /// Re-notifications.
    pub renotified: u64,
    /// Alerts closed.
    pub closed: u64,
    /// Firings suppressed.
    pub suppressed: u64,
    /// Firings superseded within an exclusive group.
    pub superseded: u64,
    /// Open alerts closed to respect the open-alert cap.
    pub open_alerts_evicted: u64,
    /// Open alerts closed because a more severe alert of their exclusive group opened for
    /// the same activity.
    #[serde(default)]
    pub superseded_closed: u64,
    /// Notifications dropped by `overflow: drop`, over all destinations.
    #[serde(default)]
    pub notifications_dropped: u64,
    /// Alerts left out of a digest because it was full, over all destinations.
    #[serde(default)]
    pub digest_alerts_omitted: u64,
    /// Rule groups forgotten or refused for room, over all rules.
    #[serde(default)]
    pub groups_dropped: u64,
    /// Reports of retired suppressions forgotten to keep within `max_suppression_reports`.
    #[serde(default)]
    pub suppression_reports_dropped: u64,
    /// Digests released to destinations.
    #[serde(default)]
    pub digests: u64,
    /// Firings merged into an alert whose `Updated` action was held back
    /// (`update_burst`): sent later, on `tick`, or covered by a re-notification or closing.
    #[serde(default)]
    pub updates_coalesced: u64,
    /// Per-rule counters.
    pub rules: BTreeMap<String, RuleStats>,
}

/// How many `Updated` actions one open alert may still send
/// ([`EngineConfig::update_burst`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UpdateGate {
    /// Actions left.
    tokens: u32,
    /// Where the next refill counts from.
    since: Timestamp,
    /// A firing was folded in without an action: it goes out when one is free.
    owed: bool,
}

impl UpdateGate {
    /// Adds what `now` has earned: one action per `every`, up to `burst`.
    fn refill(&mut self, burst: u32, every: Millis, now: Timestamp) {
        let earned = now.since(self.since).0.max(0) / every.0.max(1);
        if earned > 0 {
            self.tokens = self
                .tokens
                .saturating_add(u32::try_from(earned).unwrap_or(u32::MAX));
            self.since = Timestamp(
                self.since
                    .0
                    .saturating_add(earned.saturating_mul(every.0.max(1))),
            );
        }
        if self.tokens >= burst {
            self.tokens = burst;
            self.since = now;
        }
    }
}

/// Per-rule evaluation state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum RuleState {
    Stateless,
    Threshold(ThresholdState),
    Sequence(SequenceState),
    Absence(AbsenceState),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RuleSnapshot {
    id: String,
    version: u32,
    kind: String,
    enabled: bool,
    state: RuleState,
    stats: RuleStats,
}

/// A serialisable picture of the engine's volatile state: windows, sequences, absence
/// clocks, open alerts, suppression accounting, runtime mutes and windows, counters, and
/// the first-seen memory when the [`StateStore`] does not persist on its own
/// ([`StateStore::snapshot_entries`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngineSnapshot {
    /// Format version.
    pub format: u32,
    /// Engine clock when taken.
    pub taken_at: Timestamp,
    /// Pack name and version at the time.
    pub pack: String,
    /// Pack version.
    pub pack_version: u32,
    rules: Vec<RuleSnapshot>,
    open_alerts: LruMap<String, Alert>,
    closed_index: LruMap<String, String>,
    mutes: Vec<MuteSpec>,
    maintenance: Vec<MaintenanceSpec>,
    suppression: Vec<SuppressionReport>,
    stats: EngineStats,
    seq: u64,
    /// Version of the configuration document in force when taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state_store: Option<crate::state::MemoryStateExport>,
    #[serde(default)]
    throttle: Throttle,
    /// Held-back updates, by deduplication key (absent in snapshots of earlier versions).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    update_gates: BTreeMap<String, UpdateGate>,
}

impl EngineSnapshot {
    /// JSON encoding.
    pub fn to_json(&self) -> Result<String, SnapshotError> {
        serde_json::to_string(self).map_err(|e| SnapshotError::Decode(e.to_string()))
    }

    /// Decodes a JSON snapshot.
    pub fn from_json(s: &str) -> Result<Self, SnapshotError> {
        let snap: EngineSnapshot =
            serde_json::from_str(s).map_err(|e| SnapshotError::Decode(e.to_string()))?;
        if snap.format != SNAPSHOT_FORMAT {
            return Err(SnapshotError::Format {
                found: snap.format,
                expected: SNAPSHOT_FORMAT,
            });
        }
        Ok(snap)
    }
}

/// What a restore kept and dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Rules whose state was restored, as `id@version`.
    pub restored_rules: Vec<String>,
    /// Snapshot rules (`id@version`) that no longer match a rule of the same id, version and
    /// kind.
    pub dropped_rules: Vec<String>,
    /// Open alerts restored.
    pub open_alerts: usize,
    /// Mutes or windows from the snapshot that were rejected (expired, invalid).
    pub rejected_suppressions: Vec<String>,
    /// Other problems (state store refused the carried entries).
    pub warnings: Vec<String>,
}

#[derive(Debug, Default)]
struct Vars {
    count: Option<u64>,
    distinct: Option<u64>,
    values: Vec<String>,
    group: Option<String>,
    window: Option<Millis>,
    idle: Option<Millis>,
}

struct Firing<'a> {
    rule: usize,
    doc: Cow<'a, Value>,
    t: Timestamp,
    refs: Vec<EventRef>,
    entities: Entities,
    first: Timestamp,
    last: Timestamp,
    vars: Vars,
    /// Events credited when the firing opens an alert.
    event_count: u64,
    /// Events credited when it updates one.
    new_events: u64,
}

struct RenderVars<'a> {
    rule: &'a Rule,
    vars: &'a Vars,
    entities: &'a Entities,
    alert_count: u64,
}

impl VarSource for RenderVars<'_> {
    fn var(&self, name: &str) -> Option<String> {
        match name {
            "$rule" => Some(self.rule.id.clone()),
            "$rule_version" => Some(self.rule.version.to_string()),
            "$severity" => Some(self.rule.severity.as_str().to_owned()),
            "$count" => Some(self.vars.count.unwrap_or(self.alert_count).to_string()),
            "$distinct" => self.vars.distinct.map(|d| d.to_string()),
            "$values" => (!self.vars.values.is_empty())
                .then(|| join_capped(self.vars.values.iter(), self.vars.values.len())),
            "$group" => self.vars.group.clone(),
            "$window" => self.vars.window.map(|w| w.to_string()),
            "$idle" => self.vars.idle.map(|w| w.to_string()),
            other => {
                let kind = other.strip_prefix("$entities.")?;
                let set = self.entities.get(kind)?;
                (!set.is_empty()).then(|| join_capped(set.iter(), set.len()))
            }
        }
    }
}

fn join_capped<'a>(it: impl Iterator<Item = &'a String>, total: usize) -> String {
    let shown: Vec<&str> = it.take(10).map(String::as_str).collect();
    let mut s = shown.join(", ");
    if total > shown.len() {
        s.push_str(&format!(" (+{} more)", total - shown.len()));
    }
    s
}

/// The alert engine.
pub struct Engine {
    env: Arc<dyn Env>,
    /// Version of the configuration document in force.
    active_version: Option<String>,
    /// A restore brought back alerts of rules that are gone: the next tick closes them.
    orphans: bool,
    pack: RulePack,
    rule_index: BTreeMap<String, usize>,
    config: EngineConfig,
    entity_fields: Vec<(&'static str, Vec<FieldPath>)>,
    time_path: Option<FieldPath>,
    dataset_path: Option<FieldPath>,
    suppressor: Suppressor,
    router: Router,
    states: Vec<RuleState>,
    rule_stats: Vec<RuleStats>,
    store: Box<dyn StateStore>,
    open: LruMap<String, Alert>,
    ids: BTreeMap<String, String>,
    closed_index: LruMap<String, String>,
    /// Open alerts per exclusive activity (`group \u{1f} activity` → dedup keys).
    exclusive_index: BTreeMap<String, BTreeSet<String>>,
    throttle: Throttle,
    update_gates: BTreeMap<String, UpdateGate>,
    stats: EngineStats,
    seq: u64,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("pack", &self.pack.name)
            .field("rules", &self.pack.rules.len())
            .field("open_alerts", &self.open.len())
            .finish()
    }
}

impl Engine {
    /// An engine with the default configuration ([`EngineConfig::default`]).
    pub fn new(rules: RulePack, state: Box<dyn StateStore>, env: Arc<dyn Env>) -> Engine {
        match Engine::build(rules.clone(), state, env.clone(), EngineConfig::default()) {
            Ok(e) => e,
            // The default configuration always compiles (tested). Should that ever regress,
            // run without suppression lists or destinations rather than panic.
            Err(_) => {
                let now = Timestamp::from_system(env.now());
                let mut e = Engine::empty(env);
                e.install_rules(rules, BTreeMap::new(), now);
                e
            }
        }
    }

    /// An engine with an explicit configuration.
    pub fn with_config(
        rules: RulePack,
        state: Box<dyn StateStore>,
        env: Arc<dyn Env>,
        config: EngineConfig,
    ) -> Result<Engine, ConfigError> {
        Engine::build(rules, state, env, config)
    }

    fn empty(env: Arc<dyn Env>) -> Engine {
        Engine {
            env,
            active_version: None,
            orphans: false,
            pack: RulePack::default(),
            rule_index: BTreeMap::new(),
            config: EngineConfig::default(),
            entity_fields: Vec::new(),
            time_path: None,
            dataset_path: None,
            suppressor: Suppressor::default(),
            router: Router::default(),
            states: Vec::new(),
            rule_stats: Vec::new(),
            store: Box::new(crate::state::MemoryStateStore::default()),
            open: LruMap::new(crate::config::Limits::default().max_open_alerts),
            ids: BTreeMap::new(),
            closed_index: LruMap::new(crate::config::Limits::default().max_closed_index),
            exclusive_index: BTreeMap::new(),
            throttle: Throttle::default(),
            update_gates: BTreeMap::new(),
            stats: EngineStats::default(),
            seq: 0,
        }
    }

    fn build(
        rules: RulePack,
        state: Box<dyn StateStore>,
        env: Arc<dyn Env>,
        config: EngineConfig,
    ) -> Result<Engine, ConfigError> {
        let now = Timestamp::from_system(env.now());
        let mut issues: Vec<LoadIssue> = Vec::new();
        let entity_fields = config.entity_fields.compile().unwrap_or_else(|m| {
            issues.push(LoadIssue::new("entity_fields", m));
            Vec::new()
        });
        let time_path = FieldPath::parse(&config.time_field)
            .map_err(|m| issues.push(LoadIssue::new("time_field", m)))
            .ok();
        let mut suppressor = Suppressor::default();
        if let Err(e) = suppressor.set_scope(&config.scope_fields) {
            issues.push(e);
        }
        for (i, l) in config.suppression_lists.iter().enumerate() {
            if let Err(e) = suppressor.add_list(l.clone(), &format!("suppression_lists[{i}]")) {
                issues.push(e);
            }
        }
        for (i, m) in config.mutes.iter().enumerate() {
            if let Err(e) = suppressor.add_mute(
                m.clone(),
                now,
                config.max_mute,
                config.mute_clock_tolerance,
                &format!("mutes[{i}]"),
            ) {
                issues.push(e);
            }
        }
        for (i, m) in config.maintenance.iter().enumerate() {
            if let Err(e) = suppressor.add_maintenance(m.clone(), now, &format!("maintenance[{i}]"))
            {
                issues.push(e);
            }
        }
        let router = Router::new(&config.destinations).unwrap_or_else(|e| {
            issues.push(e);
            Router::default()
        });
        if !issues.is_empty() {
            return Err(ConfigError::Load(LoadError::Invalid(issues)));
        }
        let lim = &config.limits;
        let mut engine = Engine {
            env,
            active_version: None,
            orphans: false,
            rule_index: BTreeMap::new(),
            entity_fields,
            time_path,
            dataset_path: FieldPath::parse("event.dataset").ok(),
            suppressor,
            router,
            states: Vec::new(),
            rule_stats: Vec::new(),
            store: state,
            open: LruMap::new(lim.max_open_alerts),
            ids: BTreeMap::new(),
            closed_index: LruMap::new(lim.max_closed_index),
            exclusive_index: BTreeMap::new(),
            throttle: Throttle::default(),
            update_gates: BTreeMap::new(),
            stats: EngineStats::default(),
            seq: 0,
            pack: RulePack::default(),
            config,
        };
        engine.install_rules(rules, BTreeMap::new(), now);
        Ok(engine)
    }

    fn fresh_state(&self, rule: &Rule, now: Timestamp) -> RuleState {
        let lim = &self.config.limits;
        match &rule.kind {
            RuleKind::Match | RuleKind::FirstSeen(_) => RuleState::Stateless,
            RuleKind::Threshold(_) => {
                RuleState::Threshold(ThresholdState::new(lim.max_groups_per_rule))
            }
            RuleKind::Sequence(_) => {
                RuleState::Sequence(SequenceState::new(lim.max_groups_per_rule))
            }
            RuleKind::Absence(a) => {
                RuleState::Absence(AbsenceState::new(a, lim.max_absence_groups, now))
            }
        }
    }

    /// Installs `rules`, reusing `carry` state keyed by `(id, version, kind)`.
    fn install_rules(
        &mut self,
        rules: RulePack,
        mut carry: BTreeMap<(String, u32, String), (RuleState, RuleStats)>,
        now: Timestamp,
    ) {
        let mut states = Vec::with_capacity(rules.rules.len());
        let mut stats = Vec::with_capacity(rules.rules.len());
        let mut index = BTreeMap::new();
        for (i, r) in rules.rules.iter().enumerate() {
            index.insert(r.id.clone(), i);
            match carry.remove(&(r.id.clone(), r.version, r.kind.name().to_owned())) {
                Some((s, st)) => {
                    states.push(s);
                    stats.push(st);
                }
                None => {
                    states.push(self.fresh_state(r, now));
                    stats.push(RuleStats::default());
                }
            }
        }
        self.pack = rules;
        self.rule_index = index;
        self.states = states;
        self.rule_stats = stats;
    }

    fn now(&self) -> Timestamp {
        Timestamp::from_system(self.env.now())
    }

    fn ctx(&self, t: Timestamp) -> EvalCtx {
        EvalCtx {
            event_time: t,
            max_values: self.config.limits.max_values_per_field,
            max_field_bytes: self.config.limits.max_field_bytes,
        }
    }

    /// The rules in force.
    pub fn rules(&self) -> &RulePack {
        &self.pack
    }

    /// The configuration in force (mutes and windows added at run time are listed by
    /// [`Engine::mutes`] and [`Engine::maintenance_windows`]).
    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Counters, including per-rule counters.
    pub fn stats(&self) -> EngineStats {
        let mut s = self.stats.clone();
        s.rules = self
            .pack
            .rules
            .iter()
            .zip(&self.rule_stats)
            .map(|(r, st)| (r.id.clone(), st.clone()))
            .collect();
        for d in self.throttle.dests.values() {
            s.notifications_dropped = s.notifications_dropped.saturating_add(d.stats.dropped);
            s.digest_alerts_omitted = s.digest_alerts_omitted.saturating_add(d.stats.omitted);
        }
        s
    }

    /// Counters of the state store.
    pub fn state_store_stats(&self) -> crate::state::StateStoreStats {
        self.store.stats()
    }

    /// Number of groups currently held per rule (windows, sequences, absence).
    pub fn group_counts(&self) -> BTreeMap<String, usize> {
        self.pack
            .rules
            .iter()
            .zip(&self.states)
            .map(|(r, s)| {
                let n = match s {
                    RuleState::Stateless => 0,
                    RuleState::Threshold(t) => t.groups.len(),
                    RuleState::Sequence(q) => q.groups.len(),
                    RuleState::Absence(a) => a.groups.len(),
                };
                (r.id.clone(), n)
            })
            .collect()
    }

    /// Open alerts, in deduplication-key order.
    pub fn open_alerts(&self) -> Vec<&Alert> {
        self.open.iter().map(|(_, a)| a).collect()
    }

    /// An open alert by identifier.
    pub fn alert(&self, id: &str) -> Option<&Alert> {
        self.ids.get(id).and_then(|k| self.open.peek(k))
    }

    /// Every suppression report (active and retired).
    pub fn suppression_reports(&self) -> Vec<&SuppressionReport> {
        self.suppressor.reports.values().collect()
    }

    /// What one suppression hid: `kind` is `own_tooling`, `known_scanner`, `maintenance` or
    /// `mute`.
    pub fn suppression_report(&self, kind: &str, id: &str) -> Option<&SuppressionReport> {
        self.suppressor
            .reports
            .get(&(kind.to_owned(), id.to_owned()))
    }

    /// Mutes in force.
    pub fn mutes(&self) -> Vec<MuteSpec> {
        self.suppressor.mutes()
    }

    /// Maintenance windows in force.
    pub fn maintenance_windows(&self) -> Vec<MaintenanceSpec> {
        self.suppressor.maintenance()
    }

    /// Adds a mute. Reason and expiry are mandatory; the expiry must be in the future and no
    /// further than `max_mute`.
    pub fn add_mute(&mut self, mute: MuteSpec) -> Result<(), ConfigError> {
        let now = self.now();
        let (max, tolerance) = (self.config.max_mute, self.config.mute_clock_tolerance);
        self.suppressor
            .add_mute(mute, now, max, tolerance, "mute")
            .map_err(|e| ConfigError::Rejected(e.to_string()))?;
        self.trim_reports();
        Ok(())
    }

    /// Keeps the suppression reports within their cap.
    fn trim_reports(&mut self) {
        let forgotten = self
            .suppressor
            .trim(self.config.limits.max_suppression_reports);
        self.stats.suppression_reports_dropped = self
            .stats
            .suppression_reports_dropped
            .saturating_add(forgotten);
    }

    /// Ends a mute early (its report stays queryable).
    pub fn remove_mute(&mut self, id: &str) -> bool {
        self.suppressor.remove_mute(id)
    }

    /// Adds a maintenance window.
    pub fn add_maintenance(&mut self, window: MaintenanceSpec) -> Result<(), ConfigError> {
        let now = self.now();
        self.suppressor
            .add_maintenance(window, now, "maintenance")
            .map_err(|e| ConfigError::Rejected(e.to_string()))
    }

    /// Ends a maintenance window early.
    pub fn remove_maintenance(&mut self, id: &str) -> bool {
        self.suppressor.remove_maintenance(id)
    }

    /// Enables or disables a rule at run time. Returns false for an unknown rule.
    pub fn set_rule_enabled(&mut self, id: &str, enabled: bool) -> bool {
        self.pack.set_enabled(id, enabled)
    }

    /// Destinations for `alert` at a lifecycle moment (routing only: rate limits and
    /// digests are not applied).
    pub fn route(&self, alert: &Alert, reason: NotifyReason) -> Vec<RoutedAlert> {
        self.router.route(alert, reason, &self.ctx(Timestamp(0)))
    }

    /// Whether an `Updated` action of the alert under `key` may go out now. If it may, one is
    /// taken from its allowance; if not, the update is owed ([`Self::send_owed_updates`]).
    fn take_update(&mut self, key: &str, now: Timestamp) -> bool {
        let (burst, every) = (self.config.update_burst, self.config.update_interval);
        if burst == 0 || every.0 <= 0 {
            return true;
        }
        if !self.update_gates.contains_key(key) {
            self.update_gates.insert(
                key.to_owned(),
                UpdateGate {
                    tokens: burst,
                    since: now,
                    owed: false,
                },
            );
        }
        let Some(gate) = self.update_gates.get_mut(key) else {
            return true;
        };
        gate.refill(burst, every, now);
        let allowed = gate.tokens > 0;
        if allowed {
            gate.tokens -= 1;
        }
        gate.owed = !allowed;
        allowed
    }

    /// The updates held back that may go out now, one per alert, with the alert as it is.
    fn send_owed_updates(&mut self, now: Timestamp) -> Vec<AlertAction> {
        let owed: Vec<String> = self
            .update_gates
            .iter()
            .filter(|(_, g)| g.owed)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::new();
        for key in owed {
            if !self.take_update(&key, now) {
                continue;
            }
            let Some(alert) = self.open.peek(&key).cloned() else {
                self.update_gates.remove(&key);
                continue;
            };
            let routes = self.deliver(&alert, NotifyReason::Updated, now);
            if self.config.emit_silent_updates || !routes.is_empty() {
                out.push(AlertAction::Updated {
                    alert,
                    renotified: false,
                    routes,
                });
            }
        }
        out
    }

    /// Routes, then applies each destination's digest schedule and rate limit.
    fn deliver(&mut self, alert: &Alert, reason: NotifyReason, now: Timestamp) -> Vec<RoutedAlert> {
        if alert.silenced {
            return Vec::new();
        }
        let routes = self.router.route(alert, reason, &self.ctx(Timestamp(0)));
        if routes.is_empty() {
            return routes;
        }
        let router = &self.router;
        self.throttle.admit(routes, |n| router.spec(n), now)
    }

    /// Delivery counters per destination that has a rate limit or a digest schedule.
    pub fn destination_stats(&self) -> BTreeMap<String, DestinationStats> {
        self.throttle
            .dests
            .iter()
            .map(|(n, s)| (n.clone(), s.stats.clone()))
            .collect()
    }

    /// Notifications currently held for a digest, per destination.
    pub fn held_notifications(&self) -> BTreeMap<String, u64> {
        self.throttle.held()
    }

    /// Releases every held digest now (operator action, shutdown).
    pub fn flush_digests(&mut self) -> Vec<AlertAction> {
        let now = self.now();
        let out: Vec<AlertAction> = self
            .throttle
            .flush_all(now)
            .into_iter()
            .map(|digest| AlertAction::Digest { digest })
            .collect();
        self.stats.digests = self.stats.digests.saturating_add(out.len() as u64);
        out
    }

    /// Namespaces used by the first-seen rules of the pack.
    pub fn state_namespaces(&self) -> Vec<String> {
        self.pack
            .rules
            .iter()
            .filter(|r| matches!(r.kind, RuleKind::FirstSeen(_)))
            .map(|r| format!("first_seen/{}", r.id))
            .collect()
    }

    /// Exports the first-seen memory of every first-seen rule (at most `max_entries`
    /// values). Works for any store that can enumerate its keys ([`StateStore::scan`]).
    pub fn export_state(&mut self, max_entries: usize) -> Result<StateExport, crate::StateError> {
        let ns = self.state_namespaces();
        export_store(self.store.as_mut(), &ns, 1_000, max_entries)
    }

    /// Imports first-seen memory into the store (any store).
    pub fn import_state(
        &mut self,
        export: &StateExport,
        mode: ImportMode,
    ) -> Result<ImportReport, crate::StateError> {
        import_store(self.store.as_mut(), export, mode)
    }

    /// Loads known first-seen entries into the store without treating them as new writes
    /// (warm start of a cached store from its database).
    pub fn warm_state(
        &mut self,
        namespace: &str,
        entries: Vec<(String, String)>,
    ) -> Result<u64, crate::StateError> {
        self.store.warm(namespace, entries)
    }

    /// Takes up to `max` state writes not yet persisted, for the caller to persist
    /// asynchronously ([`StateStore::take_writes`]).
    pub fn take_state_writes(&mut self, max: usize) -> Vec<StateWrite> {
        self.store.take_writes(max)
    }

    /// Puts back state writes that could not be persisted.
    pub fn requeue_state_writes(&mut self, writes: Vec<StateWrite>) {
        self.store.requeue_writes(writes);
    }

    /// Persists pending state writes through the store's own backend.
    pub fn flush_state(&mut self) -> Result<u64, crate::StateError> {
        self.store.flush()
    }

    /// State writes waiting to be persisted.
    pub fn pending_state_writes(&self) -> usize {
        self.store.pending_writes()
    }

    /// Replaces the rule pack. State is kept for rules whose id, version and kind are
    /// unchanged; open alerts of rules that disappeared are closed.
    pub fn replace_rules(&mut self, pack: RulePack) -> Vec<AlertAction> {
        let now = self.now();
        let mut carry = BTreeMap::new();
        let old_states = std::mem::take(&mut self.states);
        let old_stats = std::mem::take(&mut self.rule_stats);
        for ((r, s), st) in self.pack.rules.iter().zip(old_states).zip(old_stats) {
            carry.insert((r.id.clone(), r.version, r.kind.name().to_owned()), (s, st));
        }
        self.install_rules(pack, carry, now);
        self.close_orphans(now)
    }

    /// Closes the open alerts of rules that are not in the pack.
    fn close_orphans(&mut self, now: Timestamp) -> Vec<AlertAction> {
        self.orphans = false;
        let gone: Vec<String> = self
            .open
            .iter()
            .filter(|(_, a)| !self.rule_index.contains_key(&a.rule_id))
            .map(|(k, _)| k.clone())
            .collect();
        gone.into_iter()
            .filter_map(|k| self.close_key(&k, CloseReason::RuleRemoved, now))
            .collect()
    }

    /// Closes an open alert by identifier (operator action).
    pub fn close_alert(&mut self, id: &str) -> Option<AlertAction> {
        let now = self.now();
        let key = self.ids.get(id)?.clone();
        self.close_key(&key, CloseReason::Manual, now)
    }

    fn close_key(&mut self, key: &str, reason: CloseReason, now: Timestamp) -> Option<AlertAction> {
        self.close_key_with(key, reason, None, now)
    }

    fn close_key_with(
        &mut self,
        key: &str,
        reason: CloseReason,
        superseded_by: Option<String>,
        now: Timestamp,
    ) -> Option<AlertAction> {
        let mut alert = self.open.remove(&key.to_owned())?;
        self.ids.remove(&alert.id);
        self.index_remove(&alert);
        self.update_gates.remove(key);
        alert.status = AlertStatus::Closed;
        alert.closed_at = Some(now);
        alert.close_reason = Some(reason);
        alert.superseded_by = superseded_by;
        self.closed_index.insert(key.to_owned(), alert.id.clone());
        self.stats.closed += 1;
        closing(&mut alert);
        let routes = self.deliver(&alert, NotifyReason::Closed, now);
        Some(AlertAction::Closed { alert, routes })
    }

    fn activity_slot(alert: &Alert) -> Option<String> {
        match (&alert.exclusive_group, &alert.activity) {
            (Some(g), Some(a)) => Some(format!("{g}\u{1f}{a}")),
            _ => None,
        }
    }

    fn index_add(&mut self, alert: &Alert) {
        if let Some(slot) = Self::activity_slot(alert) {
            self.exclusive_index
                .entry(slot)
                .or_default()
                .insert(alert.dedup_key.clone());
        }
    }

    fn index_remove(&mut self, alert: &Alert) {
        if let Some(slot) = Self::activity_slot(alert)
            && let Some(set) = self.exclusive_index.get_mut(&slot)
        {
            set.remove(&alert.dedup_key);
            if set.is_empty() {
                self.exclusive_index.remove(&slot);
            }
        }
    }

    fn rebuild_index(&mut self) {
        self.exclusive_index.clear();
        let alerts: Vec<Alert> = self.open.iter().map(|(_, a)| a.clone()).collect();
        for a in &alerts {
            self.index_add(a);
        }
    }

    /// Activity key of a firing within its rule's exclusive group.
    fn activity_of(&self, rule: &Rule, f: &Firing<'_>, parts: &[String]) -> Option<String> {
        rule.exclusive.as_ref()?;
        let lim = &self.config.limits;
        let values: Vec<String> = if rule.exclusive_by.is_empty() {
            parts.to_vec()
        } else {
            rule.exclusive_by
                .iter()
                .map(|k| k.render(&f.doc, 16, lim.max_key_part_bytes))
                .collect()
        };
        let mut h = Sha256::new();
        for p in &values {
            h.update(p.as_bytes());
            h.update([0x1f]);
        }
        Some(hex::encode(&h.finalize()[..12]))
    }

    // -----------------------------------------------------------------------------------------
    // Processing
    // -----------------------------------------------------------------------------------------

    /// Evaluates one event (an ECS document with an `rshoney` block) at the engine clock.
    pub fn process(&mut self, event: &Value) -> Vec<AlertAction> {
        let now = self.now();
        self.process_at(event, now)
    }

    fn event_time(&mut self, event: &Value, now: Timestamp) -> Timestamp {
        let parsed = self
            .time_path
            .as_ref()
            .and_then(|p| p.first(event))
            .and_then(Value::as_str)
            .and_then(Timestamp::parse_rfc3339);
        match parsed {
            None => {
                self.stats.timestamps_missing += 1;
                now
            }
            Some(t) if t > now.plus(self.config.max_future_skew) => {
                self.stats.timestamps_clamped += 1;
                now
            }
            Some(t) => t,
        }
    }

    fn process_at(&mut self, event: &Value, now: Timestamp) -> Vec<AlertAction> {
        self.stats.events += 1;
        if !event.is_object() {
            self.stats.events_rejected += 1;
            return Vec::new();
        }
        if let Some(ds) = self
            .dataset_path
            .as_ref()
            .and_then(|p| p.first(event))
            .and_then(Value::as_str)
            && self.config.ignore_datasets.iter().any(|d| d == ds)
        {
            self.stats.events_ignored += 1;
            return Vec::new();
        }
        let t = self.event_time(event, now);
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let ctx = self.ctx(t);
        let lim = self.config.limits.clone();
        let lateness = self.config.allowed_lateness;
        let mut evref: Option<EventRef> = None;
        let mut ents: Option<Entities> = None;
        let mut firings: Vec<Firing<'_>> = Vec::new();

        for i in 0..self.pack.rules.len() {
            let (Some(rule), Some(state), Some(rs)) = (
                self.pack.rules.get(i),
                self.states.get_mut(i),
                self.rule_stats.get_mut(i),
            ) else {
                continue;
            };
            if !rule.enabled {
                continue;
            }
            rs.evaluated += 1;
            let ef = &self.entity_fields;
            let get_ref =
                |c: &mut Option<EventRef>| c.get_or_insert_with(|| EventRef::of(event, t)).clone();
            let get_ents = |c: &mut Option<Entities>| {
                c.get_or_insert_with(|| extract_entities(event, ef, lim.max_entities_per_kind))
                    .clone()
            };
            let render_parts = |by: &[crate::path::KeyExpr]| -> Vec<String> {
                by.iter()
                    .map(|k| k.render(event, 16, lim.max_key_part_bytes))
                    .collect()
            };
            match &rule.kind {
                RuleKind::Match => {
                    if rule.filter_matches(event, &ctx) {
                        rs.matched += 1;
                        firings.push(Firing {
                            rule: i,
                            doc: Cow::Borrowed(event),
                            t,
                            refs: vec![get_ref(&mut evref)],
                            entities: get_ents(&mut ents),
                            first: t,
                            last: t,
                            vars: Vars::default(),
                            event_count: 1,
                            new_events: 1,
                        });
                    }
                }
                RuleKind::Threshold(spec) => {
                    if !rule.filter_matches(event, &ctx) {
                        continue;
                    }
                    rs.matched += 1;
                    let RuleState::Threshold(st) = state else {
                        continue;
                    };
                    let parts = render_parts(&spec.by);
                    let distinct = spec.distinct.as_ref().and_then(|p| {
                        p.first(event)
                            .and_then(scalar_string)
                            .map(|v| cap_key_part(&v, lim.max_key_part_bytes))
                    });
                    let entry = Entry {
                        t: t.0,
                        seq,
                        distinct,
                        ev: get_ref(&mut evref),
                    };
                    let wl = WindowLimits {
                        max_entries: lim.max_entries_per_group,
                        max_evidence: lim.max_evidence,
                        lateness,
                    };
                    let obs = st.observe(spec, parts.join("\u{1f}"), entry, now, wl);
                    rs.late_events += u64::from(obs.late);
                    rs.groups_evicted += u64::from(obs.group_evicted);
                    self.stats.groups_dropped += u64::from(obs.group_evicted);
                    rs.entries_evicted += obs.entries_evicted;
                    if let Some(hit) = obs.hit {
                        firings.push(Firing {
                            rule: i,
                            doc: Cow::Borrowed(event),
                            t,
                            refs: hit.refs,
                            entities: get_ents(&mut ents),
                            first: Timestamp(hit.first_t),
                            last: Timestamp(hit.last_t),
                            vars: Vars {
                                count: Some(hit.count),
                                distinct: hit.distinct,
                                values: hit.values,
                                group: Some(parts.join(" / ")),
                                window: Some(spec.window),
                                idle: None,
                            },
                            event_count: hit.count,
                            new_events: 1,
                        });
                    }
                }
                RuleKind::Sequence(spec) => {
                    if !rule.filter_matches(event, &ctx) {
                        continue;
                    }
                    let matched: Vec<usize> = spec
                        .steps
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| s.when.eval(event, &ctx))
                        .map(|(k, _)| k)
                        .collect();
                    if matched.is_empty() {
                        continue;
                    }
                    rs.matched += 1;
                    let RuleState::Sequence(st) = state else {
                        continue;
                    };
                    let parts = render_parts(&spec.by);
                    let se = StepEvent {
                        t: t.0,
                        seq,
                        ev: get_ref(&mut evref),
                        entities: get_ents(&mut ents),
                    };
                    let obs = st.observe(
                        spec,
                        parts.join("\u{1f}"),
                        &matched,
                        se,
                        now,
                        lateness,
                        lim.max_events_per_step,
                    );
                    rs.late_events += u64::from(obs.late);
                    rs.groups_evicted += u64::from(obs.group_evicted);
                    self.stats.groups_dropped += u64::from(obs.group_evicted);
                    rs.entries_evicted += obs.entries_evicted;
                    if let Some(chain) = obs.chain {
                        let mut entities = Entities::default();
                        for c in &chain {
                            entities.merge(&c.entities, lim.max_entities_per_kind);
                        }
                        let first = chain.iter().map(|c| c.t).min().unwrap_or(t.0);
                        let last = chain.iter().map(|c| c.t).max().unwrap_or(t.0);
                        let mut refs: Vec<EventRef> = chain.iter().map(|c| c.ev.clone()).collect();
                        refs.sort_by_key(|r| r.timestamp);
                        let n = chain.len() as u64;
                        firings.push(Firing {
                            rule: i,
                            doc: Cow::Borrowed(event),
                            t,
                            refs,
                            entities,
                            first: Timestamp(first),
                            last: Timestamp(last),
                            vars: Vars {
                                count: Some(n),
                                group: Some(parts.join(" / ")),
                                window: Some(spec.within),
                                ..Vars::default()
                            },
                            event_count: n,
                            new_events: n,
                        });
                    }
                }
                RuleKind::Absence(spec) => {
                    if !rule.filter_matches(event, &ctx) {
                        continue;
                    }
                    rs.matched += 1;
                    if let RuleState::Absence(st) = state
                        && !st.observe(render_parts(&spec.by), now)
                    {
                        rs.groups_refused += 1;
                        self.stats.groups_dropped += 1;
                    }
                }
                RuleKind::FirstSeen(spec) => {
                    if !rule.filter_matches(event, &ctx) {
                        continue;
                    }
                    let mut values: Vec<String> = Vec::new();
                    for v in spec.value.resolve(event, 64) {
                        if let Some(s) = scalar_string(v) {
                            let s = cap_key_part(&s, lim.max_key_part_bytes);
                            if !s.is_empty() && !values.contains(&s) {
                                values.push(s);
                            }
                        }
                    }
                    if values.is_empty() {
                        continue;
                    }
                    rs.matched += 1;
                    let parts = render_parts(&spec.by);
                    let group = parts.join("\u{1f}");
                    let ns = format!("first_seen/{}", rule.id);
                    let mut fired_values = Vec::new();
                    match spec.mode {
                        FirstSeenMode::New => {
                            for v in &values {
                                match self.store.insert_if_absent(
                                    &ns,
                                    &format!("{group}\u{1f}{v}"),
                                    &t.to_rfc3339(),
                                ) {
                                    Ok(true) => fired_values.push(v.clone()),
                                    Ok(false) => {}
                                    Err(e) => {
                                        rs.state_errors += 1;
                                        tracing::warn!(rule = %rule.id, error = %e, "first-seen store error");
                                    }
                                }
                            }
                        }
                        FirstSeenMode::Change => {
                            let joined = values.join(",");
                            match self.store.put(&ns, &group, &joined) {
                                Ok(Some(prev)) if prev != joined => {
                                    fired_values.push(format!("{prev} → {joined}"))
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    rs.state_errors += 1;
                                    tracing::warn!(rule = %rule.id, error = %e, "first-seen store error");
                                }
                            }
                        }
                    }
                    if !fired_values.is_empty() {
                        firings.push(Firing {
                            rule: i,
                            doc: Cow::Borrowed(event),
                            t,
                            refs: vec![get_ref(&mut evref)],
                            entities: get_ents(&mut ents),
                            first: t,
                            last: t,
                            vars: Vars {
                                values: fired_values,
                                group: (!spec.by.is_empty()).then(|| parts.join(" / ")),
                                ..Vars::default()
                            },
                            event_count: 1,
                            new_events: 1,
                        });
                    }
                }
            }
        }
        self.dispatch(firings, now)
    }

    /// Advances the engine clock: absence rules, window expiry, re-notifications due,
    /// auto-close, mute and maintenance expiry.
    pub fn tick(&mut self, now: SystemTime) -> Vec<AlertAction> {
        let now = Timestamp::from_system(now);
        let mut actions = if self.orphans {
            self.close_orphans(now)
        } else {
            Vec::new()
        };
        actions.extend(self.tick_at(now));
        actions
    }

    fn tick_at(&mut self, now: Timestamp) -> Vec<AlertAction> {
        self.suppressor.expire(now);
        let lateness = self.config.allowed_lateness;
        let cap = self.config.limits.max_entities_per_kind;
        let mut firings: Vec<Firing<'static>> = Vec::new();
        for i in 0..self.pack.rules.len() {
            let (Some(rule), Some(state), Some(rs)) = (
                self.pack.rules.get(i),
                self.states.get_mut(i),
                self.rule_stats.get_mut(i),
            ) else {
                continue;
            };
            match (&rule.kind, state) {
                (RuleKind::Absence(spec), RuleState::Absence(st)) if rule.enabled => {
                    for s in st.tick(spec.after, now) {
                        let doc = synthetic_doc(&spec.by, &s.parts);
                        let entities = extract_entities(&doc, &self.entity_fields, cap);
                        firings.push(Firing {
                            rule: i,
                            doc: Cow::Owned(doc),
                            t: now,
                            refs: Vec::new(),
                            entities,
                            first: s.last_seen,
                            last: now,
                            vars: Vars {
                                group: Some(s.parts.join(" / ")),
                                idle: Some(s.idle),
                                window: Some(spec.after),
                                ..Vars::default()
                            },
                            event_count: 0,
                            new_events: 0,
                        });
                    }
                }
                (RuleKind::Threshold(spec), RuleState::Threshold(st)) => {
                    rs.entries_evicted += st.expire(spec, now, lateness);
                }
                (RuleKind::Sequence(spec), RuleState::Sequence(st)) => {
                    rs.entries_evicted += st.expire(spec, now, lateness);
                }
                _ => {}
            }
        }
        let mut actions = self.dispatch(firings, now);

        let keys: Vec<String> = self.open.iter().map(|(k, _)| k.clone()).collect();
        for key in keys {
            let Some(alert) = self.open.peek(&key) else {
                continue;
            };
            let rule = self
                .rule_index
                .get(&alert.rule_id)
                .and_then(|i| self.pack.rules.get(*i));
            let auto_close = match rule.and_then(|r| r.auto_close) {
                Some(v) => v,
                None => self.config.auto_close.duration(),
            };
            if auto_close.is_some_and(|d| now.since(alert.updated_at) >= d) {
                if let Some(a) = self.close_key(&key, CloseReason::Quiet, now) {
                    actions.push(a);
                }
                continue;
            }
            // A silent mute covering the latest firing hides that one, not those before it.
            if alert.pending_firings == 0 || (alert.silenced && !alert.notify_pending) {
                continue;
            }
            let intervals = rule
                .and_then(|r| r.renotify.as_deref())
                .unwrap_or(&self.config.renotify);
            let due = renotify_due(intervals, alert.notifications)
                .is_some_and(|d| now.since(alert.last_notified_at) >= d);
            if !due {
                continue;
            }
            let Some(alert) = self.open.peek_mut(&key) else {
                continue;
            };
            alert.notifications = alert.notifications.saturating_add(1);
            alert.last_notified_at = now;
            alert.pending_firings = 0;
            alert.notify_pending = false;
            alert.silenced = false;
            let alert = alert.clone();
            if let Some(gate) = self.update_gates.get_mut(&key) {
                gate.owed = false;
            }
            self.stats.renotified += 1;
            let routes = self.deliver(&alert, NotifyReason::Renotified, now);
            actions.push(AlertAction::Updated {
                alert,
                renotified: true,
                routes,
            });
        }
        actions.extend(self.send_owed_updates(now));
        let router = &self.router;
        let digests = self.throttle.flush_due(|n| router.spec(n), now);
        self.stats.digests = self.stats.digests.saturating_add(digests.len() as u64);
        actions.extend(
            digests
                .into_iter()
                .map(|digest| AlertAction::Digest { digest }),
        );
        actions
    }

    fn dedup_key(&self, rule: &Rule, f: &Firing<'_>) -> (String, Vec<String>) {
        let lim = &self.config.limits;
        let mut parts: Vec<String> = rule
            .dedup_by
            .iter()
            .map(|k| k.render(&f.doc, 16, lim.max_key_part_bytes))
            .collect();
        if let RuleKind::FirstSeen(spec) = &rule.kind
            && !rule.dedup_explicit
            && spec.mode == FirstSeenMode::New
        {
            parts.push(cap_key_part(
                &f.vars.values.join(","),
                lim.max_key_part_bytes,
            ));
        }
        let mut h = Sha256::new();
        for p in &parts {
            h.update(p.as_bytes());
            h.update([0x1f]);
        }
        let digest = h.finalize();
        (format!("{}/{}", rule.id, hex::encode(&digest[..12])), parts)
    }

    fn dispatch(&mut self, firings: Vec<Firing<'_>>, now: Timestamp) -> Vec<AlertAction> {
        let mut actions = Vec::new();
        let mut survivors: Vec<(Firing<'_>, String, Vec<String>, bool)> = Vec::new();
        let lim = self.config.limits.clone();
        for f in firings {
            let Some(rule) = self.pack.rules.get(f.rule) else {
                continue;
            };
            self.stats.firings += 1;
            if let Some(rs) = self.rule_stats.get_mut(f.rule) {
                rs.fired += 1;
            }
            let (key, parts) = self.dedup_key(rule, &f);
            let ctx = self.ctx(f.t);
            let by = self
                .suppressor
                .matches(&rule.id, rule.severity, &f.doc, &ctx, now);
            if by.is_empty() {
                let silenced = self
                    .suppressor
                    .silences(&rule.id, rule.severity, &f.doc, &ctx, now);
                survivors.push((f, key, parts, silenced));
                continue;
            }
            let vars = RenderVars {
                rule,
                vars: &f.vars,
                entities: &f.entities,
                alert_count: 1,
            };
            let firing = SuppressedFiring {
                rule_id: rule.id.clone(),
                rule_version: rule.version,
                severity: rule.severity,
                title: rule.title.render(&f.doc, &vars, lim.max_title_bytes),
                dedup_key: key,
                at: now,
                evidence: f.refs.iter().take(lim.max_evidence).cloned().collect(),
                entities: f.entities.clone(),
                by,
            };
            let forgotten = self.suppressor.record(
                &firing,
                lim.max_suppressed_samples,
                lim.max_suppression_reports,
            );
            self.stats.suppression_reports_dropped += forgotten;
            self.stats.suppressed += 1;
            if let Some(rs) = self.rule_stats.get_mut(f.rule) {
                rs.suppressed += 1;
            }
            actions.push(AlertAction::Suppressed { firing });
        }
        // The most severe of each group, of all firings and of those that will be told: a
        // silently muted one takes nothing from one that is told, so that a mute hides only
        // what it matches.
        let mut best: BTreeMap<String, crate::alert::Severity> = BTreeMap::new();
        let mut best_told: BTreeMap<String, crate::alert::Severity> = BTreeMap::new();
        for (f, _, _, silenced) in &survivors {
            if let Some(rule) = self.pack.rules.get(f.rule)
                && let Some(x) = &rule.exclusive
            {
                let e = best.entry(x.clone()).or_insert(rule.severity);
                *e = (*e).max(rule.severity);
                if !silenced {
                    let e = best_told.entry(x.clone()).or_insert(rule.severity);
                    *e = (*e).max(rule.severity);
                }
            }
        }
        // The alerts this event fires, and whether mutes cover all of each one's firings: an
        // alert of a group is judged as this event leaves it, whatever the order of the rules.
        let mut fired: BTreeMap<String, bool> = BTreeMap::new();
        for (_, key, _, silenced) in &survivors {
            *fired.entry(key.clone()).or_insert(true) &= *silenced;
        }
        for (f, key, parts, silenced) in survivors {
            let Some(rule) = self.pack.rules.get(f.rule) else {
                continue;
            };
            let severity = rule.severity;
            let mut superseded = rule
                .exclusive
                .as_ref()
                .and_then(|x| if silenced { &best } else { &best_told }.get(x))
                .is_some_and(|b| severity < *b);
            let activity = self.activity_of(rule, &f, &parts);
            let slot = match (&rule.exclusive, &activity) {
                (Some(g), Some(a)) if self.config.exclusive_across_events => {
                    Some(format!("{g}\u{1f}{a}"))
                }
                _ => None,
            };
            // Across events: a more severe open alert of the group for the same activity
            // supersedes this firing; less severe ones are closed once this one is in.
            let mut lower: Vec<String> = Vec::new();
            if let Some(slot) = &slot
                && let Some(keys) = self.exclusive_index.get(slot)
            {
                for k in keys {
                    if *k == key {
                        continue;
                    }
                    if let Some(a) = self.open.peek(k) {
                        let muted = fired.get(k).copied().unwrap_or(a.silenced);
                        if a.severity > severity && (silenced || self.still_heard(a, muted, now)) {
                            superseded = true;
                        } else if a.severity < severity && (!silenced || muted) {
                            lower.push(k.clone());
                        }
                    }
                }
            }
            if superseded {
                self.stats.superseded += 1;
                if let Some(rs) = self.rule_stats.get_mut(f.rule) {
                    rs.superseded += 1;
                }
                continue;
            }
            let out = self.upsert(f, key.clone(), parts, activity, silenced, now);
            actions.extend(out);
            if !lower.is_empty() {
                let by = self.open.peek(&key).map(|a| a.id.clone());
                for k in lower {
                    if let Some(a) =
                        self.close_key_with(&k, CloseReason::Superseded, by.clone(), now)
                    {
                        self.stats.superseded_closed += 1;
                        actions.push(a);
                    }
                }
            }
        }
        actions
    }

    /// Whether `alert` still speaks for its activity to those who are told: its latest
    /// firing is one no silent mute covers (`muted` is false), or such a firing is recent,
    /// within the interval after which the alert is notified again (always, for one that
    /// never is). With a mute on some sources only, the latest firing alone would change the
    /// answer at each event.
    fn still_heard(&self, alert: &Alert, muted: bool, now: Timestamp) -> bool {
        if !muted {
            return true;
        }
        let Some(heard) = alert.unmuted_at else {
            return false;
        };
        let intervals = self
            .rule_index
            .get(&alert.rule_id)
            .and_then(|i| self.pack.rules.get(*i))
            .and_then(|r| r.renotify.as_deref())
            .unwrap_or(&self.config.renotify);
        renotify_due(intervals, alert.notifications).is_none_or(|d| now.since(heard) < d)
    }

    fn new_id(&self) -> String {
        let mut b = [0u8; 16];
        self.env.fill_random(&mut b);
        format!("alr_{}", base32(&b))
    }

    fn upsert(
        &mut self,
        f: Firing<'_>,
        key: String,
        parts: Vec<String>,
        activity: Option<String>,
        silenced: bool,
        now: Timestamp,
    ) -> Vec<AlertAction> {
        let mut out = Vec::new();
        let Some(rule) = self.pack.rules.get(f.rule) else {
            return out;
        };
        let lim = self.config.limits.clone();
        if let Some(alert) = self.open.get_mut(&key) {
            alert.count = alert.count.saturating_add(1);
            alert.event_count = alert.event_count.saturating_add(f.new_events);
            alert.first_seen = alert.first_seen.min(f.first);
            alert.last_seen = alert.last_seen.max(f.last);
            merge_evidence(&mut alert.evidence, &f.refs, lim.max_evidence);
            alert.entities.merge(&f.entities, lim.max_entities_per_kind);
            alert.rule_version = rule.version;
            alert.severity = rule.severity;
            alert.silenced = silenced;
            alert.updated_at = now;
            alert.pending_firings = alert.pending_firings.saturating_add(1);
            alert.notify_pending |= !silenced;
            if !silenced {
                alert.unmuted_at = Some(now);
            }
            let vars = RenderVars {
                rule,
                vars: &f.vars,
                entities: &alert.entities,
                alert_count: alert.count,
            };
            alert.summary = rule.summary.render(&f.doc, &vars, lim.max_summary_bytes);
            let intervals = rule.renotify.as_deref().unwrap_or(&self.config.renotify);
            // A silenced firing notifies nobody and counts for nothing in the schedule. The
            // first one no mute covers is the alert's first notification when there was
            // none, whatever the schedule says.
            let first = alert.notifications == 0;
            let due = !silenced
                && (first
                    || renotify_due(intervals, alert.notifications)
                        .is_some_and(|d| now.since(alert.last_notified_at) >= d));
            if due {
                alert.notifications = alert.notifications.saturating_add(1);
                alert.last_notified_at = now;
                alert.pending_firings = 0;
                alert.notify_pending = false;
            }
            let rank = alert.severity as u8;
            self.open.set_rank(&key, rank);
            self.stats.updated += 1;
            if due {
                // It carries the alert as it is: nothing is owed any more.
                if let Some(gate) = self.update_gates.get_mut(&key) {
                    gate.owed = false;
                }
            } else if !self.take_update(&key, now) {
                self.stats.updates_coalesced += 1;
                return out;
            }
            let Some(alert) = self.open.peek(&key).cloned() else {
                return out;
            };
            if due {
                self.stats.renotified += 1;
                let reason = if first {
                    NotifyReason::Opened
                } else {
                    NotifyReason::Renotified
                };
                let routes = self.deliver(&alert, reason, now);
                out.push(AlertAction::Updated {
                    alert,
                    renotified: true,
                    routes,
                });
            } else {
                let routes = self.deliver(&alert, NotifyReason::Updated, now);
                if self.config.emit_silent_updates || !routes.is_empty() {
                    out.push(AlertAction::Updated {
                        alert,
                        renotified: false,
                        routes,
                    });
                }
            }
            return out;
        }

        let vars = RenderVars {
            rule,
            vars: &f.vars,
            entities: &f.entities,
            alert_count: 1,
        };
        let mut evidence = Vec::new();
        merge_evidence(&mut evidence, &f.refs, lim.max_evidence);
        let alert = Alert {
            id: self.new_id(),
            rule_id: rule.id.clone(),
            rule_version: rule.version,
            rule_kind: rule.kind.name().to_owned(),
            severity: rule.severity,
            title: rule.title.render(&f.doc, &vars, lim.max_title_bytes),
            summary: rule.summary.render(&f.doc, &vars, lim.max_summary_bytes),
            tags: rule.tags.clone(),
            entities: f.entities.clone(),
            evidence,
            event_count: f.event_count,
            first_seen: f.first,
            last_seen: f.last,
            count: 1,
            dedup_key: key.clone(),
            dedup_values: parts,
            status: AlertStatus::Open,
            silenced,
            opened_at: now,
            updated_at: now,
            closed_at: None,
            close_reason: None,
            notifications: u32::from(!silenced),
            last_notified_at: now,
            pending_firings: 0,
            notify_pending: false,
            unmuted_at: (!silenced).then_some(now),
            previous_alert: self.closed_index.peek(&key).cloned(),
            exclusive_group: activity.as_ref().and(rule.exclusive.clone()),
            activity,
            superseded_by: None,
        };
        if let Some(rs) = self.rule_stats.get_mut(f.rule) {
            rs.opened += 1;
        }
        self.stats.opened += 1;
        self.ids.insert(alert.id.clone(), key.clone());
        self.index_add(&alert);
        self.update_gates.remove(&key);
        let evicted = self
            .open
            .insert_ranked(key, alert.clone(), alert.severity as u8);
        // With everything open more severe than it, the new alert is the one without room:
        // it is announced, then closed.
        let no_room = evicted.as_ref().is_some_and(|(_, old)| old.id == alert.id);
        if no_room {
            let routes = self.deliver(&alert, NotifyReason::Opened, now);
            out.push(AlertAction::Opened {
                alert: alert.clone(),
                routes,
            });
        }
        if let Some((old_key, mut old)) = evicted {
            self.ids.remove(&old.id);
            self.index_remove(&old);
            self.update_gates.remove(&old_key);
            old.status = AlertStatus::Closed;
            old.closed_at = Some(now);
            old.close_reason = Some(CloseReason::Evicted);
            self.closed_index.insert(old_key, old.id.clone());
            self.stats.closed += 1;
            self.stats.open_alerts_evicted += 1;
            closing(&mut old);
            let routes = self.deliver(&old, NotifyReason::Closed, now);
            out.push(AlertAction::Closed { alert: old, routes });
        }
        if !no_room {
            let routes = self.deliver(&alert, NotifyReason::Opened, now);
            out.push(AlertAction::Opened { alert, routes });
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // Snapshot and restore
    // -----------------------------------------------------------------------------------------

    /// Captures the volatile state.
    pub fn snapshot(&self) -> EngineSnapshot {
        EngineSnapshot {
            format: SNAPSHOT_FORMAT,
            taken_at: self.now(),
            pack: self.pack.name.clone(),
            pack_version: self.pack.version,
            rules: self
                .pack
                .rules
                .iter()
                .zip(&self.states)
                .zip(&self.rule_stats)
                .map(|((r, s), st)| RuleSnapshot {
                    id: r.id.clone(),
                    version: r.version,
                    kind: r.kind.name().to_owned(),
                    enabled: r.enabled,
                    state: s.clone(),
                    stats: st.clone(),
                })
                .collect(),
            open_alerts: self.open.clone(),
            closed_index: self.closed_index.clone(),
            mutes: self.suppressor.mutes(),
            maintenance: self.suppressor.maintenance(),
            suppression: self.suppressor.reports.values().cloned().collect(),
            stats: self.stats.clone(),
            seq: self.seq,
            config_version: self.active_version.clone(),
            state_store: self.store.snapshot_entries(),
            throttle: self.throttle.clone(),
            update_gates: self.update_gates.clone(),
        }
    }

    /// Restores a snapshot taken by this or an earlier engine. Rule state is restored for
    /// rules with the same id, version and kind; everything else starts fresh.
    pub fn restore(&mut self, snap: EngineSnapshot) -> Result<RestoreReport, SnapshotError> {
        if snap.format != SNAPSHOT_FORMAT {
            return Err(SnapshotError::Format {
                found: snap.format,
                expected: SNAPSHOT_FORMAT,
            });
        }
        let now = self.now();
        let mut report = RestoreReport::default();
        let lim = self.config.limits.clone();
        let mut carry = BTreeMap::new();
        let mut enabled = BTreeMap::new();
        for r in snap.rules {
            let label = format!("{}@{}", r.id, r.version);
            let current = self
                .pack
                .rule(&r.id)
                .is_some_and(|c| c.version == r.version && c.kind.name() == r.kind);
            if current {
                let mut state = r.state;
                match &mut state {
                    RuleState::Threshold(t) => {
                        t.groups.set_cap(lim.max_groups_per_rule);
                    }
                    RuleState::Sequence(q) => {
                        q.groups.set_cap(lim.max_groups_per_rule);
                    }
                    RuleState::Absence(a) => {
                        a.groups.set_cap(lim.max_absence_groups);
                    }
                    RuleState::Stateless => {}
                }
                // A configuration document says which rules are enabled.
                if self.active_version.is_none() {
                    enabled.insert(r.id.clone(), r.enabled);
                }
                carry.insert((r.id, r.version, r.kind), (state, r.stats));
                report.restored_rules.push(label);
            } else {
                report.dropped_rules.push(label);
            }
        }
        let pack = self.pack.clone();
        self.install_rules(pack, carry, now);
        for (id, en) in enabled {
            self.pack.set_enabled(&id, en);
        }
        let mut open = snap.open_alerts;
        open.rerank(|a| a.severity as u8);
        let evicted = open.set_cap(lim.max_open_alerts);
        self.ids = open
            .iter()
            .map(|(k, a)| (a.id.clone(), k.clone()))
            .collect();
        report.open_alerts = open.len();
        self.open = open;
        self.orphans = self
            .open
            .iter()
            .any(|(_, a)| !self.rule_index.contains_key(&a.rule_id));
        self.rebuild_index();
        self.throttle = snap.throttle;
        let mut gates = snap.update_gates;
        gates.retain(|k, _| self.open.peek(k).is_some());
        self.update_gates = gates;
        let mut closed = snap.closed_index;
        closed.set_cap(lim.max_closed_index);
        self.closed_index = closed;
        for r in snap.suppression {
            self.suppressor
                .reports
                .insert((r.kind.clone(), r.id.clone()), r);
        }
        let (max, tolerance) = (self.config.max_mute, self.config.mute_clock_tolerance);
        // Under a configuration document, mutes and windows are its own: one removed from it
        // must not come back from a snapshot.
        let (mutes, maintenance) = if self.active_version.is_none() {
            (snap.mutes, snap.maintenance)
        } else {
            (Vec::new(), Vec::new())
        };
        for m in mutes {
            if self.suppressor.mutes().iter().any(|x| x.id == m.id) {
                continue;
            }
            let id = m.id.clone();
            if self
                .suppressor
                .add_mute(m, now, max, tolerance, "mute")
                .is_err()
            {
                report.rejected_suppressions.push(format!("mute {id}"));
            }
        }
        for w in maintenance {
            if self.suppressor.maintenance().iter().any(|x| x.id == w.id) {
                continue;
            }
            let id = w.id.clone();
            if self
                .suppressor
                .add_maintenance(w, now, "maintenance")
                .is_err()
            {
                report
                    .rejected_suppressions
                    .push(format!("maintenance {id}"));
            }
        }
        self.suppressor.refresh_active();
        if let Some(entries) = snap.state_store
            && let Err(e) = self.store.restore_entries(entries)
        {
            tracing::warn!(error = %e, "state store refused snapshot entries");
            report.warnings.push(format!("state store: {e}"));
        }
        self.stats = snap.stats;
        self.stats.open_alerts_evicted = self
            .stats
            .open_alerts_evicted
            .saturating_add(u64::try_from(evicted).unwrap_or(u64::MAX));
        self.trim_reports();
        self.seq = self.seq.max(snap.seq);
        Ok(report)
    }
}

/// Adds references not already present (by digest). When full, the first half stays and
/// the second half rolls, so the alert keeps both how it started and what happened lately.
fn merge_evidence(ev: &mut Vec<EventRef>, new: &[EventRef], max: usize) {
    if max == 0 {
        return;
    }
    let head = (max / 2).max(1).min(max - 1);
    for r in new {
        if ev.iter().any(|e| e.digest == r.digest) {
            continue;
        }
        if ev.len() < max {
            ev.push(r.clone());
        } else if head < ev.len() {
            ev.remove(head);
            ev.push(r.clone());
        } else if let Some(last) = ev.last_mut() {
            *last = r.clone();
        }
    }
}

/// Entity kinds, re-exported for documentation.
pub const ENTITY_KIND_NAMES: &[&str] = ENTITY_KINDS;

/// Engine clock helper for back-testing: the engine evaluates `event` at `now`.
pub(crate) fn process_with_clock(
    engine: &mut Engine,
    event: &Value,
    now: Timestamp,
) -> Vec<AlertAction> {
    engine.process_at(event, now)
}

/// Engine tick helper for back-testing.
pub(crate) fn tick_with_clock(engine: &mut Engine, now: Timestamp) -> Vec<AlertAction> {
    engine.tick_at(now)
}

/// Who was told an alert opened is told it closed: a silent mute covers firings, and the
/// latest one being covered hides nothing else.
fn closing(alert: &mut Alert) {
    if alert.notifications > 0 {
        alert.silenced = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::EventRef;

    fn r(d: &str) -> EventRef {
        EventRef {
            id: None,
            timestamp: Timestamp(0),
            dataset: None,
            session: None,
            decoy: None,
            digest: d.into(),
        }
    }

    #[test]
    fn evidence_keeps_head_and_rolls_tail() {
        let mut ev = Vec::new();
        let new: Vec<EventRef> = (0..10).map(|i| r(&i.to_string())).collect();
        merge_evidence(&mut ev, &new, 4);
        let d: Vec<&str> = ev.iter().map(|e| e.digest.as_str()).collect();
        assert_eq!(d, vec!["0", "1", "8", "9"]);
        merge_evidence(&mut ev, &[r("9")], 4);
        assert_eq!(ev.len(), 4);
        let mut one = Vec::new();
        merge_evidence(&mut one, &new, 1);
        assert_eq!(one.len(), 1);
    }
}
