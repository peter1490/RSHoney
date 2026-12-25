//! The `alert` stage: rsh-alert's rule engine over the pipeline's view of each item.
//!
//! **Input.** Every active event, the events the pipeline made for it, and the session,
//! finding and link records arriving on the item or on carriers become JSON documents
//! ([`view`]) evaluated by one [`rsh_alert::Engine`]. Rules, engine settings (lateness,
//! suppression lists, mutes, destinations, limits) and severities come from the files named
//! in `stages.alert`; without `rules_file` the stage changes nothing.
//!
//! **Output.** Each engine action selected by `emit` becomes a published
//! [`DerivedRecord::Alert`] keyed by the alert identifier and the action
//! (`alert:<alr_id>:opened`, `…:renotified:<n>`, `…:updated:<count>`, `…:closed`), after the
//! rate caps ([`caps`]).
//!
//! **Digests.** Notifications a destination's digest schedule or rate limit withheld are
//! released by the engine as digests (on its tick when due, and every
//! `digests.flush_every_secs` of lane time for all of them); each becomes one published
//! [`DerivedRecord::Alert`] with action `digest`, keyed `alert:digest:<destination>:<ms>`.
//!
//! **State.** With an [`AlertStateStore`] (the binary hands it rsh-store's keyed documents),
//! the engine's first-seen memory is also written to the store after each committed
//! checkpoint and reloaded at a cold start ([`persist`]); otherwise it lives in the
//! checkpoints only.
//!
//! **Partition.** `Single`: rules that need a global view are part of the default model
//! (first-seen values, sequences keyed by actor across addresses, global deduplication and
//! the global rate cap). The engine runs on the lane clock (event time) and draws alert
//! identifiers from the item's deterministic environment, so a replay or a restart produces
//! the same identifiers and keys.

mod caps;
mod clock;
mod console;
pub mod exposure;
mod persist;
mod view;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_alert::{
    Alert, AlertAction, CachedStateStore, Digest, DigestReason, Engine, EngineConfig,
    EngineSnapshot, MemoryStateStore, RoutedAlert, RulePack, StateStore, StateWrite,
};
use rsh_base::Env;
use rsh_core::Severity;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::console::ConsoleFeed;
use crate::error::WorkerError;
use crate::idempotency::sha256;
use crate::item::{ItemKind, WorkItem, caps as capability};
use crate::partition::{Partition, PartitionHints};
use crate::records::{
    AlertAction as RecordAction, AlertRecord, AlertRouting, AlertState, Derived, DerivedRecord,
    SessionPhase,
};
use crate::stage::{
    FailurePolicy, LaneInfo, PassThrough, Stage, StageContext, StageError, StageRegistration,
    StageSpec,
};
use crate::stages::sessionise::activity_time;

use self::caps::{Capped, Caps, Pending};
use self::clock::{LaneEnv, UNSET};
use self::console::{Console, mark_lists};
use self::exposure::ExposureLookup;
pub use self::exposure::{ESTATE_NAMESPACE, EstateExposureStore, ExposureConfig};
pub use self::persist::{AlertStateStore, StatePersistConfig};
use self::persist::{Persist, PersistTally, Warm};

/// Stage name.
pub const NAME: &str = "alert";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "alert rules: severity, deduplication, suppression, rate caps (rsh-alert)",
    needs: &[capability::EVENT],
    produces: &[],
    after: &["malware", "cluster", "visits", "sessionise"],
    before: &[],
    partition: Partition::Single,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: true,
    placeholder: false,
};

/// Which engine actions become records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EmitConfig {
    /// A new alert.
    pub opened: bool,
    /// An alert re-notified (new firings after its re-notification interval).
    pub renotified: bool,
    /// Every other firing folded into an open alert (noisy: off by default).
    pub updated: bool,
    /// An alert closed (quiet, evicted, rule removed).
    pub closed: bool,
}

impl Default for EmitConfig {
    fn default() -> Self {
        Self {
            opened: true,
            renotified: true,
            updated: false,
            closed: true,
        }
    }
}

/// Rate caps on alert records (lane time, tumbling windows).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateCapConfig {
    /// Window length.
    pub window_secs: u64,
    /// Records per rule per window.
    pub per_rule: u64,
    /// Records per window, all rules together.
    pub global: u64,
    /// Per-rule caps that differ from `per_rule` (rule id → cap).
    pub per_rule_overrides: BTreeMap<String, u64>,
    /// Records waiting for room (beyond, the lowest severity is dropped and counted).
    pub max_deferred: usize,
    /// Rule name of the notice record raised the first time a rule is capped in a window.
    pub notice_rule: String,
    /// Severity of that notice (absent: the severity of the capped alert).
    pub notice_severity: Option<Severity>,
}

impl Default for RateCapConfig {
    fn default() -> Self {
        Self {
            window_secs: 60,
            per_rule: 30,
            global: 200,
            per_rule_overrides: BTreeMap::new(),
            max_deferred: 1000,
            notice_rule: "pipeline.alert-rate-cap".into(),
            notice_severity: None,
        }
    }
}

impl RateCapConfig {
    /// The cap of `rule`.
    pub fn cap_of(&self, rule: &str) -> u64 {
        self.per_rule_overrides
            .get(rule)
            .copied()
            .unwrap_or(self.per_rule)
    }
}

/// Documents evaluated besides the item's event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InputConfig {
    /// Events the pipeline made for the item (honeytoken trip events).
    pub derived_events: bool,
    /// Session records of these phases (`pipeline.session` documents).
    pub session_phases: Vec<SessionPhase>,
    /// Findings of other stages (`pipeline.finding`).
    pub findings: bool,
    /// Links of other stages (`pipeline.link`).
    pub links: bool,
    /// Most documents evaluated per item (the rest are counted and skipped).
    pub max_documents_per_item: usize,
}

impl Default for InputConfig {
    fn default() -> Self {
        Self {
            derived_events: true,
            session_phases: vec![SessionPhase::Closed],
            findings: true,
            links: true,
            max_documents_per_item: 64,
        }
    }
}

/// Digest records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DigestConfig {
    /// Digests become records.
    pub emit: bool,
    /// Every this much lane time, every held digest is released (`flush_digests`), whatever
    /// the destinations' schedules; 0 leaves the release to the schedules.
    pub flush_every_secs: u64,
    /// Rule name of digest records.
    pub rule: String,
}

impl Default for DigestConfig {
    fn default() -> Self {
        Self {
            emit: true,
            flush_every_secs: 3600,
            rule: "pipeline.alert-digest".into(),
        }
    }
}

/// Bounds on the text of a record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TextLimits {
    /// Characters of the title.
    pub max_title_chars: usize,
    /// Characters per reason line.
    pub max_reason_chars: usize,
    /// Reason lines.
    pub max_reasons: usize,
    /// Values listed per list (sessions, actors, values inside a reason).
    pub max_listed: usize,
}

impl Default for TextLimits {
    fn default() -> Self {
        Self {
            max_title_chars: 256,
            max_reason_chars: 512,
            max_reasons: 16,
            max_listed: 32,
        }
    }
}

/// `stages.alert`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlertStageConfig {
    /// rsh-alert rule pack (YAML, `RULES.md`). Absent: no rule, the stage changes nothing.
    pub rules_file: Option<PathBuf>,
    /// rsh-alert engine configuration (YAML). Absent: rsh-alert's defaults.
    pub engine_file: Option<PathBuf>,
    /// Actions that become records.
    pub emit: EmitConfig,
    /// Rate caps.
    pub rate_caps: RateCapConfig,
    /// Documents evaluated.
    pub inputs: InputConfig,
    /// Record text bounds.
    pub text: TextLimits,
    /// On a tick the lane clock advances to at least the tick floor minus this.
    pub tick_lag_secs: u64,
    /// Digest records.
    pub digests: DigestConfig,
    /// First-seen memory in rsh-store.
    pub state: StatePersistConfig,
    /// The organisation's exposure (`estate_exposure`), read for the flaws documents name.
    pub exposure: ExposureConfig,
}

impl Default for AlertStageConfig {
    fn default() -> Self {
        Self {
            rules_file: None,
            engine_file: None,
            emit: EmitConfig::default(),
            rate_caps: RateCapConfig::default(),
            inputs: InputConfig::default(),
            text: TextLimits::default(),
            tick_lag_secs: 60,
            digests: DigestConfig::default(),
            state: StatePersistConfig::default(),
            exposure: ExposureConfig::default(),
        }
    }
}

/// Upper bounds accepted for the stage's own limits (configuration mistakes, not policy).
const MAX_CAP: u64 = 1_000_000;
const MAX_QUEUE: usize = 1_000_000;
const MAX_TEXT: usize = 65_536;
const MAX_DOCS: usize = 4096;

impl AlertStageConfig {
    /// `console`: rules may come from the console, after this check.
    fn validate(&self, pack: Option<&RulePack>, console: bool) -> Result<(), String> {
        let rc = &self.rate_caps;
        if rc.window_secs == 0 || rc.window_secs > 86_400 {
            return Err("rate_caps.window_secs must be between 1 and 86400".into());
        }
        for (name, v) in [("per_rule", rc.per_rule), ("global", rc.global)] {
            if v == 0 || v > MAX_CAP {
                return Err(format!("rate_caps.{name} must be between 1 and {MAX_CAP}"));
            }
        }
        if rc.max_deferred > MAX_QUEUE {
            return Err(format!(
                "rate_caps.max_deferred must be at most {MAX_QUEUE}"
            ));
        }
        if rc.notice_rule.is_empty() || rc.notice_rule.len() > 128 {
            return Err("rate_caps.notice_rule must be 1 to 128 characters".into());
        }
        for (rule, v) in &rc.per_rule_overrides {
            if *v == 0 || *v > MAX_CAP {
                return Err(format!(
                    "rate_caps.per_rule_overrides.{rule} must be between 1 and {MAX_CAP}"
                ));
            }
            if let Some(p) = pack
                && !console
                && p.rule(rule).is_none()
            {
                return Err(format!(
                    "rate_caps.per_rule_overrides names unknown rule {rule:?}"
                ));
            }
        }
        let t = &self.text;
        for (name, v) in [
            ("max_title_chars", t.max_title_chars),
            ("max_reason_chars", t.max_reason_chars),
            ("max_reasons", t.max_reasons),
            ("max_listed", t.max_listed),
        ] {
            if v == 0 || v > MAX_TEXT {
                return Err(format!("text.{name} must be between 1 and {MAX_TEXT}"));
            }
        }
        let n = self.inputs.max_documents_per_item;
        if n == 0 || n > MAX_DOCS {
            return Err(format!(
                "inputs.max_documents_per_item must be between 1 and {MAX_DOCS}"
            ));
        }
        if self.rules_file.is_none() && self.engine_file.is_some() && !console {
            return Err("engine_file is set but rules_file is not".into());
        }
        let d = &self.digests;
        if d.flush_every_secs > 30 * 86_400 {
            return Err("digests.flush_every_secs must be at most 2592000".into());
        }
        if d.rule.is_empty() || d.rule.len() > 128 {
            return Err("digests.rule must be 1 to 128 characters".into());
        }
        self.exposure.validate()?;
        self.state.validate()
    }
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// What every lane shares.
struct Shared {
    cfg: AlertStageConfig,
    /// The file's pack (empty without `rules_file`).
    pack: RulePack,
    /// The file's pack as written: the console's rules are merged into it.
    file_pack: Option<Value>,
    /// The file's engine configuration.
    engine_cfg: EngineConfig,
    /// What the engine is built with: the file's, with room for the console's mutes.
    lane_cfg: EngineConfig,
    console: Option<ConsoleFeed>,
}

/// Longest console mute the engine accepts: the API bounds them
/// (`suppression_max_lifetime`), not the file's `max_mute`, which is for the file's mutes.
const CONSOLE_MAX_MUTE: rsh_alert::time::Millis = rsh_alert::time::Millis::days(400);

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: AlertStageConfig = setup.parse_config()?;
        let fail = |m: String| WorkerError::setup(NAME, m);
        let console = setup.services.get::<ConsoleFeed>();
        if cfg.rules_file.is_none() && console.is_none() {
            cfg.validate(None, false).map_err(fail)?;
            tracing::warn!(
                stage = NAME,
                "no rules_file configured: no rule is loaded, the alert stage raises nothing"
            );
            let factory = |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(PassThrough))
            };
            return Ok(Arc::new(factory) as Arc<dyn crate::stage::LaneFactory>);
        }
        let (pack, file_pack) = match &cfg.rules_file {
            Some(file) => {
                let text = read(file).map_err(fail)?;
                let pack = RulePack::from_yaml(&text)
                    .map_err(|e| fail(format!("{}: {e}", file.display())))?;
                let value = rsh_alert::rule::yaml_to_json(&text, rsh_alert::rule::MAX_PACK_BYTES)
                    .map_err(|e| fail(format!("{}: {e}", file.display())))?;
                (pack, Some(value))
            }
            None => (RulePack::default(), None),
        };
        let engine_cfg = match &cfg.engine_file {
            Some(p) => EngineConfig::from_yaml(&read(p).map_err(fail)?)
                .map_err(|e| fail(format!("{}: {e}", p.display())))?,
            None => EngineConfig::default(),
        };
        cfg.validate(Some(&pack), console.is_some()).map_err(fail)?;
        // Builds an engine once: mutes, windows, suppression lists and destinations are
        // checked here, so `--check` reports them.
        Engine::with_config(
            pack.clone(),
            Box::new(MemoryStateStore::default()),
            setup.env.clone(),
            engine_cfg.clone(),
        )
        .map_err(|e| fail(format!("engine configuration: {e}")))?;
        tracing::info!(
            stage = NAME,
            pack = %pack.name,
            version = pack.version,
            rules = pack.rules.len(),
            "alert rules loaded"
        );
        let persist = if cfg.state.enabled {
            setup
                .services
                .get::<AlertStateStore>()
                .map(|s| Persist::new(cfg.state.clone(), s.0))
        } else {
            None
        };
        if persist.is_none() {
            tracing::info!(
                stage = NAME,
                "alert first-seen memory kept in the checkpoints only (no state store)"
            );
        }
        let exposure = setup.services.get::<EstateExposureStore>();
        if exposure.is_none() || !cfg.exposure.enabled {
            tracing::info!(
                stage = NAME,
                "exposure documents not read: every flaw's exposure is unknown"
            );
        }
        let mut lane_cfg = engine_cfg.clone();
        if console.is_some() {
            lane_cfg.max_mute = lane_cfg.max_mute.max(CONSOLE_MAX_MUTE);
        }
        let shared = Arc::new(Shared {
            cfg,
            pack,
            file_pack,
            engine_cfg,
            lane_cfg,
            console,
        });
        let env = setup.env.clone();
        let check_only = setup.check_only;
        let factory = move |lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            let clock = Arc::new(LaneEnv::new(env.clone()));
            let store: Box<dyn StateStore> = match &persist {
                Some(_) => Box::new(CachedStateStore::new(shared.cfg.state.cache.clone())),
                None => Box::new(MemoryStateStore::default()),
            };
            let mut engine = Engine::with_config(
                shared.pack.clone(),
                store,
                clock.clone(),
                shared.lane_cfg.clone(),
            )
            .map_err(|e| WorkerError::setup(NAME, format!("engine configuration: {e}")))?;
            // What the console holds is in force from the first item (and its first-seen
            // rules are among those whose memory is reloaded below).
            let mut console = shared.console.clone().map(Console::new);
            if let Some(c) = console.as_mut() {
                let closed = c.apply(&mut engine, shared.file_pack.as_ref(), &shared.engine_cfg);
                debug_assert!(closed.is_empty(), "a new engine has no alert to close");
            }
            // Cold-start reload, in the background from the start (the first item waits
            // for it, bounded); a restored checkpoint carries the memory as well.
            let warm = match &persist {
                Some(p) if !check_only && tokio::runtime::Handle::try_current().is_ok() => {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let p = p.clone();
                    let namespaces = engine.state_namespaces();
                    tokio::spawn(async move {
                        let _ = tx.send(p.load(namespaces).await);
                    });
                    Some(rx)
                }
                _ => None,
            };
            Ok(Box::new(AlertStage {
                shared: shared.clone(),
                engine,
                clock,
                caps: Caps::default(),
                ticks: 0,
                lane,
                persist: persist.clone(),
                warm,
                warm_waited: false,
                staged: Vec::new(),
                last_digest_flush_ms: None,
                dropped: (0, 0),
                console,
                started_ms: unix_ms(env.as_ref()),
                revision: None,
                exposure: ExposureLookup::new(exposure.clone(), env.clone(), shared.cfg.exposure),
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
    clock_ms: i64,
    ticks: u64,
    engine: EngineSnapshot,
    caps: Caps,
    /// First-seen writes taken at the barrier and not yet in the store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    state_writes: Vec<StateWrite>,
    /// Lane time of the last forced digest release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_digest_flush_ms: Option<i64>,
    /// The console's set the engine ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    console: Option<console::Saved>,
}

/// The stage instance of one lane.
struct AlertStage {
    shared: Arc<Shared>,
    engine: Engine,
    clock: Arc<LaneEnv>,
    caps: Caps,
    ticks: u64,
    lane: LaneInfo,
    /// The store of the first-seen memory.
    persist: Option<Persist>,
    /// The cold-start reload, until applied.
    warm: Option<tokio::sync::oneshot::Receiver<Warm>>,
    /// The first item already waited for the reload.
    warm_waited: bool,
    /// First-seen writes taken at a barrier (checkpoint id, write), oldest first.
    staged: Vec<(u64, StateWrite)>,
    /// Lane time of the last forced digest release.
    last_digest_flush_ms: Option<i64>,
    /// State writes the store refused or that were too large, for the next tick's counters.
    dropped: (u64, u64),
    /// The console's configuration, when the store is in use.
    console: Option<Console>,
    /// What we run, as rsh-api says.
    exposure: ExposureLookup,
    /// When this lane's stage was built, Unix milliseconds.
    started_ms: u64,
    /// [`Derived::revision`] of the records from now on.
    revision: Option<u64>,
}

fn severity_of(s: rsh_alert::Severity) -> Severity {
    match s {
        rsh_alert::Severity::Informational => Severity::Informational,
        rsh_alert::Severity::Low => Severity::Low,
        rsh_alert::Severity::Medium => Severity::Medium,
        rsh_alert::Severity::High => Severity::High,
        rsh_alert::Severity::Critical => Severity::Critical,
    }
}

fn unix_ms(env: &dyn Env) -> u64 {
    env.now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Printable text: control and bidirectional-override characters become spaces, at most
/// `max` characters (an ellipsis marks a cut). Never interpreted.
fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, c) in s.chars().enumerate() {
        if n >= max {
            out.push('…');
            break;
        }
        let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        out.push(if c.is_control() || bidi { ' ' } else { c });
    }
    out
}

fn listed<'a>(it: impl Iterator<Item = &'a String>, max: usize) -> Vec<String> {
    it.take(max).map(|s| clean(s, 128)).collect()
}

fn ts(ms: i64) -> String {
    rsh_alert::Timestamp(ms).to_rfc3339()
}

/// The identifier an alert is published under. One raised by a session's own record, under a
/// rule that keeps one alert per session, is named after the rule and the session: the engine
/// draws identifiers from the item at hand, and after a crash another item can be the one that
/// closes the session again, which would publish a second alert. Others keep the engine's.
fn public_id(alert: &Alert) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let session = alert
        .evidence
        .first()
        .filter(|r| r.dataset.as_deref() == Some(view::DS_SESSION))
        .and_then(|r| r.session.as_deref());
    match session {
        Some(sid) if alert.dedup_values.iter().any(|v| v == sid) => {
            // The key holds the rule and the values it keeps one alert for.
            let digest = sha256(format!("session-alert\0{}", alert.dedup_key).as_bytes());
            let id: String = digest
                .iter()
                .take(26)
                .filter_map(|b| ALPHABET.get(usize::from(b & 31)))
                .map(|c| char::from(*c))
                .collect();
            format!("alr_{id}")
        }
        _ => alert.id.clone(),
    }
}

/// What the console's routes say of a notification the engine addressed to `routes`:
/// `managed` are the destinations that have a console route.
fn routing_of(managed: &BTreeSet<String>, routes: &[RoutedAlert]) -> Option<AlertRouting> {
    if managed.is_empty() {
        return None;
    }
    let (to, skip) = managed
        .iter()
        .cloned()
        .partition(|m| routes.iter().any(|r| &r.destination == m));
    Some(AlertRouting {
        to,
        skip,
        only: false,
    })
}

/// The record of an engine action on `alert`.
fn record_of(alert: &Alert, action: &str, t: &TextLimits) -> AlertRecord {
    let e = &alert.entities;
    let join =
        |set: &std::collections::BTreeSet<String>| listed(set.iter(), t.max_listed).join(", ");
    let id = public_id(alert);
    let mut reasons = vec![
        format!("alert_id: {id}"),
        format!("action: {action}"),
        format!(
            "rule: {} v{} ({})",
            alert.rule_id, alert.rule_version, alert.rule_kind
        ),
        format!(
            "count: {} firing(s), {} event(s)",
            alert.count, alert.event_count
        ),
        format!(
            "seen: {} .. {}",
            alert.first_seen.to_rfc3339(),
            alert.last_seen.to_rfc3339()
        ),
        format!("summary: {}", alert.summary),
    ];
    for (label, set) in [
        ("sources", &e.source),
        ("decoys", &e.decoy),
        ("vulnerabilities", &e.vulnerability),
        ("tokens", &e.token),
        ("users", &e.user),
        ("artifacts", &e.artifact),
        ("sensors", &e.sensor),
    ] {
        if !set.is_empty() {
            reasons.push(format!("{label}: {}", join(set)));
        }
    }
    // An alert named after its session is its own predecessor.
    if let Some(p) = &alert.previous_alert
        && id == alert.id
    {
        reasons.push(format!("previous_alert: {p}"));
    }
    let refs: Vec<String> = alert
        .evidence
        .iter()
        .take(t.max_listed)
        .map(|r| r.id.clone().unwrap_or_else(|| r.digest.clone()))
        .collect();
    if !refs.is_empty() {
        reasons.push(format!("evidence: {}", refs.join(", ")));
    }
    reasons.truncate(t.max_reasons);
    let sessions = listed(e.session.iter(), t.max_listed);
    // The engine keeps a bounded set too, and says when any set of the alert overflowed.
    let sessions_cut = sessions.len() < e.session.len() || (e.truncated && e.session.len() > 1);
    AlertRecord {
        sessions_total: u64::try_from(e.session.len()).ok(),
        sessions_cut,
        rule: clean(&alert.rule_id, 128),
        severity: severity_of(alert.severity),
        title: clean(&alert.title, t.max_title_chars),
        dedup_key: clean(&alert.dedup_key, 256),
        sessions,
        actors: listed(e.actor.iter(), t.max_listed),
        reasons: reasons
            .iter()
            .map(|r| clean(r, t.max_reason_chars))
            .collect(),
        alert_id: Some(clean(&id, 64)),
        action: RecordAction::parse(action).unwrap_or_default(),
        status: if action == "closed" {
            AlertState::Closed
        } else {
            AlertState::Open
        },
        count: alert.count,
        first_seen: rsh_core::Timestamp::from_unix_millis(alert.first_seen.0),
        last_seen: rsh_core::Timestamp::from_unix_millis(alert.last_seen.0),
        sources: listed(e.source.iter(), t.max_listed),
        summary: Some(clean(&alert.summary, t.max_reason_chars)),
        muted: alert.silenced,
        routing: None,
    }
}

fn digest_reason(r: DigestReason) -> &'static str {
    match r {
        DigestReason::Scheduled => "scheduled",
        DigestReason::RateLimited => "rate_limited",
    }
}

/// The record of a released digest.
fn digest_record(d: &Digest, rule: &str, t: &TextLimits) -> AlertRecord {
    let mut sessions: BTreeSet<&String> = BTreeSet::new();
    let mut actors: BTreeSet<&String> = BTreeSet::new();
    let mut sources: BTreeSet<&String> = BTreeSet::new();
    for item in &d.items {
        let e = &item.alert.entities;
        sessions.extend(e.session.iter());
        actors.extend(e.actor.iter());
        sources.extend(e.source.iter());
    }
    let severity = d
        .by_severity
        .keys()
        .max()
        .copied()
        .map_or(Severity::Informational, severity_of);
    let destination = clean(&d.destination, 128);
    let mut reasons = vec![
        format!("destination: {destination}"),
        format!("reason: {}", digest_reason(d.reason)),
        format!("window: {} .. {}", d.from.to_rfc3339(), d.to.to_rfc3339()),
        format!("notifications: {}", d.total),
        format!("alerts: {} listed, {} omitted", d.items.len(), d.omitted),
    ];
    for item in d.items.iter().take(t.max_listed) {
        let a = &item.alert;
        let held: u64 = item.reasons.values().copied().fold(0, u64::saturating_add);
        reasons.push(format!(
            "alert: {} {} ({:?}) x{held}",
            public_id(a),
            a.rule_id,
            a.severity
        ));
    }
    reasons.truncate(t.max_reasons);
    let total = sessions.len();
    let cut =
        total > t.max_listed || d.omitted > 0 || d.items.iter().any(|i| i.alert.entities.truncated);
    AlertRecord {
        sessions_total: u64::try_from(total).ok(),
        sessions_cut: cut,
        rule: clean(rule, 128),
        severity,
        title: clean(
            &format!(
                "Digest for {destination}: {} notification(s) held ({})",
                d.total,
                digest_reason(d.reason)
            ),
            t.max_title_chars,
        ),
        dedup_key: clean(&format!("{rule}/{destination}/{}", d.to.0), 256),
        sessions: listed(sessions.into_iter(), t.max_listed),
        actors: listed(actors.into_iter(), t.max_listed),
        reasons: reasons
            .iter()
            .map(|r| clean(r, t.max_reason_chars))
            .collect(),
        alert_id: None,
        action: RecordAction::Digest,
        status: AlertState::Open,
        count: d.total,
        first_seen: rsh_core::Timestamp::from_unix_millis(d.from.0),
        last_seen: rsh_core::Timestamp::from_unix_millis(d.to.0),
        sources: listed(sources.into_iter(), t.max_listed),
        summary: Some(clean(
            &format!(
                "{} alert(s), {} notification(s) withheld from {destination}",
                d.items
                    .len()
                    .saturating_add(usize::try_from(d.omitted).unwrap_or(usize::MAX)),
                d.total
            ),
            t.max_reason_chars,
        )),
        muted: false,
        routing: None,
    }
}

fn hints_of(alert: &Alert) -> PartitionHints {
    PartitionHints {
        session: alert.entities.session.iter().next().cloned(),
        source: alert.entities.source.iter().next().cloned(),
        decoy: alert.entities.decoy.iter().next().cloned(),
        ..PartitionHints::default()
    }
}

impl AlertStage {
    fn cfg(&self) -> &AlertStageConfig {
        &self.shared.cfg
    }

    /// The documents of `item`, with the event time each one advances the clock to.
    fn documents(&self, item: &WorkItem, cx: &StageContext<'_>) -> Vec<(Option<i64>, Value)> {
        let inputs = &self.cfg().inputs;
        let mut docs: Vec<(Option<i64>, Value)> = Vec::new();
        let mut skipped = 0u64;
        let mut push = |docs: &mut Vec<(Option<i64>, Value)>, t: Option<i64>, d: Value| {
            if docs.len() < inputs.max_documents_per_item {
                docs.push((t, d));
            } else {
                skipped = skipped.saturating_add(1);
            }
        };
        let pipeline = (item.kind == ItemKind::Event).then(|| view::pipeline_block(item));
        if item.is_active_event()
            && let (Some(ev), Some(p)) = (item.event.as_ref(), pipeline.as_ref())
            && let Some(doc) = view::event_doc(ev, item, p)
        {
            push(&mut docs, activity_time(item).map(|t| t.unix_millis()), doc);
        }
        let now = self.clock.clock_ms();
        let at_now = || {
            ts(if now == UNSET {
                self.clock.base_ms()
            } else {
                now
            })
        };
        for d in &item.derived {
            match &d.record {
                DerivedRecord::Event(ev) if inputs.derived_events => {
                    if let Some(p) = pipeline.as_ref()
                        && let Some(doc) = view::event_doc(ev, item, p)
                    {
                        push(&mut docs, None, doc);
                    }
                }
                DerivedRecord::Session(s) if inputs.session_phases.contains(&s.phase) => {
                    let t = s.summary.last_seen.unix_millis();
                    push(&mut docs, Some(t), view::session_doc(s, ts(t)));
                }
                DerivedRecord::Finding(f) if inputs.findings && f.stage != NAME => {
                    let t = f.detected_at.unix_millis();
                    push(&mut docs, None, view::finding_doc(f, ts(t)));
                }
                DerivedRecord::Link(l) if inputs.links => {
                    push(&mut docs, None, view::link_doc(l, at_now()));
                }
                _ => {}
            }
        }
        if skipped > 0 {
            cx.count("documents_skipped", skipped);
        }
        if let Some(c) = &self.console {
            mark_lists(&mut docs, &c.lists(), c.now_ms());
        }
        docs
    }

    /// Gives the engine what the console holds, when it changed.
    fn apply_console(&mut self) -> Vec<AlertAction> {
        let shared = self.shared.clone();
        match self.console.as_mut() {
            Some(c) => c.apply(
                &mut self.engine,
                shared.file_pack.as_ref(),
                &shared.engine_cfg,
            ),
            None => Vec::new(),
        }
    }

    async fn report_console(&mut self, cx: &StageContext<'_>) {
        let lane = self.lane.lane;
        if let Some(c) = self.console.as_mut() {
            c.report(lane, cx).await;
        }
    }

    /// Turns engine actions into records, through the caps. Returns the records to emit.
    fn records(&mut self, actions: Vec<AlertAction>, cx: &StageContext<'_>) -> Vec<Pending> {
        let emit = self.cfg().emit.clone();
        let text = self.cfg().text.clone();
        let mut new = Vec::new();
        let mut suppressed = 0u64;
        let mut digests = 0u64;
        let managed = self
            .console
            .as_ref()
            .map(console::Console::routes)
            .unwrap_or_default();
        // Destinations nothing may be sent to.
        let closed = self
            .console
            .as_ref()
            .map(console::Console::closed)
            .unwrap_or_default();
        for a in actions {
            if let AlertAction::Digest { digest } = &a {
                digests = digests.saturating_add(1);
                // What was held for it before is not delivered either.
                if closed.contains(&digest.destination) {
                    cx.count("digests_held_back", 1);
                    continue;
                }
                let dg = &self.cfg().digests;
                let routed = managed.contains(&digest.destination);
                // What was held for a route since deleted comes back when it goes.
                let orphaned = self
                    .console
                    .as_ref()
                    .is_some_and(|c| c.orphaned(&digest.destination));
                // A console route's digest is how its held notifications reach it.
                if !dg.emit && !routed && !orphaned {
                    continue;
                }
                let mut rec = digest_record(digest, &dg.rule, &text);
                // The digest is its own destination's and no other's.
                rec.routing = (!managed.is_empty() || orphaned || !closed.is_empty()).then(|| {
                    let (mut to, mut skip): (Vec<_>, Vec<_>) = managed
                        .iter()
                        .cloned()
                        .partition(|m| *m == digest.destination);
                    if orphaned {
                        to.push(digest.destination.clone());
                    }
                    for name in &closed {
                        if !skip.contains(name) {
                            skip.push(name.clone());
                        }
                    }
                    AlertRouting {
                        to,
                        skip,
                        only: routed || orphaned,
                    }
                });
                let key = format!(
                    "alert:digest:{}:{}",
                    crate::idempotency::sanitize_key_part(&digest.destination),
                    digest.to.0
                );
                new.push((
                    dg.rule.clone(),
                    rec.severity,
                    PartitionHints::default(),
                    Derived::published(key, DerivedRecord::Alert(rec)),
                ));
                continue;
            }
            let (alert, routes, action, number, emitted) = match &a {
                AlertAction::Opened { alert, routes } => {
                    (alert, routes, "opened", None, emit.opened)
                }
                AlertAction::Updated {
                    alert,
                    renotified: true,
                    routes,
                } => (
                    alert,
                    routes,
                    "renotified",
                    Some(u64::from(alert.notifications)),
                    // The first notification of an alert opened under a silent mute stands
                    // for its opening.
                    emit.renotified || (alert.notifications == 1 && emit.opened),
                ),
                AlertAction::Updated {
                    alert,
                    renotified: false,
                    routes,
                } => (alert, routes, "updated", Some(alert.count), emit.updated),
                AlertAction::Closed { alert, routes } => {
                    (alert, routes, "closed", None, emit.closed)
                }
                AlertAction::Suppressed { .. } => {
                    suppressed = suppressed.saturating_add(1);
                    continue;
                }
                _ => continue,
            };
            let mut routing = routing_of(&managed, routes);
            if !closed.is_empty() {
                let r = routing.get_or_insert_with(AlertRouting::default);
                r.to.retain(|name| !closed.contains(name));
                for name in &closed {
                    if !r.skip.contains(name) {
                        r.skip.push(name.clone());
                    }
                }
            }
            // What a console route asks for is raised whatever `emit` leaves out, for the
            // destinations of those routes alone.
            if !emitted {
                match routing.as_mut() {
                    Some(r) if !r.to.is_empty() => r.only = true,
                    _ => continue,
                }
            }
            if action == "opened" {
                cx.count("alerts_opened", 1);
            }
            let id = public_id(alert);
            let key = match number {
                Some(n) => format!("alert:{id}:{action}:{n}"),
                None => format!("alert:{id}:{action}"),
            };
            let mut rec = record_of(alert, action, &text);
            rec.routing = routing;
            let severity = rec.severity;
            new.push((
                alert.rule_id.clone(),
                severity,
                hints_of(alert),
                Derived {
                    revision: self.revision,
                    ..Derived::published(key, DerivedRecord::Alert(rec))
                },
            ));
        }
        if suppressed > 0 {
            cx.count("firings_suppressed", suppressed);
        }
        if digests > 0 {
            cx.count("digests_released", digests);
        }
        self.release(new, cx)
    }

    /// Queues `new` and returns what the caps let through now, plus cap notices.
    fn release(
        &mut self,
        new: Vec<(String, Severity, PartitionHints, Derived)>,
        cx: &StageContext<'_>,
    ) -> Vec<Pending> {
        if new.is_empty() && self.caps.queued() == 0 {
            return Vec::new();
        }
        let rc = self.cfg().rate_caps.clone();
        let clock = self.clock.clock_ms();
        let r = self.caps.pass(&rc, clock, new);
        if r.deferred_rule > 0 {
            cx.count("rate_capped_rule", r.deferred_rule);
        }
        if r.deferred_global > 0 {
            cx.count("rate_capped_global", r.deferred_global);
        }
        if r.dropped > 0 {
            cx.count("rate_cap_dropped", r.dropped);
        }
        if r.released_late > 0 {
            cx.count("rate_cap_released", r.released_late);
        }
        cx.gauge("rate_cap_queue", self.caps.queued() as f64);
        let mut out = r.out;
        let window = self.caps.window_start_ms();
        let closed = self
            .console
            .as_ref()
            .map(console::Console::closed)
            .unwrap_or_default();
        for (rule, severity, why) in r.newly_capped {
            let which = match why {
                Capped::Rule => "per-rule",
                Capped::Global => "global",
            };
            let rule_c = clean(&rule, 128);
            let key = format!(
                "alert:rate-cap:{}:{window}",
                crate::idempotency::sanitize_key_part(&rule)
            );
            let rec = AlertRecord {
                rule: clean(&rc.notice_rule, 128),
                severity: rc.notice_severity.unwrap_or(severity),
                title: clean(
                    &format!("Alert rate cap reached for rule {rule_c}: alerts deferred"),
                    self.cfg().text.max_title_chars,
                ),
                dedup_key: format!("{}/{rule_c}/{window}", rc.notice_rule),
                sessions: Vec::new(),
                sessions_total: None,
                sessions_cut: false,
                actors: Vec::new(),
                reasons: vec![
                    format!("rule: {rule_c}"),
                    format!("cap: {which}"),
                    format!("window_start: {}", ts(window)),
                    format!("window_secs: {}", rc.window_secs),
                ],
                alert_id: None,
                action: RecordAction::Notice,
                status: AlertState::Open,
                count: 1,
                first_seen: rsh_core::Timestamp::from_unix_millis(window),
                last_seen: rsh_core::Timestamp::from_unix_millis(window),
                sources: Vec::new(),
                summary: None,
                muted: false,
                // A closed destination gets nothing, engine notices included.
                routing: (!closed.is_empty()).then(|| AlertRouting {
                    to: Vec::new(),
                    skip: closed.iter().cloned().collect(),
                    only: false,
                }),
            };
            out.push(Pending {
                seq: u64::MAX,
                rule: rc.notice_rule.clone(),
                severity: rec.severity,
                hints: PartitionHints::default(),
                derived: Derived::published(key, DerivedRecord::Alert(rec)),
            });
        }
        cx.count("records_emitted", out.len() as u64);
        out
    }

    fn evaluate(&mut self, docs: Vec<(Option<i64>, Value)>) -> Vec<AlertAction> {
        let mut actions = Vec::new();
        for (t, doc) in docs {
            if let Some(t) = t {
                self.clock.advance_to(t);
            }
            actions.extend(self.engine.process(&doc));
        }
        actions
    }

    /// Applies the cold-start reload once it is there. `wait`: block up to the configured
    /// wait (first item only).
    async fn apply_warm(&mut self, wait: bool, cx: &StageContext<'_>) {
        let Some(rx) = self.warm.as_mut() else {
            return;
        };
        let got = if wait {
            let limit = self
                .persist
                .as_ref()
                .map_or(Duration::ZERO, Persist::warm_wait);
            match tokio::time::timeout(limit, rx).await {
                Ok(r) => Some(r.ok()),
                Err(_) => None,
            }
        } else {
            match rx.try_recv() {
                Ok(w) => Some(Some(w)),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => None,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => Some(None),
            }
        };
        let Some(result) = got else {
            if wait {
                cx.count("state_reload_late", 1);
            }
            return;
        };
        self.warm = None;
        let mut loaded = 0u64;
        for (ns, entries) in result.unwrap_or_default() {
            match self.engine.warm_state(&ns, entries) {
                Ok(n) => loaded = loaded.saturating_add(n),
                Err(e) => tracing::warn!(stage = NAME, error = %e, "alert state: reload refused"),
            }
        }
        if loaded > 0 {
            cx.count("state_reloaded", loaded);
            tracing::info!(
                stage = NAME,
                entries = loaded,
                "alert first-seen memory reloaded"
            );
        }
    }

    fn tick_lag_ms(&self) -> i64 {
        i64::try_from(self.cfg().tick_lag_secs)
            .unwrap_or(i64::MAX / 1000)
            .saturating_mul(1000)
    }
}

#[async_trait]
impl Stage for AlertStage {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if !item.is_active() {
            return Ok(());
        }
        if item.replayed {
            self.revision = Some(self.started_ms);
        }
        if self.warm.is_some() {
            let wait = !self.warm_waited;
            self.warm_waited = true;
            self.apply_warm(wait, cx).await;
        }
        // Between two items: the whole of the console's configuration changes at once.
        let mut actions = self.apply_console();
        self.report_console(cx).await;
        let mut docs = self.documents(item, cx);
        if docs.is_empty() && self.caps.queued() == 0 && actions.is_empty() {
            return Ok(());
        }
        let tally = self.exposure.annotate(&mut docs).await;
        for (name, n) in [
            ("exposure_lookup_failed", tally.failed),
            ("exposure_record_invalid", tally.invalid),
        ] {
            if n > 0 {
                cx.count(name, n);
            }
        }
        cx.count("documents", docs.len() as u64);
        self.clock.begin_item(cx.item_env(item));
        actions.extend(self.evaluate(docs));
        self.clock.end_item();
        let out = self.records(actions, cx);
        cx.gauge("open_alerts", self.engine.open_alerts().len() as f64);
        item.derived.extend(out.into_iter().map(|p| p.derived));
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        self.clock
            .advance_to(cx.tick_floor_ms().saturating_sub(self.tick_lag_ms()));
        self.ticks = self.ticks.saturating_add(1);
        self.clock.begin_tick(NAME, self.ticks);
        if self.warm.is_some() {
            self.apply_warm(false, cx).await;
        }
        let now_ms = self.clock.clock_ms();
        // No event yet, and no floor: the pipeline's clock stands in, the lane's stays unset.
        let now = clock::from_ms(if now_ms == UNSET {
            self.clock.base_ms()
        } else {
            now_ms
        });
        let mut actions = self.apply_console();
        actions.extend(self.engine.tick(now));
        let every = i64::try_from(self.cfg().digests.flush_every_secs)
            .unwrap_or(i64::MAX / 1000)
            .saturating_mul(1000);
        if every > 0 && now_ms != UNSET {
            match self.last_digest_flush_ms {
                None => self.last_digest_flush_ms = Some(now_ms),
                Some(last) if now_ms.saturating_sub(last) >= every => {
                    actions.extend(self.engine.flush_digests());
                    self.last_digest_flush_ms = Some(now_ms);
                }
                Some(_) => {}
            }
        }
        self.clock.end_item();
        self.report_console(cx).await;
        if self.persist.is_some() {
            let (rejected, too_large) = std::mem::take(&mut self.dropped);
            for (name, n) in [
                ("state_writes_rejected", rejected),
                ("state_writes_too_large", too_large),
            ] {
                if n > 0 {
                    cx.count(name, n);
                }
            }
            cx.gauge(
                "state_writes_pending",
                (self.engine.pending_state_writes() + self.staged.len()) as f64,
            );
        }
        let out = self.records(actions, cx);
        cx.gauge("open_alerts", self.engine.open_alerts().len() as f64);
        for p in out {
            cx.emit(p.derived.key.clone(), p.hints, vec![p.derived]);
        }
        Ok(())
    }

    fn before_snapshot(&mut self, checkpoint: u64) {
        if self.persist.is_none() {
            return;
        }
        // Everything written so far: the snapshot holds it until the store does.
        let room = self
            .shared
            .cfg
            .state
            .cache
            .max_pending
            .saturating_sub(self.staged.len());
        let writes = self.engine.take_state_writes(room);
        self.staged
            .extend(writes.into_iter().map(|w| (checkpoint, w)));
    }

    async fn on_checkpoint_committed(&mut self, checkpoint: u64) {
        let Some(p) = self.persist.clone() else {
            return;
        };
        let split = self.staged.partition_point(|(b, _)| *b <= checkpoint);
        if split == 0 {
            return;
        }
        let mut ready: Vec<StateWrite> = self.staged.drain(..split).map(|(_, w)| w).collect();
        // Beyond the per-commit budget: back to the engine, taken again at the next barrier.
        let over = if ready.len() > p.max_writes() {
            ready.split_off(p.max_writes())
        } else {
            Vec::new()
        };
        let mut t = PersistTally::default();
        let mut failed = p.write_all(ready, &mut t).await;
        failed.extend(over);
        if !failed.is_empty() {
            self.engine.requeue_state_writes(failed);
        }
        self.dropped.0 = self.dropped.0.saturating_add(t.rejected);
        self.dropped.1 = self.dropped.1.saturating_add(t.too_large);
        if t.written > 0 || t.too_large > 0 || t.failed > 0 {
            tracing::debug!(
                stage = NAME,
                written = t.written,
                too_large = t.too_large,
                failed = t.failed,
                requeued = t.requeued,
                "alert state written"
            );
        }
    }

    async fn shutdown(&mut self) {
        if let Some(c) = &mut self.console {
            c.withdraw(self.lane.lane).await;
        }
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        let snap = Snapshot {
            format: SNAPSHOT_FORMAT,
            clock_ms: self.clock.clock_ms(),
            ticks: self.ticks,
            engine: self.engine.snapshot(),
            caps: self.caps.clone(),
            state_writes: self.staged.iter().map(|(_, w)| w.clone()).collect(),
            last_digest_flush_ms: self.last_digest_flush_ms,
            console: self.console.as_ref().and_then(console::Console::saved),
        };
        serde_json::to_vec(&snap)
            .map(Some)
            .map_err(|e| StageError::State(format!("alert snapshot: {e}")))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let snap: Snapshot = serde_json::from_slice(snapshot)
            .map_err(|e| StageError::State(format!("alert snapshot: {e}")))?;
        if snap.format != SNAPSHOT_FORMAT {
            return Err(StageError::State(format!(
                "alert snapshot format {} (this build reads {SNAPSHOT_FORMAT})",
                snap.format
            )));
        }
        self.clock.set(snap.clock_ms);
        // The console's rules first: the engine drops the state of a rule it does not have.
        if let (Some(c), Some(saved)) = (self.console.as_mut(), snap.console) {
            let shared = &self.shared;
            c.restore(
                saved,
                &mut self.engine,
                shared.file_pack.as_ref(),
                &shared.engine_cfg,
            );
        }
        let report = self
            .engine
            .restore(snap.engine)
            .map_err(|e| StageError::State(format!("alert engine snapshot: {e}")))?;
        if !report.dropped_rules.is_empty() || !report.rejected_suppressions.is_empty() {
            tracing::warn!(
                stage = NAME,
                dropped_rules = report.dropped_rules.len(),
                rejected_suppressions = report.rejected_suppressions.len(),
                "alert state restored partially (rules changed since the snapshot)"
            );
        }
        self.ticks = snap.ticks;
        self.caps = snap.caps;
        self.last_digest_flush_ms = snap.last_digest_flush_ms;
        self.staged.clear();
        if !snap.state_writes.is_empty() {
            if self.persist.is_some() {
                // Not confirmed written: they go out with the next checkpoint.
                self.engine.requeue_state_writes(snap.state_writes);
            } else {
                tracing::warn!(
                    stage = NAME,
                    writes = snap.state_writes.len(),
                    "alert state writes in the checkpoint, but no state store: kept in memory only"
                );
            }
        }
        Ok(())
    }
}
