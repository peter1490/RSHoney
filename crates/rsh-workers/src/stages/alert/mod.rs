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
//! **Partition.** `Single`: rules that need a global view are part of the default model
//! (first-seen values, sequences keyed by actor across addresses, global deduplication and
//! the global rate cap). The engine runs on the lane clock (event time) and draws alert
//! identifiers from the item's deterministic environment, so a replay or a restart produces
//! the same identifiers and keys.

mod caps;
mod clock;
mod view;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_alert::{
    Alert, AlertAction, Engine, EngineConfig, EngineSnapshot, MemoryStateStore, RulePack,
};
use rsh_core::Severity;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::WorkerError;
use crate::item::{ItemKind, WorkItem, caps as capability};
use crate::partition::{Partition, PartitionHints};
use crate::records::{
    AlertAction as RecordAction, AlertRecord, AlertState, Derived, DerivedRecord, SessionPhase,
};
use crate::stage::{
    FailurePolicy, LaneInfo, PassThrough, Stage, StageContext, StageError, StageRegistration,
    StageSpec,
};
use crate::stages::sessionise::activity_time;

use self::caps::{Capped, Caps, Pending};
use self::clock::{LaneEnv, UNSET};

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
    /// On a tick the lane clock advances to at least `now` minus this.
    pub tick_lag_secs: u64,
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
        }
    }
}

/// Upper bounds accepted for the stage's own limits (configuration mistakes, not policy).
const MAX_CAP: u64 = 1_000_000;
const MAX_QUEUE: usize = 1_000_000;
const MAX_TEXT: usize = 65_536;
const MAX_DOCS: usize = 4096;

impl AlertStageConfig {
    fn validate(&self, pack: Option<&RulePack>) -> Result<(), String> {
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
        if self.rules_file.is_none() && self.engine_file.is_some() {
            return Err("engine_file is set but rules_file is not".into());
        }
        Ok(())
    }
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// What every lane shares.
struct Shared {
    cfg: AlertStageConfig,
    pack: RulePack,
    engine_cfg: EngineConfig,
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: AlertStageConfig = setup.parse_config()?;
        let fail = |m: String| WorkerError::setup(NAME, m);
        let Some(rules_file) = cfg.rules_file.clone() else {
            cfg.validate(None).map_err(fail)?;
            tracing::warn!(
                stage = NAME,
                "no rules_file configured: no rule is loaded, the alert stage raises nothing"
            );
            let factory = |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(PassThrough))
            };
            return Ok(Arc::new(factory) as Arc<dyn crate::stage::LaneFactory>);
        };
        let pack = RulePack::from_yaml(&read(&rules_file).map_err(fail)?)
            .map_err(|e| fail(format!("{}: {e}", rules_file.display())))?;
        let engine_cfg = match &cfg.engine_file {
            Some(p) => EngineConfig::from_yaml(&read(p).map_err(fail)?)
                .map_err(|e| fail(format!("{}: {e}", p.display())))?,
            None => EngineConfig::default(),
        };
        cfg.validate(Some(&pack)).map_err(fail)?;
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
        let shared = Arc::new(Shared {
            cfg,
            pack,
            engine_cfg,
        });
        let env = setup.env.clone();
        let factory = move |lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            let clock = Arc::new(LaneEnv::new(env.clone()));
            let engine = Engine::with_config(
                shared.pack.clone(),
                Box::new(MemoryStateStore::default()),
                clock.clone(),
                shared.engine_cfg.clone(),
            )
            .map_err(|e| WorkerError::setup(NAME, format!("engine configuration: {e}")))?;
            Ok(Box::new(AlertStage {
                shared: shared.clone(),
                engine,
                clock,
                caps: Caps::default(),
                ticks: 0,
                lane,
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
}

/// The stage instance of one lane.
struct AlertStage {
    shared: Arc<Shared>,
    engine: Engine,
    clock: Arc<LaneEnv>,
    caps: Caps,
    ticks: u64,
    #[allow(dead_code)]
    lane: LaneInfo,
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

/// The record of an engine action on `alert`.
fn record_of(alert: &Alert, action: &str, t: &TextLimits) -> AlertRecord {
    let e = &alert.entities;
    let join =
        |set: &std::collections::BTreeSet<String>| listed(set.iter(), t.max_listed).join(", ");
    let mut reasons = vec![
        format!("alert_id: {}", alert.id),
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
    if let Some(p) = &alert.previous_alert {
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
    AlertRecord {
        rule: clean(&alert.rule_id, 128),
        severity: severity_of(alert.severity),
        title: clean(&alert.title, t.max_title_chars),
        dedup_key: clean(&alert.dedup_key, 256),
        sessions: listed(e.session.iter(), t.max_listed),
        actors: listed(e.actor.iter(), t.max_listed),
        reasons: reasons
            .iter()
            .map(|r| clean(r, t.max_reason_chars))
            .collect(),
        alert_id: Some(clean(&alert.id, 64)),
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
        docs
    }

    /// Turns engine actions into records, through the caps. Returns the records to emit.
    fn records(&mut self, actions: Vec<AlertAction>, cx: &StageContext<'_>) -> Vec<Pending> {
        let emit = self.cfg().emit.clone();
        let text = self.cfg().text.clone();
        let mut new = Vec::new();
        let mut suppressed = 0u64;
        for a in actions {
            let (alert, action, key) = match &a {
                AlertAction::Opened { alert, .. } if emit.opened => {
                    (alert, "opened", format!("alert:{}:opened", alert.id))
                }
                AlertAction::Updated {
                    alert,
                    renotified: true,
                    ..
                } if emit.renotified => (
                    alert,
                    "renotified",
                    format!("alert:{}:renotified:{}", alert.id, alert.notifications),
                ),
                AlertAction::Updated {
                    alert,
                    renotified: false,
                    ..
                } if emit.updated => (
                    alert,
                    "updated",
                    format!("alert:{}:updated:{}", alert.id, alert.count),
                ),
                AlertAction::Closed { alert, .. } if emit.closed => {
                    (alert, "closed", format!("alert:{}:closed", alert.id))
                }
                AlertAction::Suppressed { .. } => {
                    suppressed = suppressed.saturating_add(1);
                    continue;
                }
                _ => continue,
            };
            if action == "opened" {
                cx.count("alerts_opened", 1);
            }
            let rec = record_of(alert, action, &text);
            let severity = rec.severity;
            new.push((
                alert.rule_id.clone(),
                severity,
                hints_of(alert),
                Derived::published(key, DerivedRecord::Alert(rec)),
            ));
        }
        if suppressed > 0 {
            cx.count("firings_suppressed", suppressed);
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
        let docs = self.documents(item, cx);
        if docs.is_empty() && self.caps.queued() == 0 {
            return Ok(());
        }
        cx.count("documents", docs.len() as u64);
        self.clock.begin_item(cx.item_env(item));
        let actions = self.evaluate(docs);
        self.clock.end_item();
        let out = self.records(actions, cx);
        cx.gauge("open_alerts", self.engine.open_alerts().len() as f64);
        item.derived.extend(out.into_iter().map(|p| p.derived));
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        let floor = self.clock.base_ms().saturating_sub(self.tick_lag_ms());
        self.clock.advance_to(floor);
        self.ticks = self.ticks.saturating_add(1);
        self.clock.begin_tick(NAME, self.ticks);
        let now = clock::from_ms(self.clock.clock_ms());
        let actions = self.engine.tick(now);
        self.clock.end_item();
        let out = self.records(actions, cx);
        cx.gauge("open_alerts", self.engine.open_alerts().len() as f64);
        for p in out {
            cx.emit(p.derived.key.clone(), p.hints, vec![p.derived]);
        }
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        let snap = Snapshot {
            format: SNAPSHOT_FORMAT,
            clock_ms: self.clock.clock_ms(),
            ticks: self.ticks,
            engine: self.engine.snapshot(),
            caps: self.caps.clone(),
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
        Ok(())
    }
}
