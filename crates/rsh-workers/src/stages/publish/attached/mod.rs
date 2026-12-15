//! The attached `publish` stage (docs/06 §9): the adapter to rsh-publish. Compiled with the
//! feature `stage-publish`; see `../README.md`.
//!
//! * **Consumes** `Indicator` and `Alert` records on items and carriers, closed `Session`
//!   records (their source address becomes a candidate), and the `malware` stage's analysis
//!   findings (verdicts). Every event teaches the observation tables (`observe.rs`).
//! * **Decides** with the global policy (`policy.rs`: own estate, deny list, honeytokens,
//!   internal identifiers, the observation rule, exposure, confidence, ageing), then per
//!   destination (TLP ceiling, rsh-publish feed guard rails, the publication cursor, the rate
//!   cap, the outbox bound). Every decision is a `Custom { kind: "publication" }` record with a
//!   content key.
//! * **Delivers** through rsh-publish's `DeliveryEngine` (one per destination), only after the
//!   checkpoint holding the decision has committed (`outbox.rs`). `process` never waits on the
//!   network: submission only enqueues into bounded lanes.
//! * **Partition `Single`**: one lane holds the cursor, the observation tables and the rate
//!   windows, so they are global and one snapshot.

mod bounded;
mod config;
mod observe;
mod outbox;
mod policy;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_base::{BoxFuture, Env};
use rsh_publish::delivery::{
    DeliveryEngine, DeliveryLog, DestinationSpec, MemoryDeadLetters, MemoryDeliveryLog, Outcome,
};
use rsh_publish::opsec::OpsecPolicy;
use rsh_publish::sink::ItemKind;
use rsh_publish::{
    AlertEnvelope, DeliveryItem, FeedCompiler, IndicatorCandidate, SecretRef, SecretResolver,
    SecretString, Sink, Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use config::{ItemClass, PublishStageConfig};
use observe::Observations;
use outbox::{Delivery, Entry, OutboxState, Tracker};
use policy::{Global, Proposal};

use bounded::Bounded;

use crate::error::WorkerError;
use crate::item::WorkItem;
use crate::metrics::Metrics;
use crate::partition::{Partition, PartitionHints};
use crate::records::{
    AlertRecord, CustomRecord, Derived, DerivedRecord, IndicatorRecord, SessionPhase,
};
use crate::stage::{
    FailurePolicy, LaneInfo, Stage, StageContext, StageError, StageRegistration, StageSpec,
};

/// Stage name.
pub const NAME: &str = "publish";

/// Record kind of every decision and delivery record.
const KIND: &str = "publication";

/// Snapshot format version.
const SNAPSHOT_VERSION: u32 = 1;

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "publication: policy, TLP and opsec filters, commit-aware delivery through rsh-publish",
    needs: &[],
    produces: &[],
    after: &["malware"],
    before: &[],
    partition: Partition::Single,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: true,
    placeholder: false,
};

/// A destination ready to use.
struct Dest {
    name: String,
    cfg: config::DestinationConfig,
    compiler: Option<Arc<FeedCompiler>>,
    opsec: OpsecPolicy,
    sink: Option<Arc<dyn Sink>>,
}

struct Shared {
    cfg: PublishStageConfig,
    dests: Vec<Dest>,
    scanner: Option<Arc<rsh_honeytoken::Scanner>>,
    ledger: Option<Arc<MemoryDeliveryLog>>,
    log: Arc<dyn DeliveryLog>,
    dead: Arc<MemoryDeadLetters>,
    metrics: Arc<Metrics>,
    env: Arc<dyn Env>,
    /// Destinations exist and this is not a configuration check.
    live: bool,
}

/// Resolves `SecretRef("name")` from the environment variable `<prefix><NAME>`.
struct EnvSecrets {
    prefix: Option<String>,
}

impl SecretResolver for EnvSecrets {
    fn resolve<'a>(
        &'a self,
        reference: &'a SecretRef,
    ) -> BoxFuture<'a, Result<SecretString, rsh_publish::secret::SecretError>> {
        let r = (|| {
            let prefix = self.prefix.as_ref()?;
            let name = &reference.0;
            if name.is_empty()
                || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return None;
            }
            let var = format!("{prefix}{}", name.to_ascii_uppercase());
            std::env::var(var).ok().map(SecretString::new)
        })()
        .ok_or_else(|| rsh_publish::secret::SecretError::NotFound(reference.clone()));
        Box::pin(async move { r })
    }
}

fn load_scanner(
    cfg: &config::HoneytokenFiles,
    env: Arc<dyn Env>,
) -> Result<Option<rsh_honeytoken::Scanner>, WorkerError> {
    let (Some(keys), Some(kinds)) = (&cfg.keyring_file, &cfg.kinds_file) else {
        if cfg.keyring_file.is_some() || cfg.kinds_file.is_some() {
            return Err(WorkerError::setup(
                NAME,
                "honeytokens: keyring_file and kinds_file go together",
            ));
        }
        return Ok(None);
    };
    let read = |p: &std::path::PathBuf| {
        std::fs::read_to_string(p)
            .map_err(|e| WorkerError::setup(NAME, format!("{}: {e}", p.display())))
    };
    let entries: Vec<rsh_honeytoken::KeyEntry> = serde_yaml_ng::from_str(&read(keys)?)
        .map_err(|e| WorkerError::setup(NAME, format!("honeytoken keyring: {e}")))?;
    let specs: Vec<rsh_honeytoken::KindSpec> = serde_yaml_ng::from_str(&read(kinds)?)
        .map_err(|e| WorkerError::setup(NAME, format!("honeytoken kinds: {e}")))?;
    let ring = rsh_honeytoken::Keyring::new(entries)
        .map_err(|e| WorkerError::setup(NAME, format!("honeytoken keyring: {e}")))?;
    let minter =
        rsh_honeytoken::Minter::from_specs(ring, &specs, rsh_honeytoken::MinterConfig::default())
            .map_err(|e| WorkerError::setup(NAME, format!("honeytoken kinds: {e}")))?;
    Ok(Some(minter.scanner(env)))
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: PublishStageConfig = setup.parse_config()?;
        let prepared = cfg.validate()?;
        if prepared.is_empty() {
            tracing::warn!(
                stage = NAME,
                "no destination configured: nothing is published"
            );
        }
        let scanner = match setup.services.get::<Arc<rsh_honeytoken::Scanner>>() {
            Some(s) => Some(s),
            None => load_scanner(&cfg.honeytokens, setup.env.clone())?.map(Arc::new),
        };
        let resolver: Arc<dyn SecretResolver> =
            match setup.services.get::<Arc<dyn SecretResolver>>() {
                Some(r) => r,
                None => Arc::new(EnvSecrets {
                    prefix: cfg.secret_env_prefix.clone(),
                }),
            };
        let mut dests = Vec::new();
        for p in prepared {
            // Building a sink validates it (URL policy, templates, directory) and opens nothing.
            let sink = p
                .cfg
                .sink
                .build(resolver.clone(), setup.env.clone())
                .map_err(|e| WorkerError::setup(NAME, format!("{}: {e}", p.name)))?;
            let mut opsec = p.cfg.opsec.clone();
            opsec.sensor_networks.extend(
                cfg.own
                    .networks
                    .iter()
                    .map(|n| rsh_publish::net::Cidr::new(*n)),
            );
            opsec
                .sensitive_strings
                .extend(cfg.own.identifiers.iter().cloned());
            dests.push(Dest {
                name: p.name,
                cfg: p.cfg,
                compiler: p.compiler,
                opsec,
                sink: (!setup.check_only).then_some(sink),
            });
        }
        let ledger = setup.services.get::<Arc<MemoryDeliveryLog>>();
        let log: Arc<dyn DeliveryLog> = match &ledger {
            Some(l) => l.clone(),
            None => Arc::new(MemoryDeliveryLog::new(cfg.delivery.log_capacity)),
        };
        let live = !dests.is_empty() && !setup.check_only;
        let shared = Arc::new(Shared {
            dead: Arc::new(MemoryDeadLetters::new(cfg.delivery.dead_letter_capacity)),
            cfg,
            dests,
            scanner,
            ledger,
            log,
            metrics: setup.metrics.clone(),
            env: setup.env.clone(),
            live,
        });
        Ok(Arc::new(
            move |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(Publish::new(shared.clone())))
            },
        ) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// A candidate waiting for a malware verdict.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Parked {
    indicator_type: String,
    value: String,
    confidence: f64,
    expires_ms: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    clock_ms: i64,
    obs: Observations,
    outbox: OutboxState,
    awaiting: Bounded<String, Vec<Parked>>,
}

/// The stage instance (one lane: the partition is `Single`).
struct Publish {
    shared: Arc<Shared>,
    obs: Observations,
    outbox: OutboxState,
    awaiting: Bounded<String, Vec<Parked>>,
    /// Lane time: the latest event or session time seen, ms.
    clock_ms: i64,
    delivery: Option<Delivery>,
}

fn hash_id(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0x1f]);
    }
    hex::encode(h.finalize())
        .get(..24)
        .unwrap_or_default()
        .to_owned()
}

fn ts(ms: i64) -> Timestamp {
    Timestamp::from_unix_millis(ms)
}

fn severity(s: rsh_core::Severity) -> rsh_publish::Severity {
    use rsh_core::Severity as C;
    use rsh_publish::Severity as P;
    match s {
        C::Informational => P::Informational,
        C::Low => P::Low,
        C::Medium => P::Medium,
        C::High => P::High,
        C::Critical => P::Critical,
    }
}

fn reason_counter(reason: &str) -> String {
    let r: String = reason
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(48)
        .collect();
    format!("refused_{r}")
}

/// What one item asks the stage to decide.
enum Ask {
    Indicator(Parked, usize),
    Alert(Box<AlertRecord>, usize),
}

/// A decision before it becomes a record.
struct Decision {
    key: String,
    body: serde_json::Value,
}

impl Publish {
    fn new(shared: Arc<Shared>) -> Self {
        let limits = &shared.cfg.limits;
        Self {
            obs: Observations::new(limits),
            outbox: OutboxState::new(limits),
            awaiting: Bounded::new(limits.max_awaiting),
            clock_ms: 0,
            delivery: None,
            shared,
        }
    }

    fn cfg(&self) -> &PublishStageConfig {
        &self.shared.cfg
    }

    fn ensure_started(&mut self) {
        if self.delivery.is_some() || !self.shared.live {
            return;
        }
        let tracker = Arc::new(Tracker::new(self.shared.log.clone()));
        let mut engines = BTreeMap::new();
        for d in &self.shared.dests {
            let Some(sink) = &d.sink else {
                continue;
            };
            let spec = DestinationSpec {
                sink: sink.clone(),
                opsec: d.opsec.clone(),
                policy: d.cfg.lane.clone(),
                min_severity: None,
                kinds: None,
            };
            let engine = DeliveryEngine::start(
                vec![spec],
                self.shared.env.clone(),
                tracker.clone(),
                self.shared.dead.clone(),
            );
            engines.insert(d.name.clone(), engine);
        }
        self.delivery = Some(Delivery::new(
            engines,
            tracker,
            self.shared.metrics.clone(),
            self.shared.env.clone(),
            self.shared.cfg.delivery.clone(),
        ));
    }

    fn awaiting_len(&self) -> usize {
        self.awaiting.iter().map(|(_, v)| v.len()).sum()
    }

    fn refusal(
        &self,
        origin: &str,
        dest: Option<&str>,
        subject: &str,
        what: &str,
        reason: &str,
    ) -> Option<Decision> {
        if !self.cfg().policy.record_refusals {
            return None;
        }
        let h = hash_id(&[origin, dest.unwrap_or("*"), subject, reason]);
        Some(Decision {
            key: format!("{KIND}:{h}:refused"),
            body: json!({
                "decision": "refused",
                "reason": reason,
                "destination": dest,
                "item": what,
                // The value itself is not recorded for a refusal: it may be our own estate,
                // a honeytoken or credential material.
                "subject_sha256": hex::encode(Sha256::digest(subject.as_bytes())),
            }),
        })
    }

    fn admit(&mut self, dest: &Dest) -> Result<(), &'static str> {
        let clock = self.clock_ms;
        let window =
            i64::try_from(dest.cfg.rate.window_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        let slot = self
            .outbox
            .rate
            .entry(dest.name.clone())
            .or_insert((clock, 0));
        if clock.saturating_sub(slot.0) >= window || clock < slot.0 {
            *slot = (clock, 0);
        }
        if slot.1 >= dest.cfg.rate.max_items {
            return Err("rate_capped");
        }
        if self.outbox.len() >= self.cfg().limits.max_outbox {
            return Err("outbox_full");
        }
        if let Some(s) = self.outbox.rate.get_mut(&dest.name) {
            s.1 = s.1.saturating_add(1);
        }
        Ok(())
    }

    fn indicator(
        &mut self,
        p: Parked,
        origin: &str,
        now_ms: i64,
        out: &mut Vec<Decision>,
        cx: &StageContext<'_>,
    ) {
        let shared = self.shared.clone();
        if !shared
            .dests
            .iter()
            .any(|d| d.cfg.items.contains(&ItemClass::Indicators))
        {
            return;
        }
        let subject = format!("{}:{}", p.indicator_type, p.value);
        let value = match policy::to_value(&p.indicator_type, &p.value) {
            Ok(v) => v,
            Err(r) => {
                cx.count(&reason_counter(r), 1);
                out.extend(self.refusal(origin, None, &subject, "indicator", r));
                return;
            }
        };
        let proposal = Proposal {
            value,
            confidence: p.confidence,
            expires_ms: p.expires_ms,
        };
        let scanner = shared.scanner.as_deref();
        let e = match policy::evaluate(&shared.cfg, &self.obs, scanner, &proposal, now_ms) {
            Global::Refused(r) => {
                cx.count(&reason_counter(r), 1);
                out.extend(self.refusal(origin, None, &subject, "indicator", r));
                return;
            }
            Global::Awaiting(sha) => {
                if self.awaiting_len() >= shared.cfg.limits.max_awaiting {
                    cx.count("refused_awaiting_capacity", 1);
                    out.extend(self.refusal(
                        origin,
                        None,
                        &subject,
                        "indicator",
                        "awaiting_capacity",
                    ));
                } else {
                    cx.count("awaiting_verdict", 1);
                    if let Some(list) = self.awaiting.entry_or(sha, Vec::new) {
                        list.push(p);
                    }
                }
                return;
            }
            Global::Eligible(e) => e,
        };
        for dest in &shared.dests {
            if !dest.cfg.items.contains(&ItemClass::Indicators) {
                continue;
            }
            let Some(compiler) = dest.compiler.as_ref() else {
                continue;
            };
            let name = dest.name.as_str();
            if e.tlp > dest.cfg.max_tlp {
                cx.count("refused_tlp_exceeds", 1);
                out.extend(self.refusal(origin, Some(name), &subject, "indicator", "tlp_exceeds"));
                continue;
            }
            let cand = IndicatorCandidate {
                indicator: e.value.clone(),
                confidence: e.confidence,
                first_seen: ts(e.first_ms),
                last_seen: ts(e.last_ms),
                expires: Some(ts(e.expires_ms)),
                source_class: e.source_class,
                tags: std::iter::once(format!("tlp:{}", e.tlp.as_str())).collect(),
                evidence: e.evidence.clone(),
            };
            let report = compiler.compile_at(&[cand], ts(now_ms));
            let entry = match (
                report.rejected.first(),
                report.feed.entries.into_iter().next(),
            ) {
                (Some(r), _) => {
                    let code = format!("feed_{}", r.reason.code());
                    cx.count(&reason_counter(&code), 1);
                    out.extend(self.refusal(origin, Some(name), &subject, "indicator", &code));
                    continue;
                }
                (None, Some(entry)) => entry,
                (None, None) => {
                    cx.count("refused_feed_dropped", 1);
                    out.extend(self.refusal(
                        origin,
                        Some(name),
                        &subject,
                        "indicator",
                        "feed_dropped",
                    ));
                    continue;
                }
            };
            let key = entry.key();
            let cursor = format!("{name}|{key}");
            if self
                .outbox
                .published
                .get(&cursor)
                .is_some_and(|exp| *exp > now_ms)
            {
                cx.count("refused_already_published", 1);
                out.extend(self.refusal(
                    origin,
                    Some(name),
                    &subject,
                    "indicator",
                    "already_published",
                ));
                continue;
            }
            if let Err(r) = self.admit(dest) {
                cx.count(&reason_counter(r), 1);
                out.extend(self.refusal(origin, Some(name), &subject, "indicator", r));
                continue;
            }
            let expires = entry.expires.unix_millis();
            let id = format!("pub-{}", hash_id(&[name, &key, &expires.to_string()]));
            self.outbox.published.insert(cursor, expires);
            let feed_id = compiler.policy().feed_id.clone();
            let body = json!({
                "type": "indicator",
                "publication_id": id,
                "feed_id": feed_id,
                "tlp": e.tlp.as_str(),
                "entry": entry,
            });
            self.outbox.stage(
                id.clone(),
                name.to_owned(),
                DeliveryItem {
                    id: id.clone(),
                    kind: ItemKind::Feed,
                    severity: None,
                    body,
                },
            );
            cx.count("accepted", 1);
            out.push(Decision {
                key: format!("{KIND}:{id}"),
                body: json!({
                    "decision": "accepted",
                    "publication_id": id,
                    "destination": name,
                    "item": "indicator",
                    "indicator": { "kind": e.value.kind().as_str(), "value": e.value.value_string() },
                    "basis": e.basis,
                    "tlp": e.tlp.as_str(),
                    "confidence": e.confidence,
                    "sessions": e.sessions,
                    "expires_ms": expires,
                    "feed_id": feed_id,
                }),
            });
        }
    }

    fn alert(
        &mut self,
        a: &AlertRecord,
        origin: &str,
        now_ms: i64,
        event: Option<&rsh_core::Event>,
        out: &mut Vec<Decision>,
        cx: &StageContext<'_>,
    ) {
        let shared = self.shared.clone();
        let cfg = &shared.cfg;
        let subject = format!("alert:{}", a.dedup_key);
        let tlp = if a.sessions.is_empty() {
            cfg.policy.tlp.unknown
        } else {
            policy::tlp_of(
                cfg,
                a.sessions
                    .iter()
                    .map(|s| self.obs.sessions.get(s).and_then(|o| o.exposure)),
            )
        };
        let sev = severity(a.severity);
        let terms = self.obs.scrub_terms();
        let scanner = shared.scanner.as_deref();
        for dest in &shared.dests {
            if !dest.cfg.items.contains(&ItemClass::Alerts) {
                continue;
            }
            let name = dest.name.as_str();
            if tlp > dest.cfg.max_tlp {
                cx.count("refused_tlp_exceeds", 1);
                out.extend(self.refusal(origin, Some(name), &subject, "alert", "tlp_exceeds"));
                continue;
            }
            if dest.cfg.min_severity.is_some_and(|m| sev < m) {
                cx.count("refused_below_severity", 1);
                out.extend(self.refusal(origin, Some(name), &subject, "alert", "below_severity"));
                continue;
            }
            let cursor = format!("{name}|{subject}");
            if self.outbox.published.contains(&cursor) {
                cx.count("refused_already_published", 1);
                out.extend(self.refusal(
                    origin,
                    Some(name),
                    &subject,
                    "alert",
                    "already_published",
                ));
                continue;
            }
            if let Err(r) = self.admit(dest) {
                cx.count(&reason_counter(r), 1);
                out.extend(self.refusal(origin, Some(name), &subject, "alert", r));
                continue;
            }
            let id = format!("pub-{}", hash_id(&[name, &subject]));
            self.outbox.published.insert(cursor, i64::MAX);
            let s = |t: &str| policy::scrub(cfg, &terms, scanner, t);
            let reasons: Vec<String> = a.reasons.iter().take(16).map(|r| s(r)).collect();
            let events = match (cfg.policy.alert_events, event) {
                (true, Some(ev)) => serde_json::to_value(ev).ok().into_iter().collect(),
                _ => Vec::new(),
            };
            let envelope = AlertEnvelope {
                alert_id: id.clone(),
                rule_id: s(&a.rule),
                severity: sev,
                title: s(&a.title),
                summary: (!reasons.is_empty()).then(|| reasons.join("; ")),
                created: ts(now_ms),
                link: None,
                tags: vec![format!("tlp:{}", tlp.as_str())],
                actor: None,
                events,
                indicators: Vec::new(),
            };
            self.outbox
                .stage(id.clone(), name.to_owned(), envelope.to_item());
            cx.count("accepted", 1);
            out.push(Decision {
                key: format!("{KIND}:{id}"),
                body: json!({
                    "decision": "accepted",
                    "publication_id": id,
                    "destination": name,
                    "item": "alert",
                    "rule": a.rule,
                    "severity": sev,
                    "tlp": tlp.as_str(),
                    "sessions": a.sessions.iter().take(16).collect::<Vec<_>>(),
                }),
            });
        }
    }

    fn settle(&mut self, cx: &mut StageContext<'_>) {
        let Some(d) = self.delivery.as_ref() else {
            return;
        };
        let settled = d.pump(&mut self.outbox, false);
        for (e, what) in settled
            .delivered
            .into_iter()
            .map(|e| (e, "delivered"))
            .chain(settled.abandoned.into_iter().map(|e| (e, "abandoned")))
        {
            cx.count(what, 1);
            let key = format!("{KIND}:{}:{what}", e.id);
            let rec = DerivedRecord::Custom(CustomRecord {
                kind: KIND.to_owned(),
                body: delivery_body(&e, what),
            });
            cx.emit(
                key.clone(),
                PartitionHints::default(),
                vec![Derived::stored(key, rec)],
            );
        }
        cx.gauge("outbox", self.outbox.len() as f64);
        cx.gauge("awaiting", self.awaiting_len() as f64);
    }
}

fn delivery_body(e: &Entry, what: &str) -> serde_json::Value {
    // Deterministic: no times, no attempt counts (a replay writes the same body).
    json!({
        "decision": what,
        "publication_id": e.id,
        "destination": e.dest,
    })
}

/// The time of an item: its event, or the latest session or finding time it carries.
fn item_time(item: &WorkItem) -> Option<i64> {
    if let Some(ev) = item.event.as_ref() {
        return Some(ev.timestamp.unix_millis());
    }
    item.derived
        .iter()
        .filter_map(|d| match &d.record {
            DerivedRecord::Session(s) => Some(s.summary.last_seen.unix_millis()),
            DerivedRecord::Finding(f) => Some(f.detected_at.unix_millis()),
            _ => None,
        })
        .max()
}

fn parked(r: &IndicatorRecord) -> Parked {
    Parked {
        indicator_type: r.indicator_type.chars().take(32).collect(),
        value: r.value.chars().take(2048).collect(),
        confidence: r.confidence,
        expires_ms: r.expires_at.map(|t| t.unix_millis()),
    }
}

#[async_trait]
impl Stage for Publish {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if !self.shared.live {
            return Ok(());
        }
        self.ensure_started();
        let shared = self.shared.clone();
        let cfg = &shared.cfg;
        if let Some(ev) = item.event.as_ref() {
            self.clock_ms = self.clock_ms.max(ev.timestamp.unix_millis());
            self.obs.event(cfg, ev);
        }
        let mut released = Vec::new();
        let mut unavailable = Vec::new();
        for d in &item.derived {
            match &d.record {
                DerivedRecord::Session(s) => {
                    self.clock_ms = self.clock_ms.max(s.summary.last_seen.unix_millis());
                    self.obs.session(cfg, &s.summary);
                }
                DerivedRecord::Finding(f) => {
                    if let Some((sha, verdict)) = self.obs.finding(f)
                        && let Some(list) = self.awaiting.remove(&sha)
                    {
                        if verdict {
                            released.extend(list);
                        } else {
                            unavailable.extend(list);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut asks = Vec::new();
        for (i, d) in item.derived.iter().enumerate() {
            if d.key.starts_with("publication:") || d.key.contains("/publish/") {
                continue;
            }
            match &d.record {
                DerivedRecord::Indicator(r) => asks.push(Ask::Indicator(parked(r), i)),
                DerivedRecord::Alert(a) => asks.push(Ask::Alert(Box::new(a.clone()), i)),
                DerivedRecord::Session(s)
                    if s.phase == SessionPhase::Closed && cfg.policy.session_addresses =>
                {
                    if let Some(ip) = s.summary.source.ip.as_ref() {
                        asks.push(Ask::Indicator(
                            Parked {
                                indicator_type: "address".into(),
                                value: ip.chars().take(64).collect(),
                                confidence: cfg.policy.session_address_confidence,
                                expires_ms: None,
                            },
                            i,
                        ));
                    }
                }
                _ => {}
            }
        }
        // Decisions are made at the item's own time, so that they do not depend on the order
        // in which items from different upstream lanes reach this one.
        let now_ms = item_time(item).unwrap_or(self.clock_ms);
        let mut out = Vec::new();
        let key = item.key.clone();
        for p in released {
            let origin = format!("{key}#released#{}:{}", p.indicator_type, p.value);
            self.indicator(p, &origin, now_ms, &mut out, cx);
        }
        for p in unavailable {
            let subject = format!("{}:{}", p.indicator_type, p.value);
            cx.count("refused_verdict_unavailable", 1);
            out.extend(self.refusal(
                &format!("{key}#unavailable"),
                None,
                &subject,
                "indicator",
                "verdict_unavailable",
            ));
        }
        let event = item.event.clone();
        for ask in asks {
            match ask {
                Ask::Indicator(p, i) => {
                    self.indicator(p, &format!("{key}#{i}"), now_ms, &mut out, cx)
                }
                Ask::Alert(a, i) => self.alert(
                    &a,
                    &format!("{key}#{i}"),
                    now_ms,
                    event.as_ref(),
                    &mut out,
                    cx,
                ),
            }
        }
        let mut seen = BTreeSet::new();
        for d in out {
            if !seen.insert(d.key.clone()) {
                continue;
            }
            item.derived.push(Derived::stored(
                d.key,
                DerivedRecord::Custom(CustomRecord {
                    kind: KIND.to_owned(),
                    body: d.body,
                }),
            ));
        }
        self.settle(cx);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        if !self.shared.live {
            return Ok(());
        }
        self.ensure_started();
        self.settle(cx);
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        if !self.shared.live {
            return Ok(None);
        }
        let mut outbox = self.outbox.clone();
        if let Some(d) = self.delivery.as_ref() {
            for id in d.delivered_unsettled() {
                if outbox.in_flight.remove(&id).is_some() {
                    outbox.delivered.insert(id, ());
                }
            }
            d.mark(self.outbox.next_seq);
        }
        let snap = Snapshot {
            version: SNAPSHOT_VERSION,
            clock_ms: self.clock_ms,
            obs: self.obs.clone(),
            outbox,
            awaiting: self.awaiting.clone(),
        };
        serde_json::to_vec(&snap)
            .map(Some)
            .map_err(|e| StageError::State(e.to_string()))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        if !self.shared.live {
            return Ok(());
        }
        let snap: Snapshot =
            serde_json::from_slice(snapshot).map_err(|e| StageError::State(e.to_string()))?;
        if snap.version != SNAPSHOT_VERSION {
            return Err(StageError::State(format!(
                "publish snapshot version {} is not {SNAPSHOT_VERSION}",
                snap.version
            )));
        }
        let limits = &self.shared.cfg.limits;
        self.clock_ms = snap.clock_ms;
        self.obs = snap.obs;
        self.obs.set_limits(limits);
        self.outbox = snap.outbox;
        self.outbox.set_limits(limits);
        self.awaiting = snap.awaiting;
        self.awaiting.set_cap(limits.max_awaiting);
        // A ledger shared with the previous run closes the window between a delivery and
        // the next checkpoint: what it shows delivered is not sent again.
        let delivered_elsewhere: BTreeSet<String> = self
            .shared
            .ledger
            .as_ref()
            .map(|l| {
                l.records()
                    .into_iter()
                    .filter(|r| r.outcome == Outcome::Delivered)
                    .flat_map(|r| r.items)
                    .collect()
            })
            .unwrap_or_default();
        self.outbox.restored(&delivered_elsewhere);
        Ok(())
    }

    async fn shutdown(&mut self) {
        if let Some(mut d) = self.delivery.take() {
            d.close(&mut self.outbox).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::config::Tlp;
    use super::*;

    #[test]
    fn ids_are_stable_and_short() {
        let a = hash_id(&["x", "y"]);
        assert_eq!(a, hash_id(&["x", "y"]));
        assert_ne!(a, hash_id(&["xy", ""]));
        assert_eq!(a.len(), 24);
    }

    #[test]
    fn tlp_orders_from_clear_to_red() {
        assert!(
            Tlp::Clear < Tlp::Green && Tlp::Amber < Tlp::AmberStrict && Tlp::AmberStrict < Tlp::Red
        );
    }
}
