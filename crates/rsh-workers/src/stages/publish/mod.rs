//! The `publish` stage (docs/06 §9): the adapter to rsh-publish; see `README.md` in this
//! directory.
//!
//! * **Consumes** `Indicator` and `Alert` records on items and carriers, closed `Session`
//!   records (their source address becomes a candidate), and the `malware` stage's analysis
//!   findings (verdicts). Every event teaches the observation tables (`observe.rs`).
//! * **Decides** with the global policy (`policy.rs`: own estate, deny list, honeytokens,
//!   internal identifiers, the observation rule, exposure, confidence, ageing), then per
//!   destination (TLP ceiling, rsh-publish feed guard rails, the publication cursor, the rate
//!   cap, the outbox bound). Every decision is a typed `Publication` record with a content
//!   key.
//! * **Delivers** through rsh-publish's `DeliveryEngine` (one per destination), only after the
//!   checkpoint holding the decision has committed (`outbox.rs`, through the pipeline's
//!   `on_checkpoint_committed` hook). `process` never waits on the network: submission only
//!   enqueues into bounded lanes. Deliveries are recorded in a [`DeliveryLedger`] when
//!   `Services` holds one (rsh-store's keyed documents in the binary), so a restart does not
//!   resend what was delivered after the last checkpoint.
//! * **Partition `Single`**: one lane holds the cursor, the observation tables and the rate
//!   windows, so they are global and one snapshot.

mod bounded;
mod config;
mod console;
mod ledger;
mod observe;
mod outbox;
pub mod package;
mod policy;

pub use self::config::PublishStageConfig;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_base::{BoxFuture, Env};
use rsh_publish::delivery::{
    DeadLetterStore, DeliveryEngine, DeliveryLog, DeliveryRecord, DestinationSpec,
    FileDeadLetterConfig, FileDeadLetters, FileDeliveryLog, FileLogConfig, MemoryDeadLetters,
    MemoryDeliveryLog, Outcome,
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

pub use self::ledger::{DeliveryLedger, LedgerStats, StoreDeliveryLedger};
pub use self::package::{PackageConfig, load_signer};
use config::ItemClass;
use observe::Observations;
use outbox::{Delivery, Entry, Gate, GatedSink, Indicator, OutboxState, Tracker};
use policy::{Global, Proposal};

use bounded::Bounded;
pub use console::{Screen, Verdict};

use crate::console::ConsoleFeed;
use crate::error::WorkerError;
use crate::item::WorkItem;
use crate::partition::{Partition, PartitionHints};
use crate::records::{
    AlertRecord, Derived, DerivedRecord, IndicatorRecord, PublicationDecision, PublicationRecord,
    PublishedValue, SessionPhase,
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
    after: &["alert", "malware"],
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
    /// The durable delivery ledger (rsh-store), from `Services`.
    durable: Option<Arc<dyn DeliveryLedger>>,
    log: Arc<dyn DeliveryLog>,
    dead: Arc<dyn DeadLetterStore>,
    /// The file-backed log and dead letters, with `delivery.state_dir`.
    file_log: Option<Arc<FileDeliveryLog>>,
    file_dead: Option<Arc<FileDeadLetters>>,
    env: Arc<dyn Env>,
    /// Destinations exist and this is not a configuration check.
    live: bool,
    /// The console's lists, when the store is in use.
    console: Option<ConsoleFeed>,
}

/// The publication ids `records` show delivered.
fn delivered_items(records: Vec<DeliveryRecord>) -> BTreeSet<String> {
    records
        .into_iter()
        .filter(|r| r.outcome == Outcome::Delivered)
        .flat_map(|r| r.items)
        .collect()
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
        let signer = match &cfg.packages {
            Some(pk) if prepared.iter().any(|p| p.cfg.package) => {
                let s = pk.load_signer().map_err(|e| WorkerError::setup(NAME, e))?;
                tracing::info!(
                    stage = NAME,
                    key_id = s.key_id(),
                    public_key = %s.public_key_hex(),
                    "evidence packages are signed"
                );
                Some(s)
            }
            _ => None,
        };
        let mut dests = Vec::new();
        for p in prepared {
            // Building a sink validates it (URL policy, templates, directory) and opens nothing.
            let mut sink = p
                .cfg
                .sink
                .build(resolver.clone(), setup.env.clone())
                .map_err(|e| WorkerError::setup(NAME, format!("{}: {e}", p.name)))?;
            if let (true, config::SinkConfig::File(file), Some(pk), Some(signer)) =
                (p.cfg.package, &p.cfg.sink, &cfg.packages, &signer)
            {
                let packaged = package::PackagedFileSink::new(
                    sink,
                    file,
                    pk,
                    signer.clone(),
                    setup.env.clone(),
                );
                sink = Arc::new(
                    packaged.map_err(|e| WorkerError::setup(NAME, format!("{}: {e}", p.name)))?,
                );
            }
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
        let live = !dests.is_empty() && !setup.check_only;
        // The engine's reports say where alerts can be delivered, so that the console
        // refuses a route to anywhere else.
        if live && let Some(console) = setup.services.get::<ConsoleFeed>() {
            console.set_channels(
                dests
                    .iter()
                    .filter(|d| d.cfg.items.contains(&ItemClass::Alerts))
                    .filter_map(|d| Some((d.name.clone(), d.cfg.sink.channel()?.to_owned())))
                    .collect(),
            );
        }
        let (file_log, file_dead) = match (&cfg.delivery.state_dir, live) {
            (Some(dir), true) => {
                let d = &cfg.delivery;
                let log = FileDeliveryLog::open(FileLogConfig {
                    sync: d.sync,
                    max_file_bytes: d.log_file_bytes,
                    max_files: d.log_files,
                    ..FileLogConfig::new(dir)
                })
                .map_err(|e| {
                    WorkerError::setup(NAME, format!("delivery log in {}: {e}", dir.display()))
                })?;
                let dead = FileDeadLetters::open(FileDeadLetterConfig {
                    capacity: d.dead_letter_capacity,
                    sync: d.sync,
                    ..FileDeadLetterConfig::new(dir)
                })
                .map_err(|e| {
                    WorkerError::setup(NAME, format!("dead letters in {}: {e}", dir.display()))
                })?;
                if dead.corrupt_lines() > 0 {
                    tracing::warn!(
                        stage = NAME,
                        lines = dead.corrupt_lines(),
                        "dead-letter journal: unreadable lines skipped"
                    );
                }
                (Some(Arc::new(log)), Some(Arc::new(dead)))
            }
            _ => (None, None),
        };
        let ledger = setup.services.get::<Arc<MemoryDeliveryLog>>();
        let log: Arc<dyn DeliveryLog> = match (&ledger, &file_log) {
            (Some(l), _) => l.clone(),
            (None, Some(f)) => f.clone(),
            (None, None) => Arc::new(MemoryDeliveryLog::new(cfg.delivery.log_capacity)),
        };
        let dead: Arc<dyn DeadLetterStore> = match &file_dead {
            Some(f) => f.clone(),
            None => Arc::new(MemoryDeadLetters::new(cfg.delivery.dead_letter_capacity)),
        };
        let shared = Arc::new(Shared {
            dead,
            file_log,
            file_dead,
            cfg,
            dests,
            scanner,
            ledger,
            durable: setup.services.get::<Arc<dyn DeliveryLedger>>(),
            log,
            env: setup.env.clone(),
            live,
            console: setup.services.get::<ConsoleFeed>(),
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
    /// The own addresses hold no client of an outbound event. Absent in the snapshots of
    /// releases that learned them.
    #[serde(default)]
    own_without_clients: bool,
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
    /// Restored publications wait for the delivery records that outlive a checkpoint (the
    /// durable ledger, the delivery log on disk) before any is submitted.
    ledger_check: bool,
    /// The allow-list every indicator is held against.
    screen: Arc<Screen>,
    /// The version of the lists the outbox was last judged by.
    judged: u64,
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
    /// The record, its position and its key.
    Alert(Box<AlertRecord>, usize, String),
}

/// Where an alert record came from: its own key, the item's, and when to date what is made.
struct Origin {
    record: String,
    item: String,
    now_ms: i64,
}

/// A decision before it becomes a record.
struct Decision {
    key: String,
    body: PublicationRecord,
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
            ledger_check: false,
            screen: Arc::new(Screen::new(
                shared.console.clone(),
                shared
                    .dests
                    .iter()
                    .filter_map(|d| Some((d.name.clone(), d.compiler.clone()?)))
                    .collect(),
                shared.env.clone(),
            )),
            judged: 0,
            shared,
        }
    }

    /// Takes the lists up when they changed, and withdraws what they now forbid.
    fn sync_console(&mut self, cx: &StageContext<'_>) -> Vec<Decision> {
        let version = self.screen.version();
        if version == self.judged {
            return Vec::new();
        }
        self.judged = version;
        let screen = self.screen.clone();
        let taken = self.outbox.withdraw(|e| {
            e.value()
                .is_some_and(|v| screen.verdict(&e.dest, &v) == Verdict::Forbidden)
        });
        if !taken.is_empty() {
            cx.count("withdrawn_allow_listed", taken.len() as u64);
        }
        taken.iter().filter_map(|e| self.withdrawal(e)).collect()
    }

    /// The record of an accepted publication taken back because the lists now forbid it.
    fn withdrawal(&self, e: &Entry) -> Option<Decision> {
        let value = e.value()?.value_string();
        self.refusal(
            &format!("withdrawn:{}", e.id),
            Some(&e.dest),
            &value,
            "indicator",
            "feed_allow_listed",
        )
    }

    fn cfg(&self) -> &PublishStageConfig {
        &self.shared.cfg
    }

    fn ensure_started(&mut self) {
        if self.delivery.is_some() || !self.shared.live {
            return;
        }
        let tracker = Arc::new(Tracker::new(
            self.shared.log.clone(),
            self.shared.durable.clone(),
        ));
        let gate = Gate::new();
        let mut engines = BTreeMap::new();
        for d in &self.shared.dests {
            let Some(sink) = &d.sink else {
                continue;
            };
            let spec = DestinationSpec {
                sink: Arc::new(GatedSink::new(
                    sink.clone(),
                    gate.clone(),
                    self.screen.clone(),
                    tracker.clone(),
                )),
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
            gate,
            tracker,
            self.screen.clone(),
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
        // The value itself is not recorded for a refusal: it may be our own estate, a
        // honeytoken or credential material.
        let mut body = PublicationRecord::new(PublicationDecision::Refused);
        body.reason = Some(reason.to_owned());
        body.destination = dest.map(str::to_owned);
        body.item = Some(what.to_owned());
        body.subject_sha256 = Some(hex::encode(Sha256::digest(subject.as_bytes())));
        Some(Decision {
            key: format!("{KIND}:{h}:refused"),
            body,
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
            if dest.compiler.is_none() {
                continue;
            }
            let name = dest.name.as_str();
            if e.tlp > dest.cfg.max_tlp {
                cx.count("refused_tlp_exceeds", 1);
                out.extend(self.refusal(origin, Some(name), &subject, "indicator", "tlp_exceeds"));
                continue;
            }
            // One view of the lists for both questions asked of it below.
            let lists = self.screen.view();
            let compiler = match lists.compiler(name) {
                Ok(with_lists) => with_lists.clone(),
                Err(code) => {
                    cx.count(&reason_counter(code), 1);
                    out.extend(self.refusal(origin, Some(name), &subject, "indicator", code));
                    continue;
                }
            };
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
                (None, Some(_)) if lists.holds_back(&e.value, now_ms) => {
                    let code = console::UNAVAILABLE;
                    cx.count(&reason_counter(code), 1);
                    out.extend(self.refusal(origin, Some(name), &subject, "indicator", code));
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
            self.outbox.published.insert(cursor.clone(), expires);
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
                Some(Indicator {
                    value: e.value.clone(),
                    cursor,
                }),
            );
            cx.count("accepted", 1);
            let mut body = PublicationRecord::new(PublicationDecision::Accepted);
            body.publication_id = Some(id.clone());
            body.destination = Some(name.to_owned());
            body.item = Some("indicator".to_owned());
            body.indicator = Some(PublishedValue {
                kind: e.value.kind().as_str().to_owned(),
                value: e.value.value_string(),
            });
            body.basis = Some(e.basis.to_owned());
            body.tlp = Some(e.tlp.as_str().to_owned());
            body.confidence = Some(e.confidence);
            body.sessions = e.sessions.clone();
            body.expires_ms = Some(expires);
            body.feed_id = Some(feed_id.to_string());
            out.push(Decision {
                key: format!("{KIND}:{id}"),
                body,
            });
        }
    }

    fn alert(
        &mut self,
        a: &AlertRecord,
        from: &Origin,
        event: Option<&rsh_core::Event>,
        out: &mut Vec<Decision>,
        cx: &StageContext<'_>,
    ) {
        let shared = self.shared.clone();
        let (origin, now_ms) = (from.item.as_str(), from.now_ms);
        let cfg = &shared.cfg;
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
            let listed = |l: &[String]| l.iter().any(|d| d == name);
            let routed = a.routing.as_ref().is_some_and(|r| listed(&r.to));
            // A destination with a console route gets each notification the engine addresses
            // to it once; another gets an alert once.
            let subject = if routed {
                from.record.clone()
            } else {
                format!("alert:{}", a.dedup_key)
            };
            if let Some(r) = &a.routing
                && (listed(&r.skip) || (r.only && !routed))
            {
                cx.count("refused_not_routed", 1);
                out.extend(self.refusal(origin, Some(name), &subject, "alert", "not_routed"));
                continue;
            }
            if a.muted {
                cx.count("refused_muted", 1);
                out.extend(self.refusal(origin, Some(name), &subject, "alert", "muted"));
                continue;
            }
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
                .stage(id.clone(), name.to_owned(), envelope.to_item(), None);
            cx.count("accepted", 1);
            let mut body = PublicationRecord::new(PublicationDecision::Accepted);
            body.publication_id = Some(id.clone());
            body.destination = Some(name.to_owned());
            body.item = Some("alert".to_owned());
            body.rule = Some(a.rule.clone());
            body.severity = Some(a.severity);
            body.tlp = Some(tlp.as_str().to_owned());
            body.sessions = a.sessions.iter().take(16).cloned().collect();
            out.push(Decision {
                key: format!("{KIND}:{id}"),
                body,
            });
        }
    }

    /// After a restore: drops the restored publications that the delivery log on disk or the
    /// durable ledger shows delivered. Until the ledger answers, nothing restored is
    /// submitted.
    async fn check_ledger(&mut self) {
        if !self.ledger_check {
            return;
        }
        if let Some(log) = self.shared.file_log.clone() {
            // What the log cannot tell is sent again, under the same publication id.
            let read =
                tokio::task::spawn_blocking(move || log.read_records(ledger::MAX_LOOKUP)).await;
            match read {
                Ok(Ok(records)) => {
                    let done = delivered_items(records);
                    self.drop_delivered(&done);
                }
                Ok(Err(e)) => {
                    tracing::warn!(stage = NAME, error = %e.kind(), "delivery log could not be read back");
                }
                Err(e) => {
                    tracing::warn!(stage = NAME, error = %e, "delivery log could not be read back");
                }
            }
        }
        let Some(durable) = self.shared.durable.clone() else {
            self.ledger_check = false;
            return;
        };
        let ids: Vec<String> = self.outbox.committed.iter().map(|e| e.id.clone()).collect();
        match durable.lookup(&ids).await {
            Ok(done) => {
                self.drop_delivered(&done);
                self.ledger_check = false;
            }
            Err(e) => {
                tracing::warn!(stage = NAME, error = %e, "delivery ledger unavailable; restored publications wait");
            }
        }
    }

    /// Takes the restored publications in `done` as delivered.
    fn drop_delivered(&mut self, done: &BTreeSet<String>) {
        let mut keep = std::collections::VecDeque::new();
        for e in std::mem::take(&mut self.outbox.committed) {
            if done.contains(&e.id) {
                self.outbox.delivered.insert(e.id, ());
            } else {
                keep.push_back(e);
            }
        }
        self.outbox.committed = keep;
    }

    fn settle(&mut self, cx: &mut StageContext<'_>) {
        if self.ledger_check {
            return;
        }
        let Some(d) = self.delivery.as_ref() else {
            return;
        };
        let settled = d.pump(&mut self.outbox, false);
        for e in &settled.withdrawn {
            cx.count("withdrawn_allow_listed", 1);
            if let Some(d) = self.withdrawal(e) {
                cx.emit(
                    d.key.clone(),
                    PartitionHints::default(),
                    vec![Derived::stored(d.key, DerivedRecord::Publication(d.body))],
                );
            }
        }
        for (e, what) in settled
            .delivered
            .into_iter()
            .map(|e| (e, "delivered"))
            .chain(settled.abandoned.into_iter().map(|e| (e, "abandoned")))
        {
            cx.count(what, 1);
            let key = format!("{KIND}:{}:{what}", e.id);
            let rec = DerivedRecord::Publication(delivery_body(&e, what));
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

fn delivery_body(e: &Entry, what: &str) -> PublicationRecord {
    // Deterministic: no times, no attempt counts (a replay writes the same body).
    let decision = if what == "delivered" {
        PublicationDecision::Delivered
    } else {
        PublicationDecision::Abandoned
    };
    let mut body = PublicationRecord::new(decision);
    body.publication_id = Some(e.id.clone());
    body.destination = Some(e.dest.clone());
    body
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
        self.check_ledger().await;
        let withdrawn = self.sync_console(cx);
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
                DerivedRecord::Alert(a) => {
                    asks.push(Ask::Alert(Box::new(a.clone()), i, d.key.clone()));
                }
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
        let mut out = withdrawn;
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
                Ask::Alert(a, i, record) => {
                    let origin = Origin {
                        record,
                        item: format!("{key}#{i}"),
                        now_ms,
                    };
                    self.alert(&a, &origin, event.as_ref(), &mut out, cx);
                }
            }
        }
        let mut seen = BTreeSet::new();
        for d in out {
            if !seen.insert(d.key.clone()) {
                continue;
            }
            item.derived
                .push(Derived::stored(d.key, DerivedRecord::Publication(d.body)));
        }
        self.settle(cx);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        if !self.shared.live {
            return Ok(());
        }
        self.ensure_started();
        self.check_ledger().await;
        for d in self.sync_console(cx) {
            cx.emit(
                d.key.clone(),
                PartitionHints::default(),
                vec![Derived::stored(d.key, DerivedRecord::Publication(d.body))],
            );
        }
        self.settle(cx);
        cx.gauge(
            "console_lists_unavailable",
            f64::from(u8::from(self.screen.unavailable())),
        );
        cx.gauge("dead_letters", self.shared.dead.len() as f64);
        if let Some(l) = &self.shared.file_log {
            cx.gauge("delivery_log_write_errors", l.write_errors() as f64);
        }
        if let Some(d) = &self.shared.file_dead {
            cx.gauge("dead_letter_write_errors", d.write_errors() as f64);
            cx.gauge("dead_letters_dropped", d.dropped() as f64);
        }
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
        }
        let snap = Snapshot {
            version: SNAPSHOT_VERSION,
            clock_ms: self.clock_ms,
            obs: self.obs.clone(),
            outbox,
            awaiting: self.awaiting.clone(),
            own_without_clients: true,
        };
        serde_json::to_vec(&snap)
            .map(Some)
            .map_err(|e| StageError::State(e.to_string()))
    }

    fn before_snapshot(&mut self, checkpoint: u64) {
        if !self.shared.live {
            return;
        }
        self.ensure_started();
        if let Some(d) = self.delivery.as_ref() {
            d.mark(checkpoint, self.outbox.next_seq);
        }
    }

    async fn on_checkpoint_committed(&mut self, checkpoint: u64) {
        self.check_ledger().await;
        if self.ledger_check {
            if let Some(d) = self.delivery.as_ref() {
                d.committed(checkpoint);
            }
            return;
        }
        if let Some(d) = self.delivery.as_ref() {
            d.committed(checkpoint);
            // Committed publications are submitted at once (outcomes are recorded on the next
            // item or tick).
            d.promote_and_submit(&mut self.outbox);
        }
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
        if !snap.own_without_clients {
            self.obs.forget_clients_as_own();
        }
        self.outbox = snap.outbox;
        self.outbox.set_limits(limits);
        self.awaiting = snap.awaiting;
        self.awaiting.set_cap(limits.max_awaiting);
        // A ledger shared with the previous run closes the window between a delivery and
        // the next checkpoint: what it shows delivered is not sent again.
        let delivered_elsewhere = self
            .shared
            .ledger
            .as_ref()
            .map(|l| delivered_items(l.records()))
            .unwrap_or_default();
        self.outbox.restored(&delivered_elsewhere);
        self.ledger_check = self.shared.durable.is_some() || self.shared.file_log.is_some();
        Ok(())
    }

    async fn shutdown(&mut self) {
        self.check_ledger().await;
        if self.ledger_check {
            // The ledger never answered: submit nothing restored (the last checkpoint holds
            // it for the next run).
            self.outbox.committed.clear();
        }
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

    #[test]
    fn only_snapshots_of_releases_that_learned_clients_lack_the_mark() {
        let limits = config::StateLimits::default();
        let snap = Snapshot {
            version: SNAPSHOT_VERSION,
            clock_ms: 0,
            obs: Observations::new(&limits),
            outbox: OutboxState::new(&limits),
            awaiting: Bounded::new(1),
            own_without_clients: true,
        };
        let mut v = serde_json::to_value(&snap).unwrap();
        let read =
            |v: &serde_json::Value| -> Snapshot { serde_json::from_value(v.clone()).unwrap() };
        assert!(read(&v).own_without_clients);
        v.as_object_mut().unwrap().remove("own_without_clients");
        assert!(!read(&v).own_without_clients);
    }
}
