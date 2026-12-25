//! Credentials: every credential attempt through rsh-credintel.
//!
//! For each `rshoney.credential` event: intake with protection (keyed hashes, shape, AEAD
//! sealing), directory match, honey-credential match and the pattern detectors (brute force,
//! spraying, stuffing, defaults, reuse, shared word lists). Findings become `finding` records;
//! the protected record becomes a `credential` record.
//!
//! **The clear secret never leaves this stage.** After intake the event's credential section
//! carries what rsh-credintel's record exposes (the sealed secret, its key id, the keyed hash
//! and the record id), every other copy of the secret in the event and in the normalised
//! forms (authorisation headers, `PASS` lines, base64 and percent-encoded forms) is replaced
//! by `[redacted]`, and the raw bus payload is dropped from the work item (its digest and
//! length are kept). A failed intake redacts instead of sealing; the commit step also redacts
//! any clear secret that would still reach a sink.
//!
//! The stage runs on a single lane: the detectors look across sources. Its checkpoint is
//! rsh-credintel's own [`CredIntelSnapshot`] (detector windows, reuse pairs, word-list
//! sketches and the aggregate store; no clear secret), serialised only when an observation or
//! a sweep changed it. Checkpoints written by earlier versions (a ring of protected records)
//! are still restored by replaying the records through the detectors.
//!
//! Pepper rotation (`rotation`, rsh-credintel's [`PepperRotation`]) names peppers of the key
//! provider; the stage refuses to start when a named pepper is unknown.

pub mod capture;
pub mod scrub;
pub mod sources;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_base::Env;
use rsh_core::event::{SealedSecret, SecretField};
use rsh_core::{Event, ExposureClass, Severity, Timestamp};
use rsh_credintel::{
    CREDINTEL_SNAPSHOT_VERSION, CredIntel, CredIntelConfig, CredIntelSnapshot, CredentialRecord,
    Finding, InMemoryCredStore, KeyProvider, Observation, ObservationContext, PepperRotation,
    StoreLimits,
};
use serde::{Deserialize, Serialize};

pub use sources::{
    CredentialSources, DefaultsSource, DirectorySource, FileDefaultsSource, FileDirectorySource,
    FileHoneySource, HoneyEntry, HoneySource, KeyFile, KeyFileEntry, MAX_KEY_FILE_BYTES,
    MAX_KEY_FILE_KEYS, MAX_KEY_ID_BYTES, MemoryDefaultsSource, MemoryDirectorySource,
    MemoryHoneySource, load_encryption_keys, load_key_file,
};

use crate::annotations::CredentialAnnotation;
use crate::error::WorkerError;
use crate::idempotency::{ItemEnv, sanitize_key_part, sha256};
use crate::item::{WorkItem, caps};
use crate::partition::{Partition, PartitionHints};
use crate::records::{Derived, DerivedRecord, FindingRecord, FindingSubject};
use crate::stage::{
    FailurePolicy, LaneInfo, OnFailure, Stage, StageContext, StageError, StageRegistration,
    StageSpec,
};

/// Stage name.
pub const NAME: &str = "credentials";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "credential intake with protection, directory and honey matching, detectors",
    needs: &[caps::EVENT],
    produces: &[caps::CREDENTIAL_PROTECTED],
    after: &["enrich"],
    before: &[],
    partition: Partition::Single,
    budget: Duration::from_secs(2),
    // A credential event that cannot be processed must not be stored with its secret: the
    // commit-time redaction would catch it, but quarantine keeps the event for a re-run.
    on_failure: FailurePolicy {
        retries: 1,
        backoff: Duration::from_millis(20),
        then: OnFailure::Quarantine,
    },
    sees_carriers: false,
    placeholder: false,
};

/// Stage configuration (`stages.credentials`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CredentialsConfig {
    /// rsh-credintel configuration.
    pub intel: CredIntelConfig,
    /// rsh-credintel aggregate store limits.
    pub store: StoreLimits,
    /// Key file (encryption keys and peppers).
    pub keys_file: Option<PathBuf>,
    /// Without a key file or provided keys, generate keys at start (sealed secrets cannot be
    /// opened after a restart, and keyed hashes change). For development only.
    pub allow_ephemeral_keys: bool,
    /// Directory snapshot file (YAML or JSON).
    pub directory_file: Option<PathBuf>,
    /// How often the directory source is polled.
    pub directory_reload_secs: u64,
    /// Honey credential list (YAML).
    pub honey_file: Option<PathBuf>,
    /// Default-credential descriptor list (YAML).
    pub defaults_file: Option<PathBuf>,
    /// Pepper rotation in progress (dual-hash period): `next` before the switch, `previous`
    /// (with `previous_until`) after it. Every pepper named must be in the key provider.
    /// Same as `intel.rotation`; setting both to different values is refused.
    pub rotation: Option<PepperRotation>,
    /// Most protected records replayed through the detectors when restoring a checkpoint
    /// written by an earlier version (which kept a ring of records instead of the detector
    /// state). Current checkpoints do not use it.
    pub replay_records: usize,
    /// How often the shared-word-list sweep runs (0 = never).
    pub sweep_interval_secs: u64,
    /// HTTP request headers whose values are redacted on credential events.
    pub redact_headers: Vec<String>,
    /// Line-protocol verbs whose argument and raw line are redacted on credential events.
    pub redact_line_verbs: Vec<String>,
}

impl Default for CredentialsConfig {
    fn default() -> Self {
        Self {
            intel: CredIntelConfig::default(),
            store: StoreLimits::default(),
            keys_file: None,
            allow_ephemeral_keys: true,
            directory_file: None,
            directory_reload_secs: 300,
            honey_file: None,
            defaults_file: None,
            rotation: None,
            replay_records: 4096,
            sweep_interval_secs: 600,
            redact_headers: vec!["authorization".into(), "proxy-authorization".into()],
            redact_line_verbs: vec!["PASS".into(), "AUTH".into(), "LOGIN".into()],
        }
    }
}

struct Shared {
    intel: Arc<CredIntel>,
    cfg: CredentialsConfig,
    directory: Option<Arc<dyn sources::DirectorySource>>,
    metrics: Arc<crate::metrics::Metrics>,
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: CredentialsConfig = setup.parse_config()?;
        let given = setup
            .services
            .get::<CredentialSources>()
            .unwrap_or_default();
        let setup_err = |m: String| WorkerError::setup(NAME, m);

        let mut ephemeral = false;
        let keys: Arc<dyn KeyProvider> = match (&given.keys, &cfg.keys_file) {
            (Some(k), _) => k.clone(),
            (None, Some(p)) => Arc::new(load_key_file(p).map_err(setup_err)?),
            (None, None) if cfg.allow_ephemeral_keys => {
                ephemeral = true;
                Arc::new(rsh_credintel::InMemoryKeyProvider::generate(
                    setup.env.as_ref(),
                ))
            }
            (None, None) => {
                return Err(setup_err(
                    "no keys: set keys_file or allow_ephemeral_keys".to_owned(),
                ));
            }
        };
        let mut intel_cfg = cfg.intel.clone();
        if let Some(r) = &cfg.rotation {
            if intel_cfg.rotation != PepperRotation::default() && intel_cfg.rotation != *r {
                return Err(setup_err(
                    "pepper rotation set in both `rotation` and `intel.rotation`, differently"
                        .to_owned(),
                ));
            }
            intel_cfg.rotation = r.clone();
        }
        check_rotation(&intel_cfg.rotation, keys.as_ref()).map_err(setup_err)?;
        let rotating = intel_cfg.rotation.next.is_some() || intel_cfg.rotation.previous.is_some();
        setup
            .metrics
            .stage_gauge(NAME, "pepper_rotation", if rotating { 1.0 } else { 0.0 });
        let store = Arc::new(InMemoryCredStore::new(cfg.store.clone()));
        let intel = Arc::new(CredIntel::new(intel_cfg, keys.clone(), store));

        let directory: Option<Arc<dyn sources::DirectorySource>> =
            given.directory.clone().or_else(|| {
                cfg.directory_file
                    .clone()
                    .map(|p| Arc::new(FileDirectorySource::new(p)) as Arc<dyn DirectorySource>)
            });
        if let Some(d) = &directory
            && let Some(snap) = d.snapshot().map_err(setup_err)?
        {
            intel
                .directory()
                .install(&snap)
                .map_err(|e| setup_err(format!("directory: {e}")))?;
        }
        let honey: Option<Arc<dyn HoneySource>> = given.honey.clone().or_else(|| {
            cfg.honey_file
                .clone()
                .map(|p| Arc::new(FileHoneySource::new(p)) as Arc<dyn HoneySource>)
        });
        if let Some(h) = &honey {
            for spec in h.credentials().map_err(setup_err)? {
                intel
                    .honey()
                    .register(spec, keys.as_ref())
                    .map_err(|e| setup_err(format!("honey credentials: {e}")))?;
            }
        }
        let defaults: Option<Arc<dyn DefaultsSource>> = given.defaults.clone().or_else(|| {
            cfg.defaults_file
                .clone()
                .map(|p| Arc::new(FileDefaultsSource::new(p)) as Arc<dyn DefaultsSource>)
        });
        if let Some(d) = &defaults {
            intel.set_default_credentials(d.list().map_err(setup_err)?);
        }
        if ephemeral && !setup.check_only {
            tracing::warn!(
                stage = NAME,
                "no key file: credential secrets are sealed with keys generated at start"
            );
        }
        setup
            .metrics
            .stage_gauge(NAME, "ephemeral_keys", if ephemeral { 1.0 } else { 0.0 });

        let shared = Arc::new(Shared {
            intel,
            cfg,
            directory,
            metrics: setup.metrics.clone(),
        });
        let env = setup.env.clone();
        let factory = move |lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            Ok(Box::new(Credentials {
                shared: shared.clone(),
                env: env.clone(),
                lane,
                changed: false,
                cached: None,
                last_directory_poll: None,
                last_sweep: None,
            }))
        };
        Ok(Arc::new(factory) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// The stage instance (one lane).
struct Credentials {
    shared: Arc<Shared>,
    env: Arc<dyn Env>,
    #[allow(dead_code)]
    lane: LaneInfo,
    /// The engine's state changed since `cached` was taken.
    changed: bool,
    /// The checkpoint bytes of the engine's state (taken in `before_snapshot`).
    cached: Option<Vec<u8>>,
    last_directory_poll: Option<Timestamp>,
    last_sweep: Option<Timestamp>,
}

/// Format tag of the stage's checkpoint.
const SNAPSHOT_FORMAT: &str = "credentials/2";

/// The stage's checkpoint: rsh-credintel's own snapshot.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    format: String,
    intel: CredIntelSnapshot,
}

/// Checkpoint written by earlier versions: the most recent protected records.
#[derive(Deserialize)]
struct LegacySnapshot {
    records: Vec<CredentialRecord>,
}

/// Every pepper a rotation names must be one the provider holds.
fn check_rotation(r: &PepperRotation, keys: &dyn KeyProvider) -> Result<(), String> {
    let known = keys.pepper_ids();
    for (what, id) in [("next", &r.next), ("previous", &r.previous)] {
        if let Some(id) = id
            && !known.contains(id)
        {
            return Err(format!(
                "pepper rotation: {what} pepper `{}` is not in the key provider",
                id.as_str()
            ));
        }
    }
    if r.next.is_some() && r.next == r.previous {
        return Err("pepper rotation: `next` and `previous` name the same pepper".to_owned());
    }
    if r.previous_until.is_some() && r.previous.is_none() {
        return Err("pepper rotation: `previous_until` without `previous`".to_owned());
    }
    Ok(())
}

fn severity(s: rsh_credintel::Severity) -> Severity {
    match s {
        rsh_credintel::Severity::Informational => Severity::Informational,
        rsh_credintel::Severity::Low => Severity::Low,
        rsh_credintel::Severity::Medium => Severity::Medium,
        rsh_credintel::Severity::High => Severity::High,
        rsh_credintel::Severity::Critical => Severity::Critical,
    }
}

fn kind_name(f: &Finding) -> String {
    serde_json::to_value(f.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "credential_finding".to_owned())
}

fn variant_name(f: &Finding) -> Option<String> {
    f.variant
        .and_then(|v| serde_json::to_value(v).ok())
        .and_then(|v| v.as_str().map(str::to_owned))
}

/// A finding as a pipeline record. The summary names the kind and the sources only.
pub fn finding_record(f: &Finding, subject: FindingSubject) -> FindingRecord {
    let kind = kind_name(f);
    let sources = f.entities.source_ips.len();
    let summary = match variant_name(f) {
        Some(v) => format!("{kind} ({v}) from {sources} source(s)"),
        None => format!("{kind} from {sources} source(s)"),
    };
    let detected_at = i64::try_from(f.detected_at.unix_millis())
        .ok()
        .and_then(Timestamp::from_unix_millis)
        .unwrap_or(Timestamp::UNIX_EPOCH);
    FindingRecord {
        stage: NAME.to_owned(),
        kind,
        severity: severity(f.severity),
        detected_at,
        subject,
        summary,
        detail: serde_json::to_value(f).unwrap_or(serde_json::Value::Null),
    }
}

/// Content key of a finding raised outside an event (sweep): stable across re-runs.
fn sweep_key(f: &Finding) -> String {
    let mut v = serde_json::to_value(f).unwrap_or(serde_json::Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("finding_id");
        o.remove("detected_at");
    }
    let digest = sha256(v.to_string().as_bytes());
    format!(
        "credentials:sweep:{}:{}",
        sanitize_key_part(&kind_name(f)),
        hex::encode(digest.get(..12).unwrap_or(&[]))
    )
}

fn source_class(ev: &Event) -> rsh_credintel::SourceClass {
    use rsh_core::SourceClass as C;
    use rsh_credintel::SourceClass as S;
    match ev
        .rshoney
        .attribution
        .as_ref()
        .and_then(|a| a.source_class.flatten())
    {
        Some(C::ResearchScanner) => S::ResearchScanner,
        Some(C::OwnTooling) => S::OwnTooling,
        Some(C::CommodityBot) => S::CommodityBot,
        Some(C::ExploitSprayer) => S::ExploitSprayer,
        Some(C::HandsOnOperator) => S::HandsOnOperator,
        Some(C::Targeted) => S::Targeted,
        _ => S::Unknown,
    }
}

fn context(ev: &Event) -> ObservationContext {
    let decoy = ev.rshoney.decoy.as_ref();
    let millis = u64::try_from(ev.timestamp.unix_millis()).unwrap_or(0);
    let service = ev
        .rshoney
        .credential
        .as_ref()
        .and_then(|c| c.service.clone())
        .or_else(|| ev.event.module.clone())
        .unwrap_or_else(|| "unknown".to_owned());
    ObservationContext {
        observed_at: rsh_credintel::Timestamp::from_unix_millis(millis),
        decoy_id: decoy
            .and_then(|d| d.id.clone())
            .unwrap_or_else(|| "unknown".to_owned()),
        product: decoy.and_then(|d| d.profile.clone()),
        service,
        source_ip: ev
            .source
            .as_ref()
            .and_then(|s| s.ip)
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        source_port: ev.source.as_ref().and_then(|s| s.port),
        session_id: ev
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.clone())
            .unwrap_or_default(),
        source_class: source_class(ev),
        internal_decoy: decoy.and_then(|d| d.exposure) == Some(ExposureClass::Internal),
    }
}

impl Credentials {
    /// Redacts the configured headers and line verbs, then every other copy of the secret.
    fn scrub(&self, item: &mut WorkItem, needles: &scrub::Needles) -> Result<usize, StageError> {
        let cfg = &self.shared.cfg;
        let Some(ev) = item.event.as_mut() else {
            return Ok(0);
        };
        let mut count = 0usize;
        if let Some(h) = ev.rshoney.http.as_mut() {
            for f in h.request_headers.iter_mut().flatten() {
                let hit = f.name.as_deref().is_some_and(|n| {
                    cfg.redact_headers
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(n.trim()))
                });
                if let (true, Some(v)) = (hit, f.value.as_mut()) {
                    let old = std::mem::replace(v, scrub::redact_auth_value(v));
                    scrub::wipe(old);
                    count += 1;
                }
            }
        }
        if let Some(l) = ev.rshoney.line.as_mut() {
            let hit = l.verb.as_deref().is_some_and(|v| {
                cfg.redact_line_verbs
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(v.trim()))
            });
            if hit {
                if let Some(a) = l.argument.as_mut() {
                    scrub::wipe(std::mem::replace(a, scrub::REDACTED.to_owned()));
                    count += 1;
                }
                if let Some(r) = l.raw.as_mut() {
                    let verb = l.verb.clone().unwrap_or_default();
                    scrub::wipe(std::mem::replace(r, format!("{verb} {}", scrub::REDACTED)));
                    count += 1;
                }
            }
        }
        if !needles.is_empty() {
            let mut v = serde_json::to_value(&*ev)
                .map_err(|e| StageError::Failed(format!("event encode: {e}")))?;
            let n = needles.scrub_value_except(&mut v, scrub::PRODUCER_FIELDS);
            if n > 0 {
                *ev = serde_json::from_value(v)
                    .map_err(|e| StageError::Failed(format!("event decode: {e}")))?;
                count += n;
            }
            if let Some(forms) = item.annotations.normalised.as_mut() {
                let mut v = serde_json::to_value(&*forms)
                    .map_err(|e| StageError::Failed(format!("forms encode: {e}")))?;
                let n = needles.scrub_value(&mut v, &[]);
                if n > 0 {
                    match serde_json::from_value(v) {
                        Ok(f) => *forms = f,
                        Err(_) => item.annotations.normalised = None,
                    }
                    count += n;
                }
            }
        }
        Ok(count)
    }

    async fn poll_directory(&mut self, now: Timestamp) {
        let Some(src) = self.shared.directory.clone() else {
            return;
        };
        let every = i64::try_from(self.shared.cfg.directory_reload_secs.max(1))
            .unwrap_or(i64::MAX)
            .saturating_mul(1000);
        if let Some(last) = self.last_directory_poll
            && now.unix_millis().saturating_sub(last.unix_millis()) < every
        {
            return;
        }
        self.last_directory_poll = Some(now);
        let intel = self.shared.intel.clone();
        // File reads and snapshot compilation are blocking work.
        let res = tokio::task::spawn_blocking(move || -> Result<Option<u64>, String> {
            let Some(snap) = src.snapshot()? else {
                return Ok(None);
            };
            if intel
                .directory()
                .version()
                .is_some_and(|v| v >= snap.version)
            {
                return Ok(None);
            }
            intel
                .directory()
                .install(&snap)
                .map(|_| Some(snap.version))
                .map_err(|e| e.to_string())
        })
        .await;
        match res {
            Ok(Ok(Some(v))) => tracing::info!(stage = NAME, version = v, "directory installed"),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::warn!(stage = NAME, error = %e, "directory reload failed"),
            Err(e) => tracing::warn!(stage = NAME, error = %e, "directory reload panicked"),
        }
    }
}

#[async_trait]
impl Stage for Credentials {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if !item.is_active_event() {
            return Ok(());
        }
        let Some(ev) = item.event.as_ref() else {
            return Ok(());
        };
        let Some(captured) = capture::captured_credential(ev) else {
            return Ok(());
        };
        let had_clear = capture::has_clear(ev);
        let needles = scrub::Needles::of(&captured);
        let obs_ctx = context(ev);
        let subject = FindingSubject {
            source_ip: ev
                .source
                .as_ref()
                .and_then(|s| s.ip)
                .map(|ip| ip.to_string()),
            session_id: Some(obs_ctx.session_id.clone()).filter(|s| !s.is_empty()),
            decoy_id: Some(obs_ctx.decoy_id.clone()).filter(|d| d != "unknown"),
            event_key: Some(item.key.clone()),
        };
        let ienv = cx.item_env(item);
        let intel = self.shared.intel.clone();
        let outcome = intel.observe(Observation::new(captured, obs_ctx), &ienv);

        let mut annotation = CredentialAnnotation::default();
        match outcome {
            Ok(out) => {
                let record = out.record;
                annotation.record_id = record.record_id.as_str().to_owned();
                annotation.secret_hash = record
                    .secret
                    .secret_hash
                    .as_ref()
                    .map(|h| format!("{}:{}", h.key_id.as_str(), hex::encode(h.value)));
                annotation.honey_used = out
                    .honey
                    .iter()
                    .any(|h| h.kind == rsh_credintel::HoneyMatchKind::Full);
                annotation.directory_class = out.directory.as_ref().and_then(|d| {
                    serde_json::to_value(d.class)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                });
                if let Some(ev) = item.event.as_mut() {
                    apply_record(ev, &record, had_clear);
                }
                for f in &out.findings {
                    let kind = kind_name(f);
                    cx.metrics().credential_findings.add(&[kind.as_str()], 1);
                    item.derive(
                        NAME,
                        DerivedRecord::Finding(finding_record(f, subject.clone())),
                        true,
                    );
                    if let Some(d) = item.derived.last() {
                        annotation.findings.push(d.key.clone());
                    }
                }
                item.derive(NAME, DerivedRecord::Credential(Box::new(record)), false);
                self.changed = true;
            }
            Err(e) => {
                // Fail closed: no protected copy, so no copy at all.
                if let Some(c) = item
                    .event
                    .as_mut()
                    .and_then(|ev| ev.rshoney.credential.as_mut())
                {
                    capture::wipe_clear(c);
                    c.redact_clear_secret();
                }
                item.annotations
                    .flag(NAME, "credential_intake_failed", Some(e.to_string()));
            }
        }
        let scrubbed = self.scrub(item, &needles)?;
        if scrubbed > 0 {
            item.annotations
                .flag(NAME, "secret_copies_redacted", Some(scrubbed.to_string()));
        }
        if had_clear || scrubbed > 0 {
            item.raw.redact();
        }
        item.annotations.credential = Some(annotation);
        cx.count("observed", 1);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        let now = cx.now();
        self.poll_directory(now).await;
        let every = self.shared.cfg.sweep_interval_secs;
        if every == 0 {
            return Ok(());
        }
        let every_ms = i64::try_from(every)
            .unwrap_or(i64::MAX)
            .saturating_mul(1000);
        let due = self
            .last_sweep
            .is_none_or(|l| now.unix_millis().saturating_sub(l.unix_millis()) >= every_ms);
        if !due {
            return Ok(());
        }
        if self.last_sweep.is_none() {
            // The first tick only starts the clock.
            self.last_sweep = Some(now);
            return Ok(());
        }
        self.last_sweep = Some(now);
        let findings = self.shared.intel.sweep(cx.env().as_ref());
        self.changed = true;
        for f in findings {
            let kind = kind_name(&f);
            cx.metrics().credential_findings.add(&[kind.as_str()], 1);
            let key = sweep_key(&f);
            let source = f.entities.source_ips.first().map(|ip| ip.to_string());
            let record = finding_record(
                &f,
                FindingSubject {
                    source_ip: source.clone(),
                    ..FindingSubject::default()
                },
            );
            let hints = PartitionHints {
                source,
                ..PartitionHints::default()
            };
            cx.emit(
                key.clone(),
                hints,
                vec![Derived {
                    revision: None,
                    key: format!("{key}/finding"),
                    publish: true,
                    record: DerivedRecord::Finding(record),
                }],
            );
        }
        Ok(())
    }

    fn before_snapshot(&mut self, _checkpoint: u64) {
        if !self.changed {
            return;
        }
        let snap = Snapshot {
            format: SNAPSHOT_FORMAT.to_owned(),
            intel: self.shared.intel.snapshot(),
        };
        match serde_json::to_vec(&snap) {
            Ok(bytes) => {
                self.cached = Some(bytes);
                self.changed = false;
            }
            // `snapshot` reports it (the checkpoint fails rather than dropping state).
            Err(e) => tracing::warn!(stage = NAME, error = %e, "credential state encode failed"),
        }
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        if self.changed {
            // `before_snapshot` could not encode the current state.
            return Err(StageError::State(
                "credential engine state could not be encoded".to_owned(),
            ));
        }
        Ok(self.cached.clone())
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let value: serde_json::Value =
            serde_json::from_slice(snapshot).map_err(|e| StageError::State(e.to_string()))?;
        if value.get("format").is_some() {
            let snap: Snapshot =
                serde_json::from_value(value).map_err(|e| StageError::State(e.to_string()))?;
            if snap.format != SNAPSHOT_FORMAT {
                return Err(StageError::State(format!(
                    "unknown credentials checkpoint format `{}`",
                    snap.format
                )));
            }
            if snap.intel.version != CREDINTEL_SNAPSHOT_VERSION {
                // Learnt state only: start empty rather than refuse to start.
                tracing::warn!(
                    stage = NAME,
                    found = snap.intel.version,
                    expected = CREDINTEL_SNAPSHOT_VERSION,
                    "credential engine checkpoint of another version dropped"
                );
                self.shared
                    .metrics
                    .stage_counter(NAME, "restore_dropped", 1);
                return Ok(());
            }
            let report = self
                .shared
                .intel
                .restore(&snap.intel)
                .map_err(|e| StageError::State(format!("credential engine: {e}")))?;
            let d = &report.detectors;
            tracing::info!(
                stage = NAME,
                scopes = d.scopes,
                events = d.events,
                dropped_scopes = d.dropped_scopes,
                dropped_events = d.dropped_events,
                reuse_pairs = d.reuse_pairs,
                wordlist_sources = d.wordlist_sources,
                store_buckets = report.store.as_ref().map_or(0, |s| s.buckets),
                "credential engine state restored"
            );
            self.cached = Some(snapshot.to_vec());
            self.changed = false;
            return Ok(());
        }
        // An earlier version's checkpoint: rebuild the detector windows by replaying the
        // records (findings were already emitted before that checkpoint).
        let snap: LegacySnapshot =
            serde_json::from_value(value).map_err(|e| StageError::State(e.to_string()))?;
        let cap = self.shared.cfg.replay_records;
        let skip = snap.records.len().saturating_sub(cap);
        for record in snap.records.into_iter().skip(skip) {
            let env = ItemEnv::new(
                self.env.clone(),
                &sha256(record.record_id.as_str().as_bytes()),
                record.record_id.as_str(),
                "credentials-replay",
            );
            let _ = self.shared.intel.analyse(&record, &env);
        }
        self.changed = true;
        Ok(())
    }
}

/// Replaces the event's clear secret with what the protected record exposes.
fn apply_record(ev: &mut Event, record: &CredentialRecord, had_clear: bool) {
    let Some(c) = ev.rshoney.credential.as_mut() else {
        return;
    };
    let p = &record.secret;
    // The clear secret is overwritten before the section lets go of it.
    capture::wipe_clear(c);
    if let Some(s) = &p.sealed {
        c.secret = Some(SecretField::Sealed(SealedSecret {
            key_id: s.key_id.as_str().to_owned(),
            algorithm: s.alg.clone(),
            nonce: hex::encode(&s.nonce),
            ciphertext: hex::encode(&s.ciphertext),
        }));
    } else if had_clear {
        c.secret = Some(SecretField::Redacted);
    }
    if c.secret_hash.is_none() {
        c.secret_hash = p.secret_hash.as_ref().map(|h| hex::encode(h.value));
    }
    let mut block = serde_json::Map::new();
    block.insert(
        "record_id".into(),
        serde_json::Value::String(record.record_id.as_str().to_owned()),
    );
    if let Some(h) = &p.secret_hash {
        block.insert(
            "secret_hash".into(),
            serde_json::Value::String(hex::encode(h.value)),
        );
        block.insert(
            "secret_hash_key_id".into(),
            serde_json::Value::String(h.key_id.as_str().to_owned()),
        );
    }
    block.insert(
        "seal_format".into(),
        serde_json::Value::String(format!("rsh-credintel/{}", record.schema_version)),
    );
    if p.truncated {
        block.insert("secret_truncated".into(), serde_json::Value::Bool(true));
    }
    c.extra
        .insert("credintel".into(), serde_json::Value::Object(block));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_maps_every_level() {
        assert_eq!(
            severity(rsh_credintel::Severity::Critical),
            Severity::Critical
        );
        assert_eq!(severity(rsh_credintel::Severity::Low), Severity::Low);
    }
}
