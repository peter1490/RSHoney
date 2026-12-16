//! Building blocks shared by the database services: `redis` (this directory) and `tds`, which
//! includes this file with `#[path]` so that each feature builds on its own.
//!
//! * descriptor loading with messages that name the missing document (never a default);
//! * decoy facts written into an engine persona (`${fact:<name>}` placeholders);
//! * the bounded event pump between a synchronous engine callback and the bus, which also
//!   stores captured content in the recording;
//! * credential events that never carry the clear password of a persona account, and the
//!   anomaly, outbound and file events.
//!
//! Nothing here is visible to the client (rule R1): every byte a client sees comes from an
//! engine persona named by a descriptor.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, CredentialAttempt, Endpoint, Event, File,
    FileArtifact, Hashes, ObjectRef, OutboundAttempt, OutboundDetail, OutboundVerdict, Payload,
    SecretField,
};
use rsh_recorder::{BodyMeta, BodyRole};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::events::{Basis, Emitter};
use crate::services::{DecoyContext, SessionCtx};
use crate::shared::auth::HoneyAuth;

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 2048;
/// What replaces a secret argument in command events.
pub const REDACTED: &str = "[redacted]";

// ---------------------------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------------------------

/// Text of catalogue document `kind`/`name`; the error names the document.
pub fn load_text(ctx: &DecoyContext<'_>, kind: &str, name: &str) -> Result<String, String> {
    ctx.catalog
        .descriptor(kind, name)
        .map_err(|e| format!("{kind}/{name}: {e}"))
}

/// Parses a YAML (or JSON) document through a JSON value, so enums are written as single-key
/// maps (`{ decoy_fact: os.name }`). `what` names the document in errors.
pub fn parse_yaml<T: DeserializeOwned>(what: &str, text: &str) -> Result<T, String> {
    let v: Value = serde_yaml_ng::from_str(text).map_err(|e| format!("{what}: {e}"))?;
    serde_json::from_value(v).map_err(|e| format!("{what}: {e}"))
}

/// Loads and parses descriptor `kind`/`name`.
pub fn load_descriptor<T: DeserializeOwned>(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<T, String> {
    let text = load_text(ctx, kind, name)?;
    parse_yaml(&format!("{kind}/{name}"), &text)
}

/// How the node labels answers (`rshoney.response.basis`). Not visible to the client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasisName {
    /// Persona captured from the reference product.
    Exact,
    /// Persona of the product class.
    Class,
    /// Approximation.
    Degraded,
    /// Written without a reference (the default: no persona was captured yet).
    #[default]
    Synthetic,
}

impl BasisName {
    /// The node's basis.
    pub fn basis(self) -> Basis {
        match self {
            BasisName::Exact => Basis::Exact,
            BasisName::Class => Basis::Class,
            BasisName::Degraded => Basis::Degraded,
            BasisName::Synthetic => Basis::Synthetic,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------------------------

/// Where a persona fact comes from.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FactSource {
    /// A literal value.
    Value(String),
    /// A dotted path of the decoy's runtime fact tree (`os.version`).
    DecoyFact(String),
    /// Random bytes (hex) generated once per decoy and kept across restarts.
    Kept {
        /// Number of bytes, 1 to 64.
        octets: u8,
    },
}

/// The value at a dotted path of the decoy's fact tree, as text.
pub fn decoy_fact(facts: &Value, path: &str) -> Option<String> {
    let mut v = facts;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        v = match v {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Whether a fact path may be shown to a client: the persona's accounts (passwords) and
/// certificates (keys) never are.
pub fn fact_path_allowed(path: &str) -> bool {
    let first = path.split('.').find(|p| !p.is_empty()).unwrap_or("");
    !matches!(first, "accounts" | "certificates")
}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Resolves the facts a descriptor names. A decoy fact that is missing is an error: the
/// persona never falls back to a value of its own.
pub fn resolve_facts(
    ctx: &DecoyContext<'_>,
    kept_kind: &str,
    facts: &BTreeMap<String, FactSource>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (name, source) in facts {
        if !plain_name(name) {
            return Err(format!(
                "fact {name:?}: names are letters, digits, '-' and '_' (at most 64)"
            ));
        }
        let value = match source {
            FactSource::Value(v) => v.clone(),
            FactSource::DecoyFact(path) => {
                if !fact_path_allowed(path) {
                    return Err(format!(
                        "fact {name}: {path:?} is under accounts or certificates, which are never shown"
                    ));
                }
                decoy_fact(ctx.facts, path).ok_or_else(|| {
                    format!("fact {name}: the decoy's fact tree has no value at {path:?}")
                })?
            }
            FactSource::Kept { octets } => {
                if *octets == 0 || *octets > 64 {
                    return Err(format!("fact {name}: kept octets must be 1 to 64"));
                }
                let env = ctx.shared.env.clone();
                let n = usize::from(*octets);
                let bytes = ctx
                    .catalog
                    .persistent(kept_kind, &format!("{}-{name}", ctx.decoy.id), &mut || {
                        let mut b = vec![0u8; n];
                        env.fill_random(&mut b);
                        b
                    })
                    .map_err(|e| format!("fact {name}: {e}"))?;
                hex::encode(bytes)
            }
        };
        out.insert(name.clone(), value);
    }
    Ok(out)
}

const FACT_OPEN: &str = "${fact:";

/// Replaces every `${fact:<name>}` in `s`. An unknown name is an error.
pub fn substitute(s: &str, facts: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(FACT_OPEN) {
        out.push_str(rest.get(..i).unwrap_or(""));
        let after = rest.get(i.saturating_add(FACT_OPEN.len())..).unwrap_or("");
        let Some(end) = after.find('}') else {
            return Err(format!("unterminated fact placeholder in {s:?}"));
        };
        let name = after.get(..end).unwrap_or("");
        let value = facts.get(name).ok_or_else(|| {
            format!("fact placeholder ${{fact:{name}}}: the descriptor names no fact {name:?}")
        })?;
        out.push_str(value);
        rest = after.get(end.saturating_add(1)..).unwrap_or("");
    }
    out.push_str(rest);
    Ok(out)
}

fn substitute_value(
    v: &mut serde_yaml_ng::Value,
    facts: &BTreeMap<String, String>,
) -> Result<(), String> {
    use serde_yaml_ng::Value as Y;
    match v {
        Y::String(s) if s.contains(FACT_OPEN) => {
            *s = substitute(s, facts)?;
        }
        Y::Sequence(items) => {
            for i in items {
                substitute_value(i, facts)?;
            }
        }
        Y::Mapping(m) => {
            for (_, i) in m.iter_mut() {
                substitute_value(i, facts)?;
            }
        }
        Y::Tagged(t) => substitute_value(&mut t.value, facts)?,
        _ => {}
    }
    Ok(())
}

/// The engine persona text with its fact placeholders (`${fact:<name>}`, in any string
/// value) replaced. Text without placeholders is returned unchanged.
pub fn persona_with_facts(
    what: &str,
    text: &str,
    facts: &BTreeMap<String, String>,
) -> Result<String, String> {
    if !text.contains(FACT_OPEN) {
        return Ok(text.to_owned());
    }
    let mut v: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|e| format!("{what}: {e}"))?;
    substitute_value(&mut v, facts).map_err(|e| format!("{what}: {e}"))?;
    serde_yaml_ng::to_string(&v).map_err(|e| format!("{what}: {e}"))
}

// ---------------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------------

/// Builds credential events and keeps the passwords of the persona's accounts out of every
/// event: a secret that proves the password of any enabled account (for any of its services)
/// is replaced by `redacted`. The check goes through [`HoneyAuth::decide`]; the password is
/// never read here.
#[derive(Clone)]
pub struct CredentialGuard {
    auth: Arc<HoneyAuth>,
    service: String,
    accounts: Arc<Vec<AccountName>>,
}

/// An account's identity and services (never its password).
#[derive(Clone, Debug)]
struct AccountName {
    user: String,
    domain: Option<String>,
    services: Vec<String>,
}

impl std::fmt::Debug for CredentialGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialGuard")
            .field("service", &self.service)
            .field("accounts", &self.accounts.len())
            .finish()
    }
}

impl CredentialGuard {
    /// A guard for `service` over the decoy persona's enabled accounts.
    pub fn new(ctx: &DecoyContext<'_>, auth: Arc<HoneyAuth>, service: &str) -> Self {
        let accounts = ctx
            .persona
            .persona
            .accounts
            .iter()
            .filter(|a| !a.disabled)
            .map(|a| AccountName {
                user: a.username.clone(),
                domain: a.domain.clone(),
                services: a.services.clone(),
            })
            .collect();
        Self {
            auth,
            service: service.to_owned(),
            accounts: Arc::new(accounts),
        }
    }

    /// The policy.
    pub fn auth(&self) -> &Arc<HoneyAuth> {
        &self.auth
    }

    /// Whether `secret` is the clear password of one of the persona's accounts.
    pub fn reveals_password(&self, secret: &CapturedSecret) -> bool {
        if !matches!(
            secret,
            CapturedSecret::Plaintext { .. } | CapturedSecret::PlaintextBytes { .. }
        ) {
            return false;
        }
        self.accounts.iter().any(|a| {
            let cred = CapturedCredential {
                mechanism: "password".into(),
                username: Some(a.user.clone()),
                domain: a.domain.clone(),
                workstation: None,
                secret: secret.clone(),
            };
            a.services.iter().any(|s| {
                let service = if s == "*" { self.service.as_str() } else { s };
                matches!(
                    self.auth.decide(service, &cred),
                    AuthDecision::Accept { .. }
                )
            })
        })
    }

    /// Whether `text` is the clear password of one of the persona's accounts.
    pub fn reveals_text(&self, text: &str) -> bool {
        !text.is_empty()
            && self.reveals_password(&CapturedSecret::Plaintext {
                password: text.to_owned(),
            })
    }

    /// The `rshoney.credential` event of an attempt.
    pub fn event(
        &self,
        ctx: &SessionCtx,
        cred: &CapturedCredential,
        decision: Option<&AuthDecision>,
    ) -> Event {
        self.event_with(ctx, cred, decision, &[])
    }

    /// The `rshoney.credential` event of an attempt, with extra `rshoney.credential` fields.
    pub fn event_with(
        &self,
        ctx: &SessionCtx,
        cred: &CapturedCredential,
        decision: Option<&AuthDecision>,
        extra: &[(&str, Value)],
    ) -> Event {
        let mut attempt = CredentialAttempt::from_captured(&self.service, cred, decision);
        attempt.credential.honey_account = Some(
            cred.username
                .as_deref()
                .is_some_and(|u| self.auth.is_honey(u)),
        );
        if self.reveals_password(&cred.secret) {
            attempt.credential.secret = Some(SecretField::Redacted);
            attempt.credential.extra.insert(
                "secret_redacted".into(),
                Value::String("account_password".into()),
            );
        }
        for (k, v) in extra {
            attempt.credential.extra.insert((*k).to_owned(), v.clone());
        }
        ctx.emitter.event(Payload::Credential(attempt))
    }
}

// ---------------------------------------------------------------------------------------------
// Event pump
// ---------------------------------------------------------------------------------------------

/// An object the recording kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    /// SHA-256 (hex) of the stored bytes.
    pub sha256: String,
    /// Stored size.
    pub size: u64,
    /// The recorder cut it at its size limit.
    pub truncated: bool,
}

impl StoredObject {
    /// The rsh-core reference.
    pub fn object_ref(&self) -> ObjectRef {
        ObjectRef {
            sha256: Some(self.sha256.clone()),
            size: Some(self.size),
            truncated: Some(self.truncated),
            ..ObjectRef::default()
        }
    }
}

/// Builds the events of stored content once the recording has (or has not) kept it.
pub type AfterStore = Box<dyn FnOnce(Option<StoredObject>) -> Vec<Event> + Send>;

enum Job {
    Event(Box<Event>),
    Store {
        meta: BodyMeta,
        bytes: Vec<u8>,
        then: AfterStore,
    },
}

/// The bounded queue between a synchronous engine callback (which must not block) and the
/// bus. Content to store travels through it too, bounded in bytes.
pub struct EventPump {
    tx: Mutex<Option<mpsc::Sender<Job>>>,
    emitter: Arc<Emitter>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
    queue: &'static str,
}

impl std::fmt::Debug for EventPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventPump")
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

/// The task emptying a pump.
#[derive(Debug)]
pub struct PumpTask(JoinHandle<()>);

impl EventPump {
    /// A pump of `capacity` jobs holding at most `max_bytes` of content to store, and the task
    /// that empties it into the session's emitter and recording. `queue` names it in
    /// `events_dropped` reports.
    pub fn start(
        ctx: &SessionCtx,
        capacity: usize,
        max_bytes: usize,
        queue: &'static str,
    ) -> (Arc<Self>, PumpTask) {
        let (tx, mut rx) = mpsc::channel::<Job>(capacity.max(1));
        let emitter = ctx.emitter.clone();
        let recorder = ctx.recorder.clone();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let queued = queued_bytes.clone();
        let task = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    Job::Event(e) => emitter.emit(*e).await,
                    Job::Store { meta, bytes, then } => {
                        let stored = match recorder.store_body(meta, &bytes).await {
                            Ok(entry) => Some(StoredObject {
                                sha256: entry.sha256.to_hex(),
                                size: entry.size,
                                truncated: entry.truncated,
                            }),
                            Err(e) => {
                                tracing::debug!(error = %e, "captured content not stored");
                                None
                            }
                        };
                        queued.fetch_sub(bytes.len(), Ordering::Relaxed);
                        drop(bytes);
                        for e in then(stored) {
                            emitter.emit(e).await;
                        }
                    }
                }
            }
        });
        (
            Arc::new(Self {
                tx: Mutex::new(Some(tx)),
                emitter: ctx.emitter.clone(),
                queued_bytes,
                max_bytes,
                queue,
            }),
            PumpTask(task),
        )
    }

    fn push(&self, job: Job) -> Result<(), Job> {
        match self.tx.lock().as_ref() {
            Some(tx) => tx.try_send(job).map_err(|e| match e {
                mpsc::error::TrySendError::Full(j) | mpsc::error::TrySendError::Closed(j) => j,
            }),
            None => Err(job),
        }
    }

    /// Queues `event` without waiting; a full queue drops it and the node counts the drop.
    pub fn event(&self, event: Event) {
        if self.push(Job::Event(Box::new(event))).is_err() {
            self.emitter.event_dropped(self.queue);
        }
    }

    /// Queues `bytes` to be stored in the recording (as `meta`), then the events `then`
    /// builds. Past the byte budget the content is not stored and `then` gets `None`.
    pub fn store(&self, meta: BodyMeta, bytes: Vec<u8>, then: AfterStore) {
        let len = bytes.len();
        let before = self.queued_bytes.fetch_add(len, Ordering::Relaxed);
        if before.saturating_add(len) > self.max_bytes {
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            for e in then(None) {
                self.event(e);
            }
            return;
        }
        if let Err(job) = self.push(Job::Store { meta, bytes, then }) {
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            if let Job::Store { then, .. } = job {
                for e in then(None) {
                    self.event(e);
                }
            }
        }
    }

    /// Closes the queue and waits until everything queued was emitted.
    pub async fn finish(&self, task: PumpTask) {
        drop(self.tx.lock().take());
        let _ = task.0.await;
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// The `rshoney.anomaly` event `code` of `protocol`, with extra fields.
pub fn anomaly_event(
    ctx: &SessionCtx,
    protocol: &str,
    code: &str,
    detail: &str,
    extra: &[(&str, Value)],
) -> Event {
    let mut a = AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(code.to_owned()),
        detail: Some(capped(detail)),
        ..AnomalyDetail::default()
    };
    for (k, v) in extra {
        a.extra.insert((*k).to_owned(), v.clone());
    }
    ctx.emitter.event(Payload::Anomaly(a))
}

/// The `rshoney.outbound` event of a connection the client asked the decoy to open (a
/// replication master, a migration target, a linked server): it is never opened, the verdict
/// is `denied`. `host` and `port` are as the client wrote them.
pub fn outbound_event(ctx: &SessionCtx, rule: &str, host: &str, port: Option<u16>) -> Event {
    let host = capped(host);
    let mut target = Endpoint {
        address: Some(host.clone()),
        port,
        ..Endpoint::default()
    };
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => target.ip = Some(ip),
        Err(_) if !host.is_empty() => target.domain = Some(host.clone()),
        Err(_) => {}
    }
    let mut e = ctx.emitter.event(Payload::Outbound(OutboundAttempt {
        target: target.clone(),
        url: None,
        detail: OutboundDetail {
            verdict: Some(OutboundVerdict::Denied),
            policy_rule: Some(rule.to_owned()),
            ..OutboundDetail::default()
        },
    }));
    // ECS `destination` of an outbound event is the target, not the decoy (the session
    // stamp wrote the decoy's address there).
    e.destination = Some(target);
    e
}

/// What a captured file is.
#[derive(Clone, Debug, Default)]
pub struct FileInfo {
    /// Path as the client named it.
    pub path: Option<String>,
    /// MIME type.
    pub mime_type: Option<String>,
    /// Protocol it came through.
    pub via: String,
    /// Size of the whole content (when only a prefix was kept).
    pub size: Option<u64>,
    /// SHA-256 of the whole content (when only a prefix was kept).
    pub sha256: Option<String>,
    /// Extra `rshoney.artifact` fields.
    pub extra: Vec<(String, Value)>,
}

/// The `rshoney.file` event of a captured file.
pub fn file_event(ctx: &SessionCtx, info: &FileInfo, stored: Option<&StoredObject>) -> Event {
    let name = info.path.as_deref().map(|p| {
        p.rsplit(['/', '\\'])
            .next()
            .unwrap_or(p)
            .chars()
            .take(255)
            .collect::<String>()
    });
    let sha256 = info
        .sha256
        .clone()
        .or_else(|| stored.map(|s| s.sha256.clone()));
    let mut artifact = ArtifactDetail {
        origin: Some(ArtifactOrigin::Upload),
        names: info.path.clone().map(|p| vec![capped(&p)]),
        via: Some(info.via.clone()),
        object: stored.map(StoredObject::object_ref),
        ..ArtifactDetail::default()
    };
    for (k, v) in &info.extra {
        artifact.extra.insert(k.clone(), v.clone());
    }
    ctx.emitter.event(Payload::File(FileArtifact {
        file: File {
            name: name.filter(|n| !n.is_empty()),
            path: info.path.as_deref().map(capped),
            size: info.size.or_else(|| stored.map(|s| s.size)),
            mime_type: info.mime_type.clone(),
            hash: sha256.map(|h| Hashes {
                sha256: Some(h),
                ..Hashes::default()
            }),
            ..File::default()
        },
        artifact,
    }))
}

/// Body metadata for captured content.
pub fn body_meta(label: &str, media_type: &str) -> BodyMeta {
    let mut meta = BodyMeta::new(BodyRole::Upload);
    meta.label = Some(label.to_owned());
    meta.media_type = Some(media_type.to_owned());
    meta
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/// At most [`MAX_EVENT_TEXT`] characters of `s`.
pub fn capped(s: &str) -> String {
    s.chars().take(MAX_EVENT_TEXT).collect()
}

/// Bytes as text (non-UTF-8 replaced), at most [`MAX_EVENT_TEXT`] characters.
pub fn lossy_capped(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(
        b.get(..MAX_EVENT_TEXT.saturating_mul(4).min(b.len()))
            .unwrap_or(&[]),
    );
    capped(&s)
}

/// The snake-case label of a serde unit enum value, or of the `tag` field of a tagged one.
pub fn label<T: serde::Serialize>(v: &T, tag: &str) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(Value::Object(m)) => m
            .get(tag)
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        _ => "unknown".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> BTreeMap<String, String> {
        [("os".to_owned(), "Linux 6.1".to_owned())]
            .into_iter()
            .collect()
    }

    #[test]
    fn placeholders_are_replaced_and_unknown_names_refused() {
        assert_eq!(
            substitute("os:${fact:os} x", &facts()).as_deref(),
            Ok("os:Linux 6.1 x")
        );
        assert_eq!(
            substitute("plain {version}", &facts()).as_deref(),
            Ok("plain {version}")
        );
        assert!(substitute("${fact:nope}", &facts()).is_err());
        assert!(substitute("${fact:os", &facts()).is_err());
    }

    #[test]
    fn persona_text_round_trips_with_facts() {
        let text = "a:\n  - \"os:${fact:os}\"\n  - { simple: \"PONG\" }\nb: \"0010\"\n";
        let out = persona_with_facts("p", text, &facts()).unwrap_or_else(|e| panic!("{e}"));
        let v: Value = serde_yaml_ng::from_str(&out).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v["a"][0], "os:Linux 6.1");
        assert_eq!(v["a"][1]["simple"], "PONG");
        assert_eq!(v["b"], "0010");
        assert_eq!(
            persona_with_facts("p", "x: 1\n", &facts()).as_deref(),
            Ok("x: 1\n")
        );
    }

    #[test]
    fn fact_sources_parse_as_maps() {
        let m: BTreeMap<String, FactSource> = parse_yaml(
            "facts",
            "a: { value: x }\nb: { decoy_fact: os.name }\nc: { kept: { octets: 8 } }\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.get("c"), Some(&FactSource::Kept { octets: 8 }));
        assert!(fact_path_allowed("os.name"));
        assert!(!fact_path_allowed("accounts.0.password"));
        assert!(!fact_path_allowed(".certificates"));
        assert_eq!(
            decoy_fact(&serde_json::json!({"os": {"name": "L", "n": 3}}), "os.n").as_deref(),
            Some("3")
        );
    }

    proptest::proptest! {
        #[test]
        fn substitution_never_panics(s in ".{0,256}") {
            let _ = substitute(&s, &facts());
            let _ = lossy_capped(s.as_bytes());
        }
    }
}
