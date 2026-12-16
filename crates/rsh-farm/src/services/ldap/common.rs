//! Building blocks shared by the directory services (`ldap`, CLDAP and `kerberos`):
//! descriptor loading with per-decoy facts, TLS with handshake capture, the bounded event
//! pump between a synchronous engine callback and the bus, per-source aggregation of datagram
//! telemetry, the node's amplification bound, honeytoken events and small text helpers.
//!
//! Nothing here is visible to a client: every byte a client sees comes from an engine persona,
//! a directory descriptor or a TLS persona named by a service descriptor (rule R1).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_core::Timestamp;
use rsh_core::event::{
    ActorBlock, AnomalyDetail, Event, HoneytokenAction, HoneytokenDetail, ObjectRef, Payload,
    SessionBlock,
};
use rsh_recorder::{BodyMeta, BodyRole};
use rsh_tls::{PersonaUpgrader, ServerIdentity, TlsPersona};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::events::{Basis, Emitter};
use crate::metrics::Metrics;
use crate::services::{DecoyContext, SessionCtx, SessionEnd};
use crate::shared::honeytokens::TokenRef;
use crate::shared::tls::{Captured, HandshakeCapture, tls_payload};

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 2048;
/// Most items of a list copied into an event (attributes, values, controls…).
pub const MAX_EVENT_ITEMS: usize = 64;
/// Longest fact value substituted into a document.
const MAX_FACT_LEN: usize = 512;
/// Most facts one descriptor declares.
const MAX_FACTS: usize = 64;

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/// `s` cut at [`MAX_EVENT_TEXT`] characters.
pub fn capped(s: &str) -> String {
    s.chars().take(MAX_EVENT_TEXT).collect()
}

/// Lossy text of `b`, cut at [`MAX_EVENT_TEXT`] characters.
pub fn lossy(b: &[u8]) -> String {
    capped(&String::from_utf8_lossy(b))
}

/// The snake-case label of a serde unit enum value, or the tag of a tagged one.
pub fn label<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(Value::Object(m)) => m
            .get("reason")
            .or_else(|| m.get("kind"))
            .or_else(|| m.get("event"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| m.keys().next().cloned())
            .unwrap_or_else(|| "unknown".to_owned()),
        _ => "unknown".to_owned(),
    }
}

/// A `usize` as `u64` (saturating).
pub fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------------------------
// Descriptors and facts
// ---------------------------------------------------------------------------------------------

/// Text of catalogue descriptor `kind`/`name`, with a message naming what is missing.
pub fn load(ctx: &DecoyContext<'_>, kind: &str, name: &str) -> Result<String, String> {
    ctx.catalog
        .descriptor(kind, name)
        .map_err(|e| format!("{kind}/{name}: {e}"))
}

/// Parses a YAML (or JSON) document, naming it in errors.
pub fn parse_yaml<T: serde::de::DeserializeOwned>(what: &str, text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| format!("{what}: {e}"))
}

/// How a service descriptor labels answers in events (`rshoney.response` basis): what its
/// documents were made from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasisName {
    /// Captured from the reference system.
    Exact,
    /// Validated class behaviour.
    Class,
    /// Nearest answer.
    Degraded,
    /// Written without a reference (the default: nothing claims otherwise).
    #[default]
    Synthetic,
}

impl BasisName {
    /// The farm's basis.
    pub fn basis(self) -> Basis {
        match self {
            BasisName::Exact => Basis::Exact,
            BasisName::Class => Basis::Class,
            BasisName::Degraded => Basis::Degraded,
            BasisName::Synthetic => Basis::Synthetic,
        }
    }
}

/// Where the value of a `{{name}}` placeholder comes from, per decoy. Written as a map with
/// exactly one key: `{ decoy_fact: host.fqdn }`, `{ derived: { from, transform } }`,
/// `{ kept: { octets: 16 } }` or `{ value: text }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FactSourceRepr", into = "FactSourceRepr")]
pub enum FactSource {
    /// A value of the decoy's runtime fact tree, by dotted path (`host.fqdn`,
    /// `host.netbios_domain`).
    DecoyFact(String),
    /// A value of the decoy's runtime fact tree, transformed.
    Derived {
        /// Dotted path in the fact tree.
        from: String,
        /// Transformation.
        transform: Transform,
    },
    /// `octets` random bytes in lower-case hex, generated once per decoy and kept across
    /// restarts (object GUIDs, domain identifiers, serial numbers).
    Kept {
        /// Number of random bytes (1 to 64).
        octets: u8,
    },
    /// A literal value.
    Value(String),
}

/// The written form of a [`FactSource`]: one key of four.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FactSourceRepr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decoy_fact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    derived: Option<DerivedRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kept: Option<KeptRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivedRepr {
    from: String,
    transform: Transform,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeptRepr {
    octets: u8,
}

impl TryFrom<FactSourceRepr> for FactSource {
    type Error = String;

    fn try_from(r: FactSourceRepr) -> Result<Self, String> {
        match (r.decoy_fact, r.derived, r.kept, r.value) {
            (Some(path), None, None, None) => Ok(Self::DecoyFact(path)),
            (None, Some(d), None, None) => Ok(Self::Derived {
                from: d.from,
                transform: d.transform,
            }),
            (None, None, Some(k), None) => Ok(Self::Kept { octets: k.octets }),
            (None, None, None, Some(v)) => Ok(Self::Value(v)),
            _ => Err("a fact source names exactly one of decoy_fact, derived, kept, value".into()),
        }
    }
}

impl From<FactSource> for FactSourceRepr {
    fn from(f: FactSource) -> Self {
        match f {
            FactSource::DecoyFact(path) => Self {
                decoy_fact: Some(path),
                ..Self::default()
            },
            FactSource::Derived { from, transform } => Self {
                derived: Some(DerivedRepr { from, transform }),
                ..Self::default()
            },
            FactSource::Kept { octets } => Self {
                kept: Some(KeptRepr { octets }),
                ..Self::default()
            },
            FactSource::Value(v) => Self {
                value: Some(v),
                ..Self::default()
            },
        }
    }
}

/// A transformation of a decoy fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    /// Upper case (`corp.example` → `CORP.EXAMPLE`, a realm).
    Upper,
    /// Lower case.
    Lower,
    /// A DNS name as a naming context: `corp.example` → `DC=corp,DC=example`.
    DnUpper,
    /// A DNS name as a naming context in lower case: `dc=corp,dc=example`.
    DnLower,
    /// The first label of a DNS name (`dc01.corp.example` → `dc01`).
    FirstLabel,
}

impl Transform {
    fn apply(self, v: &str) -> String {
        match self {
            Transform::Upper => v.to_uppercase(),
            Transform::Lower => v.to_lowercase(),
            Transform::DnUpper | Transform::DnLower => {
                let key = if self == Transform::DnUpper {
                    "DC"
                } else {
                    "dc"
                };
                v.trim_end_matches('.')
                    .split('.')
                    .filter(|l| !l.is_empty())
                    .map(|l| format!("{key}={l}"))
                    .collect::<Vec<_>>()
                    .join(",")
            }
            Transform::FirstLabel => v.split('.').next().unwrap_or_default().to_owned(),
        }
    }
}

/// The value at a dotted path of the decoy's fact tree, as text. The persona's account table
/// (`accounts…`, which holds passwords) is never a fact.
pub fn decoy_fact(facts: &Value, path: &str) -> Option<String> {
    if path
        .split('.')
        .find(|p| !p.is_empty())
        .is_some_and(|p| p.eq_ignore_ascii_case("accounts"))
    {
        return None;
    }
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

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// A fact value that is safe inside a double-quoted YAML string and a DN.
fn safe_value(v: &str) -> bool {
    v.chars().count() <= MAX_FACT_LEN
        && !v
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '{' | '}'))
}

/// The per-decoy values of a descriptor's `facts`. A missing decoy fact is an error (a
/// directory that names a host it does not know would contradict the decoy); kept facts are
/// generated once per decoy and service (`kind`).
pub fn resolve_facts(
    ctx: &DecoyContext<'_>,
    kind: &str,
    facts: &BTreeMap<String, FactSource>,
) -> Result<BTreeMap<String, String>, String> {
    if facts.len() > MAX_FACTS {
        return Err(format!("at most {MAX_FACTS} facts"));
    }
    let mut out = BTreeMap::new();
    for (name, source) in facts {
        if !plain_name(name) {
            return Err(format!(
                "fact {name:?}: a fact needs a plain name (letters, digits, '-', '_')"
            ));
        }
        let value = match source {
            FactSource::Value(v) => v.clone(),
            FactSource::DecoyFact(path) => decoy_fact(ctx.facts, path)
                .ok_or_else(|| format!("fact {name}: the decoy has no fact {path:?}"))?,
            FactSource::Derived { from, transform } => decoy_fact(ctx.facts, from)
                .map(|v| transform.apply(&v))
                .ok_or_else(|| format!("fact {name}: the decoy has no fact {from:?}"))?,
            FactSource::Kept { octets } => {
                if *octets == 0 || *octets > 64 {
                    return Err(format!("fact {name}: kept octets must be 1 to 64"));
                }
                let env = ctx.shared.env.clone();
                let n = usize::from(*octets);
                let bytes = ctx
                    .catalog
                    .persistent(kind, &format!("{}-{name}", ctx.decoy.id), &mut || {
                        let mut b = vec![0u8; n];
                        env.fill_random(&mut b);
                        b
                    })
                    .map_err(|e| format!("fact {name}: {e}"))?;
                hex::encode(bytes)
            }
        };
        if !safe_value(&value) {
            return Err(format!(
                "fact {name}: the value is longer than {MAX_FACT_LEN} characters or contains a control character, a quote, a backslash or a brace"
            ));
        }
        out.insert(name.clone(), value);
    }
    Ok(out)
}

/// Replaces every `{{name}}` in `text` with its fact. A placeholder without a fact is an
/// error naming the document (`what`).
pub fn substitute(
    what: &str,
    text: &str,
    facts: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let (head, tail) = rest.split_at(start);
        out.push_str(head);
        let body = tail.get(2..).unwrap_or_default();
        let Some(end) = body.find("}}") else {
            return Err(format!("{what}: unterminated placeholder"));
        };
        let name = body.get(..end).unwrap_or_default().trim();
        match facts.get(name) {
            Some(v) => out.push_str(v),
            None => {
                return Err(format!(
                    "{what}: placeholder {{{{{name}}}}} has no fact in the service descriptor"
                ));
            }
        }
        rest = body.get(end.saturating_add(2)..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

/// Loads descriptor `kind`/`name` with its placeholders replaced by `facts`; returns the text.
pub fn load_with_facts(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
    facts: &BTreeMap<String, String>,
) -> Result<String, String> {
    let text = load(ctx, kind, name)?;
    substitute(&format!("{kind}/{name}"), &text, facts)
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// TLS settings named by a service descriptor: a catalogue TLS persona and a certificate id
/// of the decoy's persona (or a catalogue certificate name).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRef {
    /// Catalogue TLS persona.
    pub tls_persona: String,
    /// Certificate id in the decoy persona (or catalogue certificate name).
    pub certificate: String,
}

/// A TLS persona and the certificate it serves.
pub struct DirTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
}

impl std::fmt::Debug for DirTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirTls")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

/// The TLS of a surface: its `tls` block, else `fallback` (the descriptor's).
pub fn resolve_tls(
    ctx: &DecoyContext<'_>,
    fallback: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<DirTls>>, String> {
    let chosen = match &ctx.surface.tls {
        Some(t) => Some(TlsRef {
            tls_persona: t.tls_persona.clone(),
            certificate: t.certificate.clone(),
        }),
        None => fallback.cloned(),
    };
    let Some(r) = chosen else {
        return Ok(None);
    };
    let persona = ctx
        .catalog
        .tls_persona(&r.tls_persona)
        .map_err(|e| e.to_string())?;
    if !persona.alpn.protocols.is_empty() {
        warnings.push(format!(
            "TLS persona {} offers ALPN {:?} on a {} surface",
            r.tls_persona, persona.alpn.protocols, ctx.surface.protocol
        ));
    }
    let identity = ctx
        .catalog
        .identity(&ctx.decoy.id, &ctx.persona.persona, &r.certificate)
        .map_err(|e| e.to_string())?;
    Ok(Some(Arc::new(DirTls { persona, identity })))
}

/// Stores the captured ClientHello and builds the TLS event.
async fn handshake_event(capture: &HandshakeCapture, ctx: &SessionCtx) -> Option<Event> {
    let captured = capture.take()?;
    let raw = match &captured {
        Captured::Completed(info) => Some(info.client_hello_raw.clone()),
        Captured::Failed {
            client_hello_raw, ..
        } => client_hello_raw.clone(),
    };
    let reference = match raw {
        Some(raw) if !raw.is_empty() => {
            let mut meta = BodyMeta::new(BodyRole::Other);
            meta.label = Some("tls-client-hello".into());
            meta.media_type = Some("application/octet-stream".into());
            match ctx.recorder.store_body(meta, &raw).await {
                Ok(entry) => Some(ObjectRef {
                    sha256: Some(entry.sha256.to_hex()),
                    size: Some(entry.size),
                    ..ObjectRef::default()
                }),
                Err(e) => {
                    tracing::debug!(error = %e, "client hello not stored");
                    None
                }
            }
        }
        _ => None,
    };
    Some(ctx.emitter.event(tls_payload(&captured, reference)))
}

/// One server handshake with capture: the clear text is recorded as a child stream, the TLS
/// event goes through `pump`, and the session's events carry the TLS summary afterwards.
pub async fn handshake(
    tls: &DirTls,
    io: BoxedIo,
    conn: &ConnInfo,
    ctx: &SessionCtx,
    pump: &EventPump,
) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
    let capture = HandshakeCapture::new();
    let upgrader = PersonaUpgrader::new(tls.persona.clone(), tls.identity.clone(), ctx.env.clone())
        .with_observer(capture.clone());
    let recording = ctx.recording_upgrader(Arc::new(upgrader));
    let result = tokio::select! {
        r = recording.upgrade(io, conn) => r,
        () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
    };
    if let Some(event) = handshake_event(&capture, ctx).await {
        pump.send(event).await;
    }
    match result {
        Ok((io, summary)) => {
            Metrics::inc(&ctx.metrics.tls_handshakes);
            ctx.emitter.set_tls(summary.clone());
            Ok((io, summary))
        }
        Err(e) => {
            Metrics::inc(&ctx.metrics.tls_failures);
            tracing::debug!(error = %e, "TLS handshake failed");
            Err(e)
        }
    }
}

/// TLS from the first byte (LDAPS). On success the returned [`ConnInfo`] carries the TLS
/// summary.
pub async fn implicit_handshake(
    tls: &DirTls,
    io: BoxedIo,
    ctx: &SessionCtx,
    pump: &EventPump,
) -> Result<(BoxedIo, ConnInfo), SessionEnd> {
    let conn = ctx.emitter.conn();
    match handshake(tls, io, &conn, ctx, pump).await {
        Ok((io, _)) => Ok((io, ctx.emitter.conn())),
        Err(_) if ctx.cancel.is_cancelled() => Err(SessionEnd::reason("cancelled")),
        Err(_) => Err(SessionEnd::reason("tls_failed")),
    }
}

/// The in-band upgrader (LDAP StartTLS) handed to an engine for one session.
pub struct StartTls {
    tls: Arc<DirTls>,
    ctx: SessionCtx,
    pump: Arc<EventPump>,
}

impl StartTls {
    /// The upgrader of one session.
    pub fn new(tls: Arc<DirTls>, ctx: SessionCtx, pump: Arc<EventPump>) -> Self {
        Self { tls, ctx, pump }
    }
}

impl TlsUpgrader for StartTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(handshake(&self.tls, io, conn, &self.ctx, &self.pump))
    }
}

// ---------------------------------------------------------------------------------------------
// Event pump
// ---------------------------------------------------------------------------------------------

fn default_event_queue() -> usize {
    1024
}

/// Bounds of the bridge between an engine and the event bus. Not visible to the client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeLimits {
    /// Events queued between the engine and the bus; past it events are dropped and counted.
    #[serde(default = "default_event_queue")]
    pub event_queue: usize,
}

impl Default for BridgeLimits {
    fn default() -> Self {
        Self {
            event_queue: default_event_queue(),
        }
    }
}

/// Name of the bridge's queue in `events_dropped` events.
pub const EVENT_QUEUE: &str = "directory-bridge";

/// The bounded queue between an engine (whose callbacks must not block) and the bus.
pub struct EventPump {
    tx: Mutex<Option<mpsc::Sender<Event>>>,
    emitter: Arc<Emitter>,
}

impl std::fmt::Debug for EventPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventPump").finish_non_exhaustive()
    }
}

/// The task emitting a session's queued events.
#[derive(Debug)]
pub struct PumpTask(JoinHandle<()>);

impl EventPump {
    /// A pump for one session, and the task that empties it into the session's emitter.
    pub fn start(ctx: &SessionCtx, capacity: usize) -> (Arc<Self>, PumpTask) {
        let (tx, mut rx) = mpsc::channel::<Event>(capacity.max(1));
        let emitter = ctx.emitter.clone();
        let task = tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                emitter.emit(e).await;
            }
        });
        (
            Arc::new(Self {
                tx: Mutex::new(Some(tx)),
                emitter: ctx.emitter.clone(),
            }),
            PumpTask(task),
        )
    }

    /// The session's emitter (to build events).
    pub fn emitter(&self) -> &Arc<Emitter> {
        &self.emitter
    }

    /// Queues `event` without waiting; a full queue drops it, and the node counts and
    /// reports the drop ([`Emitter::event_dropped`]).
    pub fn push(&self, event: Event) {
        let sent = match self.tx.lock().as_ref() {
            Some(tx) => tx.try_send(event).is_ok(),
            None => false,
        };
        if !sent {
            self.emitter.event_dropped(EVENT_QUEUE);
        }
    }

    /// Queues `event`, waiting for room.
    pub async fn send(&self, event: Event) {
        let tx = self.tx.lock().clone();
        match tx {
            Some(tx) => {
                if tx.send(event).await.is_err() {
                    self.emitter.event_dropped(EVENT_QUEUE);
                }
            }
            None => self.emitter.event_dropped(EVENT_QUEUE),
        }
    }

    /// Closes the queue and waits until every queued event was emitted.
    pub async fn finish(&self, task: PumpTask) {
        drop(self.tx.lock().take());
        let _ = task.0.await;
    }
}

/// The anomaly event of a protocol anomaly.
pub fn anomaly_payload(protocol: &str, code: &str, detail: &str) -> Payload {
    Payload::Anomaly(AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(code.to_owned()),
        detail: Some(capped(detail)),
        ..AnomalyDetail::default()
    })
}

// ---------------------------------------------------------------------------------------------
// Honeytokens
// ---------------------------------------------------------------------------------------------

/// Where a directory honeytoken lives, for `rshoney.honeytoken` events.
#[derive(Clone, Debug)]
pub struct TokenPlace {
    /// Decoy id.
    pub decoy: String,
    /// Profile bundle id (`name@version`).
    pub profile: String,
}

impl TokenPlace {
    /// The `emitted` (handed to a source) or `tripped` (used) event detail of `token`, with
    /// the platform's keyed hash of the token identity (never a secret value): the same token
    /// always gives the same hash, so the pipeline ties an emission to a later trip.
    pub fn detail(
        &self,
        ctx: &crate::shared::honeytokens::NodeHoneytokens,
        token: &str,
        session: &str,
        planted_in: &str,
        tripped: bool,
    ) -> HoneytokenDetail {
        let r = TokenRef {
            decoy: &self.decoy,
            profile: &self.profile,
            pack: None,
            token,
            kind: "credential",
        };
        let mut d = ctx.emitted(&r, session, &capped(planted_in));
        if tripped {
            d.action = Some(HoneytokenAction::Tripped);
            d.observed_on = Some("decoy".into());
            d.observed_system = Some(self.decoy.clone());
            d.trip_source = Some("decoy".into());
        }
        d
    }
}

// ---------------------------------------------------------------------------------------------
// Datagrams: the node's amplification bound and aggregated telemetry
// ---------------------------------------------------------------------------------------------

/// The largest total reply to one datagram of `request_len` bytes that stays inside the
/// node's amplification guard whatever was sent before: `ratio × request_len`, without the
/// guard's allowance, so that every source stays within `ratio × bytes received` (the guard
/// counts replies and timer sends against `allowance + ratio × received`).
pub fn node_reply_bound(ctx: &DecoyContext<'_>, request_len: usize) -> usize {
    reply_bound(
        ctx.shared.config.limits.datagram.amplification_ratio,
        request_len,
    )
}

/// See [`node_reply_bound`].
pub fn reply_bound(ratio: f64, request_len: usize) -> usize {
    let ratio = if ratio.is_finite() {
        ratio.max(0.0)
    } else {
        0.0
    };
    #[allow(clippy::cast_precision_loss)]
    let bound = ratio * (request_len as f64);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    if bound >= usize::MAX as f64 {
        usize::MAX
    } else {
        bound as usize
    }
}

/// Node-side aggregation of a datagram service's telemetry (descriptor section
/// `node.events`): per source and window, the first event of each kind is published and
/// repeats are counted; a summary closes the window; a global token bucket caps what is
/// published. Credential attempts are always published (the engines' own rate budgets bound
/// how many a flood can cause).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AggregationSettings {
    /// Window length, in milliseconds, counted from a source's first datagram.
    pub window_ms: u64,
    /// Sources with an open window; the oldest window is closed early to make room.
    pub max_sources: usize,
    /// Distinct event kinds counted per window (and first occurrences published).
    pub max_kinds_per_source: usize,
    /// Events published at once (token bucket burst), all sources together.
    pub burst: u32,
    /// Sustained events per second, all sources together.
    pub per_sec: u32,
}

impl Default for AggregationSettings {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            max_sources: 1_024,
            max_kinds_per_source: 32,
            burst: 200,
            per_sec: 50,
        }
    }
}

impl AggregationSettings {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.window_ms == 0
            || self.max_sources == 0
            || self.max_kinds_per_source == 0
            || self.burst == 0
        {
            return Err(
                "node.events: window_ms, max_sources, max_kinds_per_source and burst must be positive"
                    .into(),
            );
        }
        Ok(())
    }
}

/// A closed window, published as the `aggregate` of a summary event.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct WindowSummary {
    /// The source (absent for the overflow summary of evicted windows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// First source port seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// Decoy address of the first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<SocketAddr>,
    /// Node session of the window's first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Actor key of the window's first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Window start (first datagram).
    pub start: Timestamp,
    /// Last datagram.
    pub end: Timestamp,
    /// Datagrams received.
    pub datagrams: u64,
    /// Their bytes.
    pub bytes_in: u64,
    /// Datagrams sent back.
    pub replies: u64,
    /// Their bytes.
    pub bytes_out: u64,
    /// Items by kind.
    pub counts: BTreeMap<String, u64>,
    /// Items whose kind did not fit in the table.
    pub other_kinds: u64,
    /// Events published during the window.
    pub published: u64,
    /// Repeats of a kind already published (counted only).
    pub repeats: u64,
    /// Items not published because the event budget was spent.
    pub suppressed: u64,
}

struct Window {
    opened: Duration,
    seen: HashSet<u64>,
    summary: WindowSummary,
}

struct Bucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Duration,
}

impl Bucket {
    fn new(cap: u32, per_sec: u32, now: Duration) -> Self {
        Self {
            tokens: f64::from(cap),
            cap: f64::from(cap),
            rate: f64::from(per_sec),
            last: now,
        }
    }

    fn take(&mut self, now: Duration) -> bool {
        let dt = now.saturating_sub(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + dt * self.rate).min(self.cap);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-source, per-window aggregation of datagram telemetry with a global budget.
pub struct Aggregator {
    settings: AggregationSettings,
    windows: HashMap<IpAddr, Window>,
    order: VecDeque<IpAddr>,
    closed: Vec<WindowSummary>,
    budget: Bucket,
    hasher: RandomState,
    published: u64,
    suppressed: u64,
}

impl std::fmt::Debug for Aggregator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aggregator")
            .field("windows", &self.windows.len())
            .field("published", &self.published)
            .field("suppressed", &self.suppressed)
            .finish_non_exhaustive()
    }
}

/// Aggregation counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AggregatorStats {
    /// Open windows.
    pub windows: usize,
    /// Events published (items and summaries).
    pub published: u64,
    /// Items and summaries not published because the budget was spent.
    pub suppressed: u64,
}

impl Aggregator {
    /// An aggregator starting at monotonic time `now`.
    pub fn new(settings: AggregationSettings, now: Duration) -> Self {
        let budget = Bucket::new(settings.burst, settings.per_sec, now);
        Self {
            settings,
            windows: HashMap::new(),
            order: VecDeque::new(),
            closed: Vec::new(),
            budget,
            hasher: RandomState::new(),
            published: 0,
            suppressed: 0,
        }
    }

    /// Counters.
    pub fn stats(&self) -> AggregatorStats {
        AggregatorStats {
            windows: self.windows.len(),
            published: self.published,
            suppressed: self.suppressed,
        }
    }

    fn close(&mut self, ip: IpAddr) {
        if let Some(w) = self.windows.remove(&ip) {
            self.closed.push(w.summary);
        }
    }

    /// Records one datagram of `conn`'s peer and the replies sent to it.
    pub fn datagram(
        &mut self,
        now: Duration,
        wall: Timestamp,
        conn: &ConnInfo,
        actor: Option<&str>,
        bytes_in: usize,
        replies: &[bytes::Bytes],
    ) {
        let ip = conn.peer.ip();
        if !self.windows.contains_key(&ip) {
            while self.windows.len() >= self.settings.max_sources.max(1) {
                match self.order.pop_front() {
                    Some(old) => self.close(old),
                    None => break,
                }
            }
            self.windows.insert(
                ip,
                Window {
                    opened: now,
                    seen: HashSet::new(),
                    summary: WindowSummary {
                        source: Some(ip),
                        source_port: Some(conn.peer.port()),
                        local: Some(conn.local),
                        session_id: Some(conn.session_id.clone()),
                        actor: actor.map(str::to_owned),
                        start: wall,
                        end: wall,
                        datagrams: 0,
                        bytes_in: 0,
                        replies: 0,
                        bytes_out: 0,
                        counts: BTreeMap::new(),
                        other_kinds: 0,
                        published: 0,
                        repeats: 0,
                        suppressed: 0,
                    },
                },
            );
            self.order.push_back(ip);
        }
        if let Some(w) = self.windows.get_mut(&ip) {
            let s = &mut w.summary;
            s.datagrams = s.datagrams.saturating_add(1);
            s.bytes_in = s.bytes_in.saturating_add(as_u64(bytes_in));
            s.replies = s.replies.saturating_add(as_u64(replies.len()));
            s.bytes_out = s
                .bytes_out
                .saturating_add(replies.iter().map(|r| as_u64(r.len())).sum());
            s.end = wall;
        }
    }

    /// Offers one event of kind `category` from `source` (`dedup` says what makes two the
    /// same; hashed in memory, never published). Returns whether to publish it now. `always`
    /// publishes regardless of repeats and budget (credential attempts).
    pub fn offer(
        &mut self,
        now: Duration,
        source: IpAddr,
        category: &str,
        dedup: &str,
        always: bool,
    ) -> bool {
        let hash = self.hasher.hash_one(dedup);
        let max_kinds = self.settings.max_kinds_per_source;
        let category: String = category.chars().take(96).collect();
        let Some(w) = self.windows.get_mut(&source) else {
            if always {
                self.published = self.published.saturating_add(1);
                return true;
            }
            let ok = self.budget.take(now);
            if ok {
                self.published = self.published.saturating_add(1);
            } else {
                self.suppressed = self.suppressed.saturating_add(1);
            }
            return ok;
        };
        let s = &mut w.summary;
        if let Some(c) = s.counts.get_mut(&category) {
            *c = c.saturating_add(1);
        } else if s.counts.len() < max_kinds.saturating_mul(2) {
            s.counts.insert(category, 1);
        } else {
            s.other_kinds = s.other_kinds.saturating_add(1);
        }
        if always {
            s.published = s.published.saturating_add(1);
            self.published = self.published.saturating_add(1);
            return true;
        }
        let first = if w.seen.contains(&hash) {
            false
        } else if w.seen.len() < max_kinds {
            w.seen.insert(hash);
            true
        } else {
            false
        };
        if !first {
            s.repeats = s.repeats.saturating_add(1);
            return false;
        }
        if !self.budget.take(now) {
            s.suppressed = s.suppressed.saturating_add(1);
            self.suppressed = self.suppressed.saturating_add(1);
            return false;
        }
        s.published = s.published.saturating_add(1);
        self.published = self.published.saturating_add(1);
        true
    }

    /// Closes the windows that ended by `now` (and those evicted earlier) and returns the
    /// summaries worth publishing (more than one datagram, or something not published),
    /// within the budget.
    pub fn close_due(&mut self, now: Duration) -> Vec<WindowSummary> {
        let len = Duration::from_millis(self.settings.window_ms.max(1));
        loop {
            let due = match self.order.front().and_then(|ip| self.windows.get(ip)) {
                Some(w) => w.opened.saturating_add(len) <= now,
                None => {
                    // A stale order entry (window already closed by eviction).
                    if self.order.front().is_some() {
                        self.order.pop_front();
                        continue;
                    }
                    false
                }
            };
            if !due {
                break;
            }
            if let Some(ip) = self.order.pop_front() {
                self.close(ip);
            }
        }
        let mut out = Vec::new();
        for s in std::mem::take(&mut self.closed) {
            let needed = s.datagrams > 1 || s.repeats > 0 || s.suppressed > 0 || s.other_kinds > 0;
            if !needed {
                continue;
            }
            if self.budget.take(now) {
                self.published = self.published.saturating_add(1);
                out.push(s);
            } else {
                self.suppressed = self.suppressed.saturating_add(1);
            }
        }
        out
    }

    /// Closes every window (shutdown) and returns what [`Self::close_due`] would.
    pub fn close_all(&mut self, now: Duration) -> Vec<WindowSummary> {
        while let Some(ip) = self.order.pop_front() {
            self.close(ip);
        }
        self.close_due(now)
    }
}

/// Re-stamps an event built with another connection's emitter for `summary`'s source.
pub fn restamp(e: &mut Event, summary: &WindowSummary) {
    let Some(source) = summary.source else {
        e.source = None;
        e.rshoney.session = None;
        e.rshoney.actor = None;
        return;
    };
    let src = e.source.get_or_insert_with(Default::default);
    src.ip = Some(source);
    src.port = summary.source_port;
    if let Some(l) = summary.local {
        let dst = e.destination.get_or_insert_with(Default::default);
        dst.ip = Some(l.ip());
        dst.port = Some(l.port());
    }
    e.network_mut().network_type = Some(if source.is_ipv4() { "ipv4" } else { "ipv6" }.to_owned());
    e.rshoney.session = summary.session_id.as_ref().map(|s| SessionBlock {
        id: Some(s.clone()),
        ..SessionBlock::default()
    });
    e.rshoney.actor = summary.actor.as_ref().map(|a| {
        let mut block = ActorBlock::default();
        block
            .extra
            .insert("key".to_owned(), Value::String(a.clone()));
        block
    });
}

/// The summary event of a closed window: `payload` carries the aggregate; it is stamped for
/// the window's source.
pub fn summary_event(emitter: &Emitter, payload: Payload, summary: &WindowSummary) -> Event {
    let mut e = emitter.event(payload);
    e.event.action = Some("datagram-summary".into());
    e.event.start = Some(summary.start);
    e.event.end = Some(summary.end);
    e.event.duration = summary
        .end
        .duration_since(summary.start)
        .and_then(|d| u64::try_from(d.as_nanos()).ok());
    restamp(&mut e, summary);
    e
}

// ---------------------------------------------------------------------------------------------
// Kept randomness
// ---------------------------------------------------------------------------------------------

/// An [`Env`] whose randomness is a deterministic stream from a seed kept with the node
/// (`ctx.catalog.persistent`), and whose clocks are another env's. Used only to generate
/// per-decoy secrets that must survive restarts and rebuilds (a decoy's ticket-granting keys),
/// so that nothing secret is ever written in a descriptor and no real key can be configured.
pub struct SeededEnv {
    inner: Arc<dyn Env>,
    seed: [u8; 32],
    label: &'static str,
    counter: Mutex<u64>,
}

impl std::fmt::Debug for SeededEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeededEnv")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl SeededEnv {
    /// A stream for `label` from `seed` (at least 32 bytes are used; shorter seeds are
    /// hashed first).
    pub fn new(inner: Arc<dyn Env>, seed: &[u8], label: &'static str) -> Self {
        let digest: [u8; 32] = Sha256::digest(seed).into();
        Self {
            inner,
            seed: digest,
            label,
            counter: Mutex::new(0),
        }
    }
}

impl Env for SeededEnv {
    fn now(&self) -> SystemTime {
        self.inner.now()
    }

    fn monotonic(&self) -> Duration {
        self.inner.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        let mut counter = self.counter.lock();
        for chunk in buf.chunks_mut(32) {
            let mut h = Sha256::new();
            h.update(b"rsh-farm/kept-stream/v1");
            h.update(self.label.as_bytes());
            h.update([0]);
            h.update(self.seed);
            h.update(counter.to_be_bytes());
            *counter = counter.wrapping_add(1);
            let block = h.finalize();
            for (d, s) in chunk.iter_mut().zip(block.iter()) {
                *d = *s;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_replaced_and_unknown_ones_refused() {
        let mut f = BTreeMap::new();
        f.insert("host".to_owned(), "dc01.corp.example".to_owned());
        assert_eq!(
            substitute("d", "a: \"{{host}}\" b: {{ host }}", &f).unwrap_or_default(),
            "a: \"dc01.corp.example\" b: dc01.corp.example"
        );
        assert!(
            substitute("d", "{{missing}}", &f)
                .err()
                .is_some_and(|e| e.contains("missing"))
        );
        assert!(substitute("d", "{{host", &f).is_err());
        assert_eq!(
            substitute("d", "no placeholder", &f).as_deref(),
            Ok("no placeholder")
        );
    }

    #[test]
    fn transforms() {
        assert_eq!(
            Transform::DnUpper.apply("corp.example."),
            "DC=corp,DC=example"
        );
        assert_eq!(
            Transform::DnLower.apply("corp.example"),
            "dc=corp,dc=example"
        );
        assert_eq!(Transform::Upper.apply("corp.example"), "CORP.EXAMPLE");
        assert_eq!(Transform::FirstLabel.apply("dc01.corp.example"), "dc01");
        let tree = serde_json::json!({
            "host": { "fqdn": "dc01.corp.example" },
            "accounts": [{ "password": "x" }]
        });
        assert_eq!(
            decoy_fact(&tree, "host.fqdn").as_deref(),
            Some("dc01.corp.example")
        );
        assert_eq!(decoy_fact(&tree, "accounts.0.password"), None);
        assert!(!safe_value("a\"b"));
        assert!(!safe_value("a\nb"));
        assert!(safe_value("Example Corp, Ltd."));
    }

    #[test]
    fn reply_bound_is_the_ratio_without_allowance() {
        assert_eq!(reply_bound(12.0, 100), 1200);
        assert_eq!(reply_bound(0.0, 100), 0);
        assert_eq!(reply_bound(f64::NAN, 100), 0);
        assert_eq!(reply_bound(1.5, 3), 4);
    }

    #[test]
    fn seeded_env_is_deterministic_per_seed_and_label() {
        let inner: Arc<dyn Env> = Arc::new(rsh_base::TestEnv::default());
        let a = SeededEnv::new(inner.clone(), b"seed", "x");
        let b = SeededEnv::new(inner.clone(), b"seed", "x");
        let c = SeededEnv::new(inner, b"seed", "y");
        let (mut x, mut y, mut z) = ([0u8; 48], [0u8; 48], [0u8; 48]);
        a.fill_random(&mut x);
        b.fill_random(&mut y);
        c.fill_random(&mut z);
        assert_eq!(x, y);
        assert_ne!(x, z);
        let mut next = [0u8; 48];
        a.fill_random(&mut next);
        assert_ne!(x, next);
    }

    #[test]
    fn aggregation_publishes_first_of_a_kind_and_always_credentials() {
        let mut a = Aggregator::new(
            AggregationSettings {
                window_ms: 1_000,
                max_sources: 2,
                max_kinds_per_source: 2,
                burst: 3,
                per_sec: 0,
            },
            Duration::ZERO,
        );
        let conn = ConnInfo {
            peer: SocketAddr::from(([203, 0, 113, 1], 1000)),
            local: SocketAddr::from(([192, 0, 2, 10], 389)),
            transport: rsh_base::Transport::Udp,
            decoy_id: "d".into(),
            session_id: "s".into(),
            tls: None,
        };
        let wall =
            Timestamp::from_unix_seconds(1_767_225_600).unwrap_or_else(|| panic!("timestamp"));
        let t = Duration::from_millis(1);
        let ip = conn.peer.ip();
        a.datagram(t, wall, &conn, None, 50, &[]);
        assert!(a.offer(t, ip, "q", "q1", false));
        assert!(!a.offer(t, ip, "q", "q1", false), "repeat");
        assert!(a.offer(t, ip, "q", "q2", false));
        assert!(!a.offer(t, ip, "q", "q3", false), "kinds exhausted");
        for _ in 0..10 {
            assert!(a.offer(t, ip, "credential", "c", true));
        }
        a.datagram(t, wall, &conn, None, 50, &[bytes::Bytes::from_static(b"r")]);
        let s = a.close_due(Duration::from_secs(5));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].datagrams, 2);
        assert_eq!(s[0].replies, 1);
        assert_eq!(s[0].counts.get("credential"), Some(&10));
        assert_eq!(a.stats().windows, 0);
    }
}
