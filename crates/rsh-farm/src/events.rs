//! Events: the bus-backed [`EventSink`] and the per-session [`Emitter`].
//!
//! The sink never blocks and never loses an accepted event: it hands the serialised event to
//! rsh-bus's [`SpoolingPublisher`], which keeps it in memory, spools it to disk while the bus
//! is unreachable and replays it in order. Only when both the queue and the spool are full is
//! an event refused, and that is counted.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use rsh_base::{BoxFuture, CapturedSecret, ConnInfo, Env};
use rsh_bus::OutboundMessage;
use rsh_bus::spool::SpoolingPublisher;
use rsh_core::event::{
    ActorBlock, AnomalyDetail, ConnectionDetail, ConnectionEvent, ConnectionPhase, Dataset,
    DecoyBlock, Event, Payload, SecretField, TransactionBlock,
};
use rsh_core::ids::TransactionId;
use rsh_core::ports::{EventSink, PortError};
use rsh_core::{ExposureClass, Fidelity, ResponseSource, Timestamp};

use crate::metrics::Metrics;
use crate::sequence::EventSequencer;
use crate::shared::auth::HoneyAuth;
use crate::shared::redact::{Reported, reported_by};

/// Content type of event payloads.
pub const CONTENT_TYPE: &str = "application/json";
/// Schema version header value.
pub const SCHEMA_VERSION: &str = "1";

/// Subject for an event: `<prefix>.<dataset without "rshoney.">`.
pub fn subject_for(prefix: &str, event: &Event) -> String {
    let ds = event.dataset().as_str();
    let suffix = ds.strip_prefix("rshoney.").unwrap_or(ds);
    format!("{prefix}.{suffix}")
}

/// Publishes events through the store-and-forward publisher.
///
/// Every message carries the producer identity (`Rsh-Producer-Id`), the content type, the
/// schema version and the event id as idempotency key; every event gets the next
/// `event.sequence` number of this producer ([`EventSequencer`]), assigned under the same
/// lock as the hand-over to the publisher so that the bus sees increasing numbers.
pub struct BusEventSink {
    publisher: Arc<SpoolingPublisher>,
    prefix: String,
    redact: bool,
    metrics: Arc<Metrics>,
    producer_id: String,
    sequencer: Arc<EventSequencer>,
    order: Mutex<()>,
}

impl std::fmt::Debug for BusEventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusEventSink")
            .field("prefix", &self.prefix)
            .field("redact", &self.redact)
            .finish_non_exhaustive()
    }
}

impl BusEventSink {
    /// A sink over `publisher`, publishing as `producer_id`, numbering events with
    /// `sequencer`.
    pub fn new(
        publisher: Arc<SpoolingPublisher>,
        prefix: impl Into<String>,
        redact: bool,
        metrics: Arc<Metrics>,
        producer_id: impl Into<String>,
        sequencer: Arc<EventSequencer>,
    ) -> Self {
        Self {
            publisher,
            prefix: prefix.into(),
            redact,
            metrics,
            producer_id: producer_id.into(),
            sequencer,
            order: Mutex::new(()),
        }
    }

    /// The sequencer (shutdown writes its high-water mark).
    pub fn sequencer(&self) -> &Arc<EventSequencer> {
        &self.sequencer
    }

    /// The publisher (health, shutdown).
    pub fn publisher(&self) -> &Arc<SpoolingPublisher> {
        &self.publisher
    }

    fn submit(&self, event: &Event) -> Result<(), PortError> {
        let mut event = if self.redact && event.has_clear_secret() {
            event.redacted()
        } else {
            event.clone()
        };
        let _order = self.order.lock();
        event.event.sequence = self.sequencer.next();
        let payload = event.to_json_string();
        let mut msg = OutboundMessage::new(subject_for(&self.prefix, &event), payload)
            .content_type(CONTENT_TYPE)
            .schema_version(SCHEMA_VERSION)
            .producer_id(self.producer_id.clone());
        if let Some(id) = &event.event.id {
            msg = msg.idempotency_key(id.clone());
        }
        match self.publisher.try_submit(msg) {
            Ok(()) => {
                Metrics::inc(&self.metrics.events_submitted);
                Ok(())
            }
            Err(e) => {
                Metrics::inc(&self.metrics.events_rejected);
                tracing::warn!(error = %e, "event refused by the bus publisher");
                Err(PortError::Unavailable(e.to_string()))
            }
        }
    }
}

impl EventSink for BusEventSink {
    fn publish<'a>(&'a self, event: &'a Event) -> BoxFuture<'a, Result<(), PortError>> {
        let r = self.submit(event);
        Box::pin(async move { r })
    }
}

/// How a response was produced, for `rshoney.response`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// Exact or parametric replica route.
    Exact,
    /// Validated class rule.
    Class,
    /// Nearest answer after a miss.
    Degraded,
    /// The real software in a twin.
    Twin,
    /// Generated with no reference.
    Synthetic,
}

impl Basis {
    /// Label written to `rshoney.response.basis`.
    pub fn as_str(self) -> &'static str {
        match self {
            Basis::Exact => "exact",
            Basis::Class => "class",
            Basis::Degraded => "degraded",
            Basis::Twin => "twin",
            Basis::Synthetic => "synthetic",
        }
    }

    /// The rsh-core source and fidelity.
    pub fn source_fidelity(self) -> (ResponseSource, Fidelity) {
        match self {
            Basis::Exact | Basis::Class => (ResponseSource::Replica, Fidelity::Exact),
            Basis::Degraded => (ResponseSource::Degraded, Fidelity::Degraded),
            Basis::Twin => (ResponseSource::Twin, Fidelity::Real),
            Basis::Synthetic => (ResponseSource::Synthetic, Fidelity::Synthetic),
        }
    }
}

/// The anomaly payload `code` of `protocol`, its detail capped to
/// [`crate::shared::text::EVENT_TEXT`] characters.
pub fn anomaly_payload(protocol: &str, code: &str, detail: &str) -> Payload {
    Payload::Anomaly(AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(code.to_owned()),
        detail: Some(crate::shared::text::capped(detail)),
        ..AnomalyDetail::default()
    })
}

/// Writes the response annotations of `event`.
pub fn annotate_response(event: &mut Event, basis: Basis, route: Option<&str>) {
    let (source, fidelity) = basis.source_fidelity();
    let r = event.response_mut();
    r.source = Some(source);
    r.fidelity = Some(fidelity);
    if let Some(route) = route {
        r.route = Some(route.to_owned());
    }
    r.extra.insert(
        "basis".to_owned(),
        serde_json::Value::String(basis.as_str().to_owned()),
    );
}

/// Decoy facts stamped on every event of a session.
#[derive(Clone, Debug)]
pub struct DecoyStamp {
    /// Decoy id.
    pub decoy_id: String,
    /// Persona slug.
    pub persona: String,
    /// Profile `name@version`, when the service is profile-backed.
    pub profile: Option<String>,
    /// Exposure class.
    pub exposure: ExposureClass,
}

/// Builds and emits a session's events with its common annotations.
pub struct Emitter {
    sink: Arc<dyn EventSink>,
    env: Arc<dyn Env>,
    node: String,
    stamp: DecoyStamp,
    conn: Mutex<ConnInfo>,
    actor: Option<String>,
    sequence: AtomicU64,
    metrics: Arc<Metrics>,
    emitted: AtomicU64,
    drops: Mutex<Drops>,
    redactor: Option<Arc<HoneyAuth>>,
    engine_cuts: OnceLock<Box<[usize]>>,
    reported: Reported,
}

/// Events a service dropped through this emitter, and what was reported of them.
#[derive(Default)]
struct Drops {
    dropped: u64,
    reported: u64,
    queue: Option<String>,
    last_report: Option<std::time::Duration>,
    /// Credential events the sink refused whose password nothing else reports, and how many
    /// of them an event has said so for.
    refused_credentials: u64,
    refused_said: u64,
}

/// Minimum interval between two `events_dropped` events of one emitter (the count keeps
/// accumulating in between; the last part is reported by [`Emitter::flush_dropped`]).
pub const DROP_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

impl std::fmt::Debug for Emitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Emitter")
            .field("decoy", &self.stamp.decoy_id)
            .finish_non_exhaustive()
    }
}

/// A random event id (32 hex characters).
pub fn event_id(env: &dyn Env) -> String {
    hex::encode(rsh_base::random_array::<16>(env))
}

impl Emitter {
    /// An emitter for one session.
    pub fn new(
        sink: Arc<dyn EventSink>,
        env: Arc<dyn Env>,
        node: impl Into<String>,
        stamp: DecoyStamp,
        conn: ConnInfo,
        actor: Option<String>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            sink,
            env,
            node: node.into(),
            stamp,
            conn: Mutex::new(conn),
            actor,
            sequence: AtomicU64::new(0),
            metrics,
            emitted: AtomicU64::new(0),
            drops: Mutex::new(Drops::default()),
            redactor: None,
            engine_cuts: OnceLock::new(),
            reported: Reported::default(),
        }
    }

    /// This emitter, redacting the passwords `auth` holds from every event it publishes: a
    /// clear credential secret that holds one becomes `Redacted` (with
    /// `rshoney.credential.secret_redacted: account_password`), and every text field that
    /// holds one has it replaced by [`crate::shared::auth::REDACTED`]. The node sets the
    /// decoy's policy on every session emitter, so no service can publish a persona
    /// password, whatever field the attacker typed it in.
    #[must_use]
    pub fn with_redactor(mut self, auth: Arc<HoneyAuth>) -> Self {
        self.redactor = Some(auth);
        self
    }

    /// Says at which lengths (in bytes) the session's engine cuts the client text it
    /// reports: a value cut there loses the start of a persona password it ends with
    /// ([`crate::shared::redact::trim_cut`]). Said once, by the service.
    pub fn engine_cuts(&self, limits: &[usize]) {
        let _ = self.engine_cuts.set(limits.into());
    }

    /// The passwords the session's credential events report: the only ones a service may cut
    /// out of its other events ([`crate::shared::redact`]).
    pub fn reported(&self) -> &Reported {
        &self.reported
    }

    /// `event` will not be published: what it alone reports is not reported after all.
    /// `true` when that leaves a password without a credential event.
    pub(crate) fn withdraw(&self, event: &Event) -> bool {
        reported_by(event).is_some_and(|secret| self.reported.withdraw(secret))
    }

    /// The redaction policy, when set.
    pub fn redactor(&self) -> Option<&Arc<HoneyAuth>> {
        self.redactor.as_ref()
    }

    /// `event` without any persona password, or `None` when it held one that could not be
    /// removed (the event is then withheld and counted).
    fn scrub(&self, mut event: Box<Event>) -> Option<Box<Event>> {
        let Some(auth) = self.redactor.as_deref() else {
            return Some(event);
        };
        if !auth.has_secrets() {
            return Some(event);
        }
        let mut redacted = false;
        if let Some(c) = event.rshoney.credential.as_mut()
            && let Some(SecretField::Clear { value }) = &c.secret
        {
            let holds = match value {
                CapturedSecret::Plaintext { password } => {
                    auth.contains_password(password.as_bytes())
                }
                CapturedSecret::PlaintextBytes { password } => auth.contains_password(password),
                _ => false,
            };
            if holds {
                c.secret = Some(SecretField::Redacted);
                c.extra.insert(
                    "secret_redacted".into(),
                    serde_json::Value::String("account_password".into()),
                );
                redacted = true;
            }
        }
        let mut value = match serde_json::to_value(&*event) {
            Ok(v) => v,
            Err(_) => {
                Metrics::inc(&self.metrics.events_redaction_failed);
                return None;
            }
        };
        let trimmed = self
            .engine_cuts
            .get()
            .is_some_and(|limits| crate::shared::redact::trim_cut_values(&mut value, limits));
        // `|`, not `||`: whole passwords are replaced whether or not a cut one was.
        if auth.redact_json(&mut value) | trimmed {
            match serde_json::from_value::<Event>(value) {
                Ok(e) => {
                    event = Box::new(e);
                    redacted = true;
                }
                Err(_) => {
                    Metrics::inc(&self.metrics.events_redaction_failed);
                    tracing::warn!(
                        dataset = %event.dataset().as_str(),
                        "event withheld: a redacted copy could not be rebuilt"
                    );
                    return None;
                }
            }
        }
        if redacted {
            Metrics::inc(&self.metrics.events_redacted);
        }
        Some(event)
    }

    /// Notes that a service dropped one of its events, for example because its own event
    /// queue was full. Never blocks and never allocates per drop: the node counts it
    /// (`service_events_dropped`) and reports it as an `rshoney.anomaly` event with code
    /// `events_dropped`, carrying the number dropped since the last report: at once with the
    /// next event of this emitter, at most once per [`DROP_REPORT_INTERVAL`], and finally
    /// when the session ends. `queue` names the queue (a short constant such as
    /// `"mail-bridge"`).
    pub fn event_dropped(&self, queue: &str) {
        Metrics::inc(&self.metrics.service_events_dropped);
        let mut d = self.drops.lock();
        d.dropped = d.dropped.saturating_add(1);
        if d.queue.is_none() {
            d.queue = Some(queue.chars().take(64).collect());
        }
    }

    /// Events dropped through [`Self::event_dropped`] so far.
    pub fn dropped(&self) -> u64 {
        self.drops.lock().dropped
    }

    /// The `events_dropped` event due now, if any (`force` ignores the interval).
    fn drop_report(&self, force: bool) -> Option<Event> {
        let now = self.env.monotonic();
        let (count, total, queue) = {
            let mut d = self.drops.lock();
            if d.dropped <= d.reported {
                return None;
            }
            if !force
                && d.last_report
                    .is_some_and(|t| now.saturating_sub(t) < DROP_REPORT_INTERVAL)
            {
                return None;
            }
            let count = d.dropped.saturating_sub(d.reported);
            d.reported = d.dropped;
            d.last_report = Some(now);
            (count, d.dropped, d.queue.clone().unwrap_or_default())
        };
        let mut a = AnomalyDetail {
            protocol: Some("farm".into()),
            code: Some("events_dropped".into()),
            detail: Some(format!(
                "{count} events dropped by the service queue {queue}"
            )),
            ..AnomalyDetail::default()
        };
        a.extra
            .insert("dropped".into(), serde_json::Value::from(count));
        a.extra
            .insert("dropped_total".into(), serde_json::Value::from(total));
        a.extra
            .insert("queue".into(), serde_json::Value::String(queue));
        Some(self.event(Payload::Anomaly(a)))
    }

    /// Emits the `events_dropped` event for drops not reported yet, whatever the interval.
    /// The node calls it when a session or timer call ends; a service holding an emitter of
    /// its own calls it when done with it.
    pub async fn flush_dropped(&self) {
        if let Some(e) = self.drop_report(true) {
            self.publish(Box::new(e)).await;
        }
        self.say_refused_credentials().await;
    }

    /// Emits the `events_dropped` event for drops not reported yet, unless one was emitted
    /// less than [`DROP_REPORT_INTERVAL`] ago.
    pub async fn report_dropped(&self) {
        if let Some(e) = self.drop_report(false) {
            self.publish(Box::new(e)).await;
        }
    }

    /// The session's connection (with TLS once upgraded).
    pub fn conn(&self) -> ConnInfo {
        self.conn.lock().clone()
    }

    /// Records the TLS summary after an upgrade.
    pub fn set_tls(&self, tls: rsh_base::TlsSummary) {
        self.conn.lock().tls = Some(tls);
    }

    /// The decoy stamp.
    pub fn stamp(&self) -> &DecoyStamp {
        &self.stamp
    }

    /// Overrides the profile reference (for services bound to several profiles).
    pub fn node(&self) -> &str {
        &self.node
    }

    /// Events emitted so far.
    pub fn emitted(&self) -> u64 {
        self.emitted.load(Ordering::Relaxed)
    }

    /// A new event carrying `payload` and the session's annotations.
    ///
    /// `source` and `destination` come from the session's connection, except the
    /// `destination` of an outbound event (`rshoney.outbound`): that is the target the client
    /// asked the decoy to reach, which the payload set, not the decoy's own address.
    pub fn event(&self, payload: Payload) -> Event {
        let mut e = Event::from_payload(Timestamp::now(self.env.as_ref()), payload);
        e.event.id = Some(event_id(self.env.as_ref()));
        let conn = self.conn.lock().clone();
        let target = match e.dataset() {
            Dataset::Outbound => e.destination.take(),
            _ => None,
        };
        e.set_conn(&conn);
        if target.is_some() {
            e.destination = target;
        }
        *e.decoy_mut() = DecoyBlock {
            id: Some(self.stamp.decoy_id.clone()),
            persona: Some(self.stamp.persona.clone()),
            profile: self.stamp.profile.clone(),
            exposure: Some(self.stamp.exposure),
            ..DecoyBlock::default()
        };
        if let Some(a) = &self.actor {
            // The farm's actor key (source address or prefix) is a state key, not an rsh-core
            // actor id (`act_…`, assigned by attribution): it travels as `rshoney.actor.key`.
            let mut block = ActorBlock::default();
            block
                .extra
                .insert("key".to_owned(), serde_json::Value::String(a.clone()));
            e.rshoney.actor = Some(block);
        }
        // What this credential event reports may be cut out of the session's other events.
        if let Some(secret) = reported_by(&e) {
            self.reported.note(secret);
        }
        e
    }

    /// Like [`Self::event`], with a new transaction id and sequence number.
    pub fn transaction_event(&self, payload: Payload) -> Event {
        let mut e = self.event(payload);
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed);
        e.rshoney.transaction = Some(TransactionBlock {
            id: Some(TransactionId::generate(self.env.as_ref()).to_string()),
            sequence: Some(seq),
            ..TransactionBlock::default()
        });
        e
    }

    /// Publishes `event`. Never blocks; a refusal is counted by the sink.
    ///
    /// Boxed: the event (large) lives on the heap, not in the frames of the caller's future.
    pub fn emit(&self, event: Event) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(e) = self.drop_report(false) {
                self.publish(Box::new(e)).await;
            }
            self.publish(Box::new(event)).await;
        })
    }

    fn publish(&self, event: Box<Event>) -> BoxFuture<'_, ()> {
        Box::pin(self.publish_inner(event))
    }

    async fn publish_inner(&self, event: Box<Event>) {
        // What the event reports is read before `scrub`, which takes a decoy's password out
        // of it: a refused event of such a login is said too.
        let reported = reported_by(&event).cloned();
        let redacted = event
            .rshoney
            .credential
            .as_ref()
            .is_some_and(|c| matches!(c.secret, Some(SecretField::Redacted)));
        let Some(event) = self.scrub(event) else {
            return;
        };
        if cfg!(debug_assertions) {
            let errors: Vec<_> = event
                .validate()
                .into_iter()
                .filter(|i| i.severity == rsh_core::event::IssueSeverity::Error)
                .collect();
            if !errors.is_empty() {
                Metrics::inc(&self.metrics.events_invalid);
                tracing::warn!(?errors, dataset = %event.dataset().as_str(), "event fails validation");
            }
        }
        self.emitted.fetch_add(1, Ordering::Relaxed);
        if self.sink.publish(&event).await.is_ok() {
            self.say_refused_credentials().await;
        } else if reported.map_or(redacted, |secret| self.reported.withdraw(&secret)) {
            // Events built while it was queued may already have the password cut.
            let mut d = self.drops.lock();
            d.refused_credentials = d.refused_credentials.saturating_add(1);
        }
    }

    /// Emits the `credentials_refused` anomaly event for refusals not said yet. Called when
    /// the sink has just taken an event, and when the session ends; refused in turn, it is
    /// tried again.
    async fn say_refused_credentials(&self) {
        let count = {
            let mut d = self.drops.lock();
            let count = d.refused_credentials.saturating_sub(d.refused_said);
            d.refused_said = d.refused_credentials;
            count
        };
        if count == 0 {
            return;
        }
        let mut a = AnomalyDetail {
            protocol: Some("farm".into()),
            code: Some("credentials_refused".into()),
            detail: Some(format!(
                "the event sink refused the credential events of {count} passwords: they may be \
                 cut from other events of the session, and are then only in its recording"
            )),
            ..AnomalyDetail::default()
        };
        a.extra
            .insert("credentials".into(), serde_json::Value::from(count));
        let said = match self.scrub(Box::new(self.event(Payload::Anomaly(a)))) {
            Some(e) => self.sink.publish(&e).await.is_ok(),
            None => false,
        };
        if said {
            self.emitted.fetch_add(1, Ordering::Relaxed);
        } else {
            let mut d = self.drops.lock();
            d.refused_said = d.refused_said.saturating_sub(count);
        }
    }

    /// The connection-open event.
    pub fn connection_open(&self, engine: &str) -> Event {
        self.event(Payload::Connection(ConnectionEvent {
            detail: ConnectionDetail {
                phase: Some(ConnectionPhase::Open),
                engine: Some(engine.to_owned()),
                farm_node: Some(self.node.clone()),
                ..ConnectionDetail::default()
            },
            ..ConnectionEvent::default()
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rsh_core::event::{Endpoint, OutboundAttempt, OutboundDetail, OutboundVerdict};
    use rsh_core::ports::memory::MemoryEventSink;
    use serde_json::Value;

    pub(crate) fn emitter() -> Emitter {
        emitter_to(Arc::new(MemoryEventSink::new(16)))
    }

    /// The same, its events kept in `sink`.
    pub(crate) fn emitter_to(sink: Arc<MemoryEventSink>) -> Emitter {
        Emitter::new(
            sink,
            Arc::new(rsh_base::SystemEnv::new()),
            "farm-test",
            DecoyStamp {
                decoy_id: "dcy_test".into(),
                persona: "gw".into(),
                profile: None,
                exposure: ExposureClass::Lab,
            },
            ConnInfo::for_test(),
            None,
            Arc::new(Metrics::default()),
        )
    }

    fn honey() -> Arc<HoneyAuth> {
        let p = rsh_core::persona::Persona::from_yaml_str(
            r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: admin, password: "Emit-Canary-31", role: administrator, honey: true, services: ["*"] }
"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        Arc::new(HoneyAuth::from_persona(&p))
    }

    #[tokio::test]
    async fn a_refused_credential_event_reports_nothing() {
        use rsh_base::{CapturedCredential, CapturedSecret};
        use rsh_core::event::CredentialAttempt;
        // A sink that takes nothing.
        let mut em = emitter();
        em.sink = Arc::new(MemoryEventSink::new(0));
        let secret = CapturedSecret::Plaintext {
            password: "Refused-19".to_owned(),
        };
        let captured = CapturedCredential {
            mechanism: "password".into(),
            username: None,
            domain: None,
            workstation: None,
            secret: secret.clone(),
        };
        let attempt = CredentialAttempt::from_captured("redis", &captured, None);
        let event = em.event(Payload::Credential(attempt));
        assert!(em.reported().holds(&secret));
        em.emit(event).await;
        assert!(!em.reported().holds(&secret));
    }

    /// Refuses the first `refusals` events, then keeps what it is given.
    struct Refusing {
        refusals: AtomicU64,
        kept: Mutex<Vec<Event>>,
    }

    impl EventSink for Refusing {
        fn publish<'a>(&'a self, event: &'a Event) -> BoxFuture<'a, Result<(), PortError>> {
            let left = self.refusals.load(Ordering::SeqCst);
            let result = if left > 0 {
                self.refusals.store(left - 1, Ordering::SeqCst);
                Err(PortError::Unavailable("full".into()))
            } else {
                self.kept.lock().push(event.clone());
                Ok(())
            };
            Box::pin(async move { result })
        }
    }

    #[tokio::test]
    async fn a_refused_credential_is_said_in_an_event() {
        use rsh_base::{CapturedCredential, CapturedSecret};
        use rsh_core::event::CredentialAttempt;
        let codes = |sink: &Refusing| -> Vec<(Option<String>, Option<Value>)> {
            sink.kept
                .lock()
                .iter()
                .map(|e| {
                    let a = e.rshoney.anomaly.as_ref();
                    (
                        a.and_then(|a| a.code.clone()),
                        a.and_then(|a| a.extra.get("credentials").cloned()),
                    )
                })
                .collect()
        };
        let credential = |em: &Emitter| {
            let captured = CapturedCredential {
                mechanism: "password".into(),
                username: None,
                domain: None,
                workstation: None,
                secret: CapturedSecret::Plaintext {
                    password: "Refused-19".to_owned(),
                },
            };
            em.event(Payload::Credential(CredentialAttempt::from_captured(
                "redis", &captured, None,
            )))
        };
        let ordinary = |em: &Emitter| em.event(Payload::Anomaly(AnomalyDetail::default()));
        let said = Some("credentials_refused".to_owned());

        // The credential and the report of it are refused; the next event taken brings it.
        let sink = Arc::new(Refusing {
            refusals: AtomicU64::new(2),
            kept: Mutex::new(Vec::new()),
        });
        let mut em = emitter();
        em.sink = sink.clone();
        em.emit(credential(&em)).await;
        em.flush_dropped().await;
        assert!(codes(&sink).is_empty());
        em.emit(ordinary(&em)).await;
        em.emit(ordinary(&em)).await;
        em.flush_dropped().await;
        assert_eq!(
            codes(&sink),
            vec![(None, None), (said, Some(Value::from(1))), (None, None)],
            "said once"
        );

        // A password another event reports is not lost.
        let sink = Arc::new(Refusing {
            refusals: AtomicU64::new(1),
            kept: Mutex::new(Vec::new()),
        });
        let mut em = emitter();
        em.sink = sink.clone();
        let (first, second) = (credential(&em), credential(&em));
        em.emit(first).await;
        em.emit(second).await;
        em.flush_dropped().await;
        assert_eq!(codes(&sink), vec![(None, None)]);

        // A decoy's own password, which the event does not show: said all the same.
        let sink = Arc::new(Refusing {
            refusals: AtomicU64::new(1),
            kept: Mutex::new(Vec::new()),
        });
        let mut em = emitter().with_redactor(honey());
        em.sink = sink.clone();
        let captured = CapturedCredential {
            mechanism: "password".into(),
            username: Some("admin".into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::Plaintext {
                password: "Emit-Canary-31".into(),
            },
        };
        let attempt = CredentialAttempt::from_captured("redis", &captured, None);
        em.emit(em.event(Payload::Credential(attempt))).await;
        em.emit(ordinary(&em)).await;
        em.flush_dropped().await;
        assert_eq!(
            codes(&sink),
            vec![
                (None, None),
                (Some("credentials_refused".to_owned()), Some(Value::from(1)))
            ]
        );
    }

    #[tokio::test]
    async fn published_events_never_hold_a_persona_password() {
        use rsh_base::{AuthDecision, CapturedCredential};
        use rsh_core::event::{CommandExecution, CredentialAttempt, Process};
        let sink = Arc::new(MemoryEventSink::new(16));
        let em = Emitter::new(
            sink.clone(),
            Arc::new(rsh_base::SystemEnv::new()),
            "farm-test",
            DecoyStamp {
                decoy_id: "dcy_test".into(),
                persona: "gw".into(),
                profile: None,
                exposure: ExposureClass::Lab,
            },
            ConnInfo::for_test(),
            None,
            Arc::new(Metrics::default()),
        )
        .with_redactor(honey());
        // A credential attempt with the honey password (clear and as bytes).
        for secret in [
            CapturedSecret::Plaintext {
                password: "Emit-Canary-31".into(),
            },
            CapturedSecret::PlaintextBytes {
                password: b"xEmit-Canary-31".to_vec(),
            },
        ] {
            let cred = CapturedCredential {
                mechanism: "password".into(),
                username: Some("admin".into()),
                domain: None,
                workstation: None,
                secret,
            };
            let attempt = CredentialAttempt::from_captured(
                "ssh",
                &cred,
                Some(&AuthDecision::Accept {
                    principal: "admin".into(),
                }),
            );
            em.emit(em.event(Payload::Credential(attempt))).await;
        }
        // A command line, an anomaly detail and an extra field holding it.
        em.emit(em.event(Payload::Command(CommandExecution {
            process: Process {
                command_line: Some("mysql -u admin -pEmit-Canary-31 db".into()),
                ..Process::default()
            },
            detail: None,
        })))
        .await;
        let mut a = AnomalyDetail {
            detail: Some("bad arg Emit-Canary-31".into()),
            ..AnomalyDetail::default()
        };
        a.extra
            .insert("argv".into(), serde_json::json!(["AUTH", "Emit-Canary-31"]));
        em.emit(em.event(Payload::Anomaly(a))).await;
        // A clean event goes through untouched.
        em.emit(em.event(Payload::Anomaly(AnomalyDetail {
            detail: Some("nothing secret".into()),
            ..AnomalyDetail::default()
        })))
        .await;
        let events = sink.events();
        assert_eq!(events.len(), 5);
        for e in &events {
            let text = serde_json::to_string(e).unwrap_or_default();
            assert!(!text.contains("Emit-Canary-31"), "{text}");
        }
        let creds: Vec<_> = events
            .iter()
            .filter_map(|e| e.rshoney.credential.as_ref())
            .collect();
        assert_eq!(creds.len(), 2);
        assert!(
            creds
                .iter()
                .all(|c| c.secret == Some(SecretField::Redacted))
        );
        let text = serde_json::to_string(&events).unwrap_or_default();
        assert!(text.contains("-p[redacted] db"), "{text}");
        assert!(text.contains("nothing secret"));
        assert_eq!(em.metrics.events_redacted.load(Ordering::Relaxed), 4);
        assert_eq!(
            em.metrics.events_redaction_failed.load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn outbound_events_keep_their_target_as_destination() {
        let em = emitter();
        let target = Endpoint {
            address: Some("203.0.113.200".into()),
            ip: Some("203.0.113.200".parse().unwrap_or_else(|e| panic!("{e}"))),
            port: Some(6379),
            ..Endpoint::default()
        };
        let e = em.event(Payload::Outbound(OutboundAttempt {
            target: target.clone(),
            url: None,
            detail: OutboundDetail {
                verdict: Some(OutboundVerdict::Denied),
                ..OutboundDetail::default()
            },
        }));
        assert_eq!(e.destination, Some(target));
        // The source is still the session's peer.
        let conn = ConnInfo::for_test();
        assert_eq!(e.source.as_ref().and_then(|s| s.ip), Some(conn.peer.ip()));
        // Other events: the destination is the decoy.
        let a = em.event(Payload::Anomaly(AnomalyDetail::default()));
        assert_eq!(
            a.destination.as_ref().and_then(|d| d.ip),
            Some(conn.local.ip())
        );
    }
}
