//! Events: the bus-backed [`EventSink`] and the per-session [`Emitter`].
//!
//! The sink never blocks and never loses an accepted event: it hands the serialised event to
//! rsh-bus's [`SpoolingPublisher`], which keeps it in memory, spools it to disk while the bus
//! is unreachable and replays it in order. Only when both the queue and the spool are full is
//! an event refused, and that is counted.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use rsh_base::{BoxFuture, ConnInfo, Env};
use rsh_bus::OutboundMessage;
use rsh_bus::spool::SpoolingPublisher;
use rsh_core::event::{
    ActorBlock, ConnectionDetail, ConnectionEvent, ConnectionPhase, DecoyBlock, Event, Payload,
    TransactionBlock,
};
use rsh_core::ids::TransactionId;
use rsh_core::ports::{EventSink, PortError};
use rsh_core::{ExposureClass, Fidelity, ResponseSource, Timestamp};

use crate::metrics::Metrics;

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
pub struct BusEventSink {
    publisher: Arc<SpoolingPublisher>,
    prefix: String,
    redact: bool,
    metrics: Arc<Metrics>,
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
    /// A sink over `publisher`.
    pub fn new(
        publisher: Arc<SpoolingPublisher>,
        prefix: impl Into<String>,
        redact: bool,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            publisher,
            prefix: prefix.into(),
            redact,
            metrics,
        }
    }

    /// The publisher (health, shutdown).
    pub fn publisher(&self) -> &Arc<SpoolingPublisher> {
        &self.publisher
    }

    fn submit(&self, event: &Event) -> Result<(), PortError> {
        let owned;
        let event = if self.redact && event.has_clear_secret() {
            owned = event.redacted();
            &owned
        } else {
            event
        };
        let payload = event.to_json_string();
        let mut msg = OutboundMessage::new(subject_for(&self.prefix, event), payload)
            .content_type(CONTENT_TYPE)
            .schema_version(SCHEMA_VERSION);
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
}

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
    pub fn event(&self, payload: Payload) -> Event {
        let mut e = Event::from_payload(Timestamp::now(self.env.as_ref()), payload);
        e.event.id = Some(event_id(self.env.as_ref()));
        let conn = self.conn.lock().clone();
        e.set_conn(&conn);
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
    pub async fn emit(&self, event: Event) {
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
        let _ = self.sink.publish(&event).await;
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
