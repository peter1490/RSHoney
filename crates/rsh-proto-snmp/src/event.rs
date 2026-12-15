//! Telemetry: typed, serialisable events delivered to an [`SnmpObserver`].

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use rsh_base::{AuthDecision, CapturedCredential, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::ber::Anomaly;
use crate::message::{PduType, Version, WireFeatures};
use crate::oid::Oid;
use crate::persona::SecurityLevel;
use crate::stats::{DropReason, StatCounter};

/// Octets that may or may not be text: always kept losslessly as hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lossless {
    /// The text, when the octets are valid UTF-8.
    pub text: Option<String>,
    /// The octets in hex.
    pub hex: String,
}

impl Lossless {
    /// From octets.
    pub fn new(b: &[u8]) -> Self {
        Lossless {
            text: std::str::from_utf8(b).ok().map(str::to_owned),
            hex: hex::encode(b),
        }
    }
}

/// What happened to a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    /// A response was sent (or queued).
    Response {
        /// error-status.
        error_status: i32,
        /// error-index.
        error_index: i32,
        /// Varbinds in the response.
        varbinds: usize,
        /// Response size in bytes.
        bytes: usize,
        /// Delay applied, in microseconds.
        delay_us: u64,
    },
    /// A v3 report was sent (or queued).
    Report {
        /// The reported counter.
        counter: StatCounter,
        /// Report size in bytes.
        bytes: usize,
    },
    /// Nothing was sent.
    Dropped {
        /// Why.
        reason: DropReason,
    },
}

/// One decoded request (or notification) and its outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEvent {
    /// Source.
    pub peer: SocketAddr,
    /// Decoy address.
    pub local: SocketAddr,
    /// Decoy.
    pub decoy_id: String,
    /// Per-source session.
    pub session_id: String,
    /// Version.
    pub version: Version,
    /// Community (v1/v2c).
    pub community: Option<Lossless>,
    /// User (v3).
    pub user: Option<Lossless>,
    /// Security level (v3).
    pub security_level: Option<SecurityLevel>,
    /// Context name (v3, when readable).
    pub context_name: Option<Lossless>,
    /// msgID (v3).
    pub msg_id: Option<i32>,
    /// PDU type, when readable.
    pub pdu_type: Option<PduType>,
    /// request-id, when readable.
    pub request_id: Option<i32>,
    /// get-bulk non-repeaters.
    pub non_repeaters: Option<i32>,
    /// get-bulk max-repetitions.
    pub max_repetitions: Option<i32>,
    /// Requested names (at most the persona's `max_event_oids`).
    pub oids: Vec<Oid>,
    /// Names not listed.
    pub oids_omitted: usize,
    /// Wire features (tool identification).
    pub features: WireFeatures,
    /// Request size.
    pub request_bytes: usize,
    /// Outcome.
    pub outcome: Outcome,
}

/// One authentication attempt (community or USM user).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialEvent {
    /// Connection identity (transport UDP).
    pub conn: ConnInfo,
    /// What was tried.
    pub credential: CapturedCredential,
    /// The verdict.
    pub decision: AuthDecision,
    /// Message version.
    pub version: Version,
    /// Who decided: `persona`, `policy` or `usm`.
    pub decided_by: String,
    /// Why, for rejections (`unknown_community`, `unknown_engine_id`, `unknown_user`,
    /// `wrong_digest`, `unsupported_level`, `wrong_version`, `source_not_allowed`).
    pub reason: Option<String>,
}

/// A varbind with its value, for sets and notifications.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarBindRecord {
    /// Name.
    pub oid: Oid,
    /// Value type name.
    pub value_type: String,
    /// The value element as received, hex.
    pub raw: String,
    /// Text rendering when the value is a printable octet string or a number.
    pub text: Option<String>,
}

/// A set attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetEvent {
    /// Source.
    pub peer: SocketAddr,
    /// Session.
    pub session_id: String,
    /// Version.
    pub version: Version,
    /// Community or user.
    pub principal: Lossless,
    /// The varbinds.
    pub varbinds: Vec<VarBindRecord>,
    /// Accepted into the overlay.
    pub accepted: bool,
    /// error-status returned.
    pub error_status: i32,
    /// error-index returned.
    pub error_index: i32,
}

/// A notification received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationEvent {
    /// Source.
    pub peer: SocketAddr,
    /// Session.
    pub session_id: String,
    /// trap_v1, trap_v2 or inform.
    pub pdu_type: PduType,
    /// Version.
    pub version: Version,
    /// Community or user.
    pub principal: Lossless,
    /// v1 enterprise.
    pub enterprise: Option<Oid>,
    /// v1 agent address (hex).
    pub agent_addr: Option<String>,
    /// v1 generic and specific trap numbers.
    pub trap_numbers: Option<(i32, i32)>,
    /// Varbinds (bounded).
    pub varbinds: Vec<VarBindRecord>,
}

/// Decoding deviations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomalyEvent {
    /// Source.
    pub peer: SocketAddr,
    /// Session.
    pub session_id: String,
    /// Deviations, in order.
    pub anomalies: Vec<Anomaly>,
    /// Decoding error, when the datagram was rejected.
    pub error: Option<String>,
}

/// A response that the amplification cap shrank or suppressed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmplificationEvent {
    /// Source (spoofable).
    pub peer: SocketAddr,
    /// Request size.
    pub request_bytes: usize,
    /// The cap.
    pub cap_bytes: usize,
    /// What happened: `truncated`, `too_big`, `dropped`, or `exceeded` (persona allows it).
    pub action: String,
}

/// Per-source walk pattern, emitted when the source goes idle or is evicted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkSummary {
    /// Source address.
    pub peer: IpAddr,
    /// Session.
    pub session_id: String,
    /// Decoy.
    pub decoy_id: String,
    /// First datagram, milliseconds of the agent's monotonic clock.
    pub first_seen_ms: u64,
    /// Last datagram.
    pub last_seen_ms: u64,
    /// Datagrams accepted for processing.
    pub requests: u64,
    /// Datagrams dropped by rate budgets.
    pub rate_dropped: u64,
    /// Requests by PDU type.
    pub pdu_counts: BTreeMap<PduType, u64>,
    /// First request-ids, in order (raw material for tool identification).
    pub request_ids: Vec<i32>,
    /// First v3 msgIDs.
    pub msg_ids: Vec<i32>,
    /// Starting points: names of get-next/get-bulk requests that did not continue from the
    /// previous response.
    pub starts: Vec<Oid>,
    /// Distinct (non-repeaters, max-repetitions) pairs.
    pub bulk_params: Vec<(i32, i32)>,
    /// Greatest name returned to this source.
    pub furthest: Option<Oid>,
    /// Whether the walk reached the end of its view.
    pub reached_end: bool,
    /// Varbinds returned in total.
    pub varbinds_returned: u64,
    /// Distinct communities tried.
    pub communities: Vec<Lossless>,
    /// Distinct v3 users tried.
    pub users: Vec<Lossless>,
    /// Distinct source ports seen.
    pub source_ports: u64,
}

/// Every event the agent emits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SnmpEvent {
    /// A request and its outcome.
    Request(Box<RequestEvent>),
    /// An authentication attempt.
    Credential(Box<CredentialEvent>),
    /// A set attempt.
    Set(Box<SetEvent>),
    /// A trap or inform.
    Notification(Box<NotificationEvent>),
    /// Decoding deviations.
    Anomaly(Box<AnomalyEvent>),
    /// Amplification cap applied.
    Amplification(Box<AmplificationEvent>),
    /// Walk summary.
    Walk(Box<WalkSummary>),
}

/// Receives events. Called synchronously from the state machine: implementations should
/// hand off quickly (a channel, a buffer).
pub trait SnmpObserver: Send + Sync + 'static {
    /// One event.
    fn on_event(&self, event: SnmpEvent);
}

/// Discards everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl SnmpObserver for NullObserver {
    fn on_event(&self, _event: SnmpEvent) {}
}

/// Keeps every event in memory (tests and examples).
#[derive(Debug, Default)]
pub struct CollectingObserver {
    events: Mutex<Vec<SnmpEvent>>,
}

impl CollectingObserver {
    /// Empty collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the events collected so far.
    pub fn take(&self) -> Vec<SnmpEvent> {
        match self.events.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(p) => std::mem::take(&mut *p.into_inner()),
        }
    }

    /// Number of events collected so far.
    pub fn len(&self) -> usize {
        self.events.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// True when nothing was collected.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SnmpObserver for CollectingObserver {
    fn on_event(&self, event: SnmpEvent) {
        match self.events.lock() {
            Ok(mut g) => g.push(event),
            Err(p) => p.into_inner().push(event),
        }
    }
}
