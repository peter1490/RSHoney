//! Derived records: what the pipeline produces besides the stored event.
//!
//! Every record travels as a [`Derived`] with an idempotency key. The sink stage routes it:
//! [`DerivedRecord::Event`] to the event store, everything else to the derived-records store,
//! and records marked `publish` also to the bus for live consumers (the console's live feed).
//!
//! The typed variants cover every stage of the plan. A stage that needs a record shape not
//! listed here uses [`DerivedRecord::Custom`] until a typed variant is added (each variant has a
//! storage mapping: `sinks::store`).

use std::collections::BTreeMap;

use rsh_core::{AttackStage, Event, ExposureClass, Severity, SourceClass, Timestamp};
use rsh_enrich::SourceContext;
use serde::{Deserialize, Serialize};

/// A record with its idempotency key and routing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Derived {
    /// Idempotency key: writing the same key twice has no further effect.
    pub key: String,
    /// Also publish on the bus (live feed).
    #[serde(default)]
    pub publish: bool,
    /// The record.
    pub record: DerivedRecord,
    /// Set on alert records once the pipeline has taken up messages an earlier run may have
    /// processed: when this run's alert stage started, Unix milliseconds. A replay in another
    /// order can end with the same occurrences and another title or summary: of two records
    /// that say as much, the one of the later run stands (within that run, the one written
    /// last). Not part of the record: two runs
    /// that make the same record make equal records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

impl Derived {
    /// A record that is stored, not published.
    pub fn stored(key: impl Into<String>, record: DerivedRecord) -> Self {
        Self {
            key: key.into(),
            publish: false,
            record,
            revision: None,
        }
    }

    /// A record that is stored and published.
    pub fn published(key: impl Into<String>, record: DerivedRecord) -> Self {
        Self {
            key: key.into(),
            publish: true,
            record,
            revision: None,
        }
    }
}

/// Every kind of derived record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body", rename_all = "snake_case")]
pub enum DerivedRecord {
    /// A session summary, versioned (opened, updated or closed). Boxed: it is the
    /// largest record and would otherwise size every variant.
    Session(Box<SessionRecord>),
    /// A visit: sessions of one source across decoys.
    Visit(VisitSummary),
    /// A finding (credential detectors today; attribution, novelty… later).
    Finding(FindingRecord),
    /// A honeytoken recognised in an event.
    TokenTrip(TokenTripRecord),
    /// A full enrichment result that arrived after its event.
    EnrichmentUpdate(EnrichmentUpdate),
    /// A protected credential record (no clear secret; restricted audience).
    Credential(Box<rsh_credintel::CredentialRecord>),
    /// An event that was quarantined, with the reason.
    Quarantine(QuarantineRecord),
    /// A link between two entities (clustering).
    Link(LinkRecord),
    /// An alert.
    Alert(AlertRecord),
    /// An indicator for feeds.
    Indicator(IndicatorRecord),
    /// An event produced by the pipeline (for example `rshoney.honeytoken` trips); written to
    /// the event store.
    Event(Box<Event>),
    /// A publication decision or delivery outcome (publish stage).
    Publication(PublicationRecord),
    /// A request a decoy's profile could not answer exactly ([`crate::misses`]).
    Miss(Box<rsh_store::state::misses::MissSighting>),
    /// Anything else.
    Custom(CustomRecord),
}

impl DerivedRecord {
    /// Short kind name (`session`, `finding`…), also the bus subject token.
    pub fn kind(&self) -> &'static str {
        match self {
            DerivedRecord::Session(_) => "session",
            DerivedRecord::Visit(_) => "visit",
            DerivedRecord::Finding(_) => "finding",
            DerivedRecord::TokenTrip(_) => "token_trip",
            DerivedRecord::EnrichmentUpdate(_) => "enrichment_update",
            DerivedRecord::Credential(_) => "credential",
            DerivedRecord::Quarantine(_) => "quarantine",
            DerivedRecord::Link(_) => "link",
            DerivedRecord::Alert(_) => "alert",
            DerivedRecord::Indicator(_) => "indicator",
            DerivedRecord::Event(_) => "event",
            DerivedRecord::Publication(_) => "publication",
            DerivedRecord::Miss(_) => "miss",
            DerivedRecord::Custom(_) => "custom",
        }
    }

    /// Bus subject suffix for a published record (`session.opened`, `token_trip`…).
    pub fn subject_suffix(&self) -> String {
        match self {
            DerivedRecord::Session(s) => format!("session.{}", s.phase.as_str()),
            DerivedRecord::Custom(c) => format!("custom.{}", subject_token(&c.kind)),
            other => other.kind().to_owned(),
        }
    }
}

/// A subject token made of `[a-z0-9_-]`, at most 32 characters.
pub fn subject_token(s: &str) -> String {
    let t: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    if t.is_empty() { "x".to_owned() } else { t }
}

/// Phase of a session record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPhase {
    /// First event seen.
    Opened,
    /// Changed since the last record.
    Updated,
    /// Closed (see the reason).
    Closed,
}

impl SessionPhase {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            SessionPhase::Opened => "opened",
            SessionPhase::Updated => "updated",
            SessionPhase::Closed => "closed",
        }
    }
}

/// A session record: the phase that produced it and the summary at that point.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Opened, updated or closed.
    pub phase: SessionPhase,
    /// The summary.
    pub summary: SessionSummary,
}

/// Why a session (or visit) was closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// Every connection of the session closed, and the grace period passed.
    ConnectionsClosed,
    /// No event for the inactivity timeout.
    Inactivity,
    /// The session reached the maximum duration.
    MaxDuration,
    /// Evicted because the lane held too many open sessions.
    Capacity,
    /// Visits only: the identifier is not a visit. A run that stopped before its checkpoint
    /// grouped the sessions otherwise; the replay lists them in other visits. The record
    /// lists no session, and a store applies it only to what it already holds.
    Superseded,
}

/// What happened in a session, the furthest step reached.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SessionOutcome {
    /// Connections only, no transaction.
    #[default]
    ConnectionOnly,
    /// Transactions without authentication or exploit attribution.
    Probe,
    /// Authentication attempted and refused.
    AuthFailed,
    /// Authentication accepted (honey account).
    AuthSucceeded,
    /// Exploit check, trigger or payload delivery.
    ExploitAttempt,
    /// Code execution reached.
    CodeExecution,
    /// Interactive activity.
    Interactive,
}

/// The decoy a session touched.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyRef {
    /// Decoy identifier.
    pub id: Option<String>,
    /// Persona name.
    pub persona: Option<String>,
    /// Profile `name@version`.
    pub profile: Option<String>,
    /// Exposure class.
    pub exposure: Option<ExposureClass>,
}

/// The source of a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    /// Address.
    pub ip: Option<String>,
    /// Port.
    pub port: Option<u16>,
    /// Autonomous system.
    pub asn: Option<u32>,
    /// Holder of the autonomous system.
    pub as_org: Option<String>,
    /// Country.
    pub country: Option<String>,
    /// Reverse DNS (forward-confirmed).
    pub hostname: Option<String>,
}

/// The decoy end of a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRef {
    /// Address.
    pub ip: Option<String>,
    /// Port.
    pub port: Option<u16>,
}

/// Counters of a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCounts {
    /// Events counted in the session.
    pub events: u64,
    /// Transactions (events that carry a transaction identifier, or decoded exchanges).
    pub transactions: u64,
    /// Credential attempts.
    pub credentials: u64,
    /// Credential attempts accepted.
    pub credentials_accepted: u64,
    /// Files (artifacts).
    pub files: u64,
    /// Commands.
    pub commands: u64,
    /// Connections opened.
    pub connections_opened: u64,
    /// Connections closed.
    pub connections_closed: u64,
    /// Protocol anomalies.
    pub anomalies: u64,
    /// Honeytoken trips.
    pub token_trips: u64,
    /// Events that arrived after the session closed.
    pub late_events: u64,
    /// Events older than one already seen.
    pub out_of_order: u64,
}

/// Which component answered, per transaction (docs/03 §9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseCounts {
    /// Byte-exact Replica answers.
    pub exact: u64,
    /// Replica answers from a validated class rule (fidelity `degraded` from the Replica).
    pub class: u64,
    /// Nearest class rule after a miss with no twin (`degraded` source).
    pub degraded: u64,
    /// Real software (twin or dressed twin).
    pub twin: u64,
    /// Generated without a reference.
    pub synthetic: u64,
}

/// Client fingerprints seen in a session (first value of each).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFingerprints {
    /// JA3.
    pub ja3: Option<String>,
    /// JA4.
    pub ja4: Option<String>,
    /// HASSH.
    pub hassh: Option<String>,
    /// User agent as sent.
    pub user_agent: Option<String>,
    /// HTTP header order and casing fingerprint.
    pub http_headers: Option<String>,
}

/// A file seen in a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    /// SHA-256.
    pub sha256: Option<String>,
    /// Name.
    pub name: Option<String>,
    /// Artifact identifier.
    pub artifact_id: Option<String>,
    /// Size in bytes, as the producer reported it (`file.size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// The session summary the console's session view needs (docs/05 §2.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Session identifier.
    pub session_id: String,
    /// Version, from 1; increases with every record of the session.
    pub version: u64,
    /// Closed?
    pub closed: bool,
    /// Why it closed.
    pub close_reason: Option<CloseReason>,
    /// Earliest event time.
    pub first_seen: Timestamp,
    /// Latest event time.
    pub last_seen: Timestamp,
    /// `last_seen - first_seen`, milliseconds.
    pub duration_ms: u64,
    /// Decoy.
    pub decoy: DecoyRef,
    /// Source.
    pub source: SourceRef,
    /// Decoy endpoint.
    pub destination: EndpointRef,
    /// Transport.
    pub transport: Option<String>,
    /// Application protocols seen, sorted.
    pub protocols: Vec<String>,
    /// Counters.
    pub counts: SessionCounts,
    /// Events per dataset.
    pub datasets: BTreeMap<String, u64>,
    /// Response sources used.
    pub responses: ResponseCounts,
    /// Furthest exploit stage reached.
    pub stage: Option<AttackStage>,
    /// Outcome.
    pub outcome: SessionOutcome,
    /// Vulnerabilities targeted (bounded).
    pub vulns: Vec<String>,
    /// ATT&CK techniques (bounded).
    pub techniques: Vec<String>,
    /// Tool identified.
    pub tool: Option<String>,
    /// Source class.
    pub source_class: Option<SourceClass>,
    /// Actor.
    pub actor_id: Option<String>,
    /// Highest novelty score.
    pub novelty_max: Option<f64>,
    /// Fingerprints.
    pub fingerprints: SessionFingerprints,
    /// Request paths, first few.
    pub paths: Vec<String>,
    /// User names attempted, first few.
    pub usernames: Vec<String>,
    /// Files, first few.
    pub files: Vec<FileRef>,
    /// A honey credential was used.
    pub honey_credential_used: bool,
    /// SHA-256 of the session's sealed recording manifest (lower-case hex), as the farm
    /// reports it on the connection close (`rshoney.capture.manifest_sha256`). The API serves
    /// it as the session's `capture_sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_sha256: Option<String>,
}

/// A visit: the sessions of one source across decoys within a window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VisitSummary {
    /// Visit identifier (`vis_` + 26 hexadecimal characters, derived from its first session).
    pub visit_id: String,
    /// Version, from 1.
    pub version: u64,
    /// Closed?
    pub closed: bool,
    /// Why it closed.
    pub close_reason: Option<CloseReason>,
    /// Source address.
    pub source_ip: String,
    /// Start of the first session.
    pub first_seen: Timestamp,
    /// Latest activity.
    pub last_seen: Timestamp,
    /// Sessions (bounded; `session_count` is exact).
    pub sessions: Vec<String>,
    /// Number of sessions.
    pub session_count: u64,
    /// Decoys touched (bounded; `decoy_count` is exact up to the bound of the set).
    pub decoys: Vec<String>,
    /// Number of distinct decoys.
    pub decoy_count: u64,
    /// Protocols seen.
    pub protocols: Vec<String>,
}

/// Who or what a finding is about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingSubject {
    /// Source address.
    pub source_ip: Option<String>,
    /// Session.
    pub session_id: Option<String>,
    /// Decoy.
    pub decoy_id: Option<String>,
    /// Idempotency key of the event that raised it.
    pub event_key: Option<String>,
}

/// A finding raised by a stage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FindingRecord {
    /// Stage that raised it.
    pub stage: String,
    /// Kind (`password_spraying`, `honey_credential_used`…).
    pub kind: String,
    /// Severity hint.
    pub severity: Severity,
    /// When it was detected (event time of the trigger).
    pub detected_at: Timestamp,
    /// Subject.
    pub subject: FindingSubject,
    /// One-line summary for people.
    pub summary: String,
    /// Stage-specific detail (for credential findings: the rsh-credintel finding).
    pub detail: serde_json::Value,
}

/// Where a honeytoken had been planted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementInfo {
    /// Honeytoken identifier (`tok_…`).
    pub honeytoken_id: Option<String>,
    /// Decoy where it was planted.
    pub decoy_id: Option<String>,
    /// Session it was handed to.
    pub session_id: Option<String>,
    /// Location inside the decoy.
    pub planted_in: Option<String>,
    /// Campaign.
    pub campaign: Option<String>,
}

/// Where a honeytoken was observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripObservation {
    /// Decoy that received it.
    pub decoy_id: Option<String>,
    /// Session.
    pub session_id: Option<String>,
    /// Source address.
    pub source_ip: Option<String>,
    /// Idempotency key of the event.
    pub event_key: String,
    /// Field it was found in (`credential.password`, `url.original`, `request_body`…).
    pub field: String,
    /// Event time.
    pub at: Timestamp,
}

/// A honeytoken recognised in an event (docs/05 §2.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenTripRecord {
    /// Token kind id.
    pub kind: String,
    /// Kind family (`api_key`, `password`…).
    pub class: String,
    /// Carrier role.
    pub role: String,
    /// Placement number encoded in the token.
    pub placement: u32,
    /// What the placement directory knows about it.
    pub planted: Option<PlacementInfo>,
    /// Where it surfaced.
    pub observed: TripObservation,
    /// Offset and length in the scanned field.
    pub offset: u64,
    /// Length in bytes.
    pub length: u64,
    /// Encodings peeled to find it.
    pub transformations: Vec<String>,
    /// Surrounding bytes with the token redacted.
    pub context: String,
    /// Detection method (`mac`, `active_set`).
    pub method: String,
    /// Standing of the key that verified it.
    pub key_standing: Option<String>,
}

/// A full enrichment that completed after its event was processed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EnrichmentUpdate {
    /// Source address.
    pub source_ip: String,
    /// Session the event belonged to.
    pub session_id: Option<String>,
    /// Idempotency key of the event that requested it.
    pub event_key: String,
    /// Fields that differ from the fast-path context (`reverse_dns`, `provider_facts`…).
    pub changed: Vec<String>,
    /// The full context.
    pub context: SourceContext,
}

/// An event that was quarantined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    /// Stage that quarantined it.
    pub stage: String,
    /// Reason code (`oversize`, `malformed_json`, `schema_mismatch`, `unknown_dataset`,
    /// `invalid_value`, `unsupported_schema_version`, `stage_failed`, `stage_panicked`,
    /// `stage_timeout`).
    pub code: String,
    /// Detail (sanitised, bounded).
    pub detail: String,
    /// Bus subject.
    pub subject: Option<String>,
    /// Stream.
    pub stream: Option<String>,
    /// Sequence in the stream.
    pub stream_sequence: Option<u64>,
    /// Producer.
    pub producer: Option<String>,
    /// SHA-256 of the payload.
    pub payload_sha256: String,
    /// Payload size.
    pub payload_len: usize,
    /// When it was quarantined (pipeline clock).
    pub at: Timestamp,
}

/// A link between two entities, with its evidence (docs/06 §6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkRecord {
    /// Link type (`honeytoken_reuse`, `shared_artifact`, `shared_fingerprint`…).
    pub link_type: String,
    /// One end (`source:203.0.113.5`, `session:ses_…`, `actor:act_…`).
    pub from: String,
    /// Other end.
    pub to: String,
    /// Strength in [0, 1].
    pub strength: f64,
    /// Keys of the supporting records or events.
    pub evidence: Vec<String>,
}

/// An alert.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AlertRecord {
    /// Rule name.
    pub rule: String,
    /// Severity.
    pub severity: Severity,
    /// Title.
    pub title: String,
    /// Deduplication key.
    pub dedup_key: String,
    /// Sessions.
    pub sessions: Vec<String>,
    /// Actors.
    pub actors: Vec<String>,
    /// Reasons, one per line.
    pub reasons: Vec<String>,
    /// How many sessions the engine knows the alert to have (`sessions` may list fewer).
    #[serde(default)]
    pub sessions_total: Option<u64>,
    /// `sessions` does not hold every session of the alert.
    #[serde(default)]
    pub sessions_cut: bool,
    /// Alert identifier (`alr_…`), the same for every record of one alert (opened,
    /// re-notified, updated, closed). `None` for a notice that is not an alert of its own
    /// (rate-cap notice).
    #[serde(default)]
    pub alert_id: Option<String>,
    /// The engine action this record reports.
    #[serde(default)]
    pub action: AlertAction,
    /// The alert's state after the action.
    #[serde(default)]
    pub status: AlertState,
    /// Firings folded into the alert so far.
    #[serde(default)]
    pub count: u64,
    /// First occurrence (event time).
    #[serde(default)]
    pub first_seen: Option<Timestamp>,
    /// Latest occurrence (event time).
    #[serde(default)]
    pub last_seen: Option<Timestamp>,
    /// Source addresses (bounded).
    #[serde(default)]
    pub sources: Vec<String>,
    /// One-line summary.
    #[serde(default)]
    pub summary: Option<String>,
    /// A silent mute covers it: it is recorded and no destination is told of it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub muted: bool,
    /// What the console's notification routes say of this record. `None` when no route
    /// concerns it: every destination for alerts gets it, once per alert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<AlertRouting>,
}

/// The console's notification routes applied to one record. A destination named in neither
/// list has no route, and is served as its own configuration says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRouting {
    /// Destinations with a route that this notification is for: each gets it once, also
    /// when it already got an earlier one of the same alert.
    #[serde(default)]
    pub to: Vec<String>,
    /// Destinations with a route that this notification is not for.
    #[serde(default)]
    pub skip: Vec<String>,
    /// No destination outside `to` gets it: a route's digest, or a notification raised for
    /// a route although `stages.alert.emit` leaves it out.
    #[serde(default)]
    pub only: bool,
}

impl AlertRecord {
    /// A record with the given rule, severity, title and deduplication key, no entity, and the
    /// defaults for the rest (opened, open, no identifier).
    pub fn new(
        rule: impl Into<String>,
        severity: Severity,
        title: impl Into<String>,
        dedup_key: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.into(),
            severity,
            title: title.into(),
            dedup_key: dedup_key.into(),
            sessions: Vec::new(),
            actors: Vec::new(),
            reasons: Vec::new(),
            sessions_total: None,
            sessions_cut: false,
            alert_id: None,
            action: AlertAction::default(),
            status: AlertState::default(),
            count: 0,
            first_seen: None,
            last_seen: None,
            sources: Vec::new(),
            summary: None,
            muted: false,
            routing: None,
        }
    }
}

/// What an alert record reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    /// A new alert.
    #[default]
    Opened,
    /// Notified again (more firings).
    Renotified,
    /// Updated without a notification.
    Updated,
    /// Closed by the engine (auto-close).
    Closed,
    /// A notice about the alerting itself (rate cap reached).
    Notice,
    /// Notifications withheld from one destination (its digest schedule or rate limit),
    /// released together; `reasons` list the alerts.
    Digest,
}

impl AlertAction {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            AlertAction::Opened => "opened",
            AlertAction::Renotified => "renotified",
            AlertAction::Updated => "updated",
            AlertAction::Closed => "closed",
            AlertAction::Notice => "notice",
            AlertAction::Digest => "digest",
        }
    }

    /// The action named `s` (`opened`, `renotified`, `updated`, `closed`).
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "opened" => AlertAction::Opened,
            "renotified" => AlertAction::Renotified,
            "updated" => AlertAction::Updated,
            "closed" => AlertAction::Closed,
            "notice" => AlertAction::Notice,
            "digest" => AlertAction::Digest,
            _ => return None,
        })
    }
}

/// State of an alert as the pipeline knows it (analysts' states live in the state store).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    /// Open.
    #[default]
    Open,
    /// Closed by the engine.
    Closed,
}

/// What a publication record reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationDecision {
    /// Accepted for a destination (staged in the outbox).
    Accepted,
    /// Refused (the reason says why).
    Refused,
    /// Delivered to its destination.
    Delivered,
    /// Abandoned after the configured resubmissions.
    Abandoned,
}

impl PublicationDecision {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            PublicationDecision::Accepted => "accepted",
            PublicationDecision::Refused => "refused",
            PublicationDecision::Delivered => "delivered",
            PublicationDecision::Abandoned => "abandoned",
        }
    }
}

/// An indicator as published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedValue {
    /// Indicator kind (`ipv4`, `sha256`, `url`…).
    pub kind: String,
    /// Canonical value.
    pub value: String,
}

/// A publication decision or delivery outcome (publish stage, docs/06 §9). The key is a content
/// key (`publication:pub-<24 hex>`, `…:refused`, `…:delivered`, `…:abandoned`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicationRecord {
    /// Decision or outcome.
    pub decision: PublicationDecision,
    /// Publication identifier (`pub-…`; the downstream idempotency key). Absent on refusals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_id: Option<String>,
    /// Destination name (absent: refused before any destination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// What was proposed: `indicator` or `alert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// Refusal reason code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// SHA-256 of the refused value (the value itself is never recorded for a refusal: it may
    /// be our own estate, a honeytoken or credential material).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_sha256: Option<String>,
    /// The published indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicator: Option<PublishedValue>,
    /// Observation basis (`attacker_source`, `received_sample`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    /// TLP marking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlp: Option<String>,
    /// Confidence (0–100, as the feed carries it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<u8>,
    /// Sessions that justify it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
    /// Expiry, milliseconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<i64>,
    /// Feed identifier of the destination's feed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_id: Option<String>,
    /// Alert rule (alert publications).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Alert severity (alert publications).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

impl PublicationRecord {
    /// A record of `decision` with every other field empty.
    pub fn new(decision: PublicationDecision) -> Self {
        Self {
            decision,
            publication_id: None,
            destination: None,
            item: None,
            reason: None,
            subject_sha256: None,
            indicator: None,
            basis: None,
            tlp: None,
            confidence: None,
            sessions: Vec::new(),
            expires_ms: None,
            feed_id: None,
            rule: None,
            severity: None,
        }
    }
}

/// An indicator for feeds (docs/06 §9).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IndicatorRecord {
    /// Type (`ipv4`, `url`, `sha256`, `ja3`…).
    pub indicator_type: String,
    /// Value.
    pub value: String,
    /// Confidence in [0, 1].
    pub confidence: f64,
    /// Expiry.
    pub expires_at: Option<Timestamp>,
    /// Sessions that justify it.
    pub sessions: Vec<String>,
}

/// A record of a kind not listed above.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CustomRecord {
    /// Kind name.
    pub kind: String,
    /// Body.
    pub body: serde_json::Value,
}
