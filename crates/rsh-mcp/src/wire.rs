//! Response bodies of the operations this server calls, as the contract declares them
//! (schemas/openapi.json: `Page53`, `AssistSession`, `Activity`, `Count`, `AddressReport`,
//! `ExploitReport`, `ActorReport`, `SessionCustody`, `SessionLabEvidence`, `HuntQuery`,
//! `ShareDestinations`, `ClusterOperation`, `Problem`). Required fields are required here; unknown
//! fields are ignored and never passed on. Every string is kept as received and classified
//! later: validated identifiers become trusted fields, anything else untrusted text.

use serde::Deserialize;

/// `Page53`: a page of `assistSearchSessions`.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionPage {
    /// Rows.
    pub items: Vec<WireSession>,
    /// Opaque cursor of the next page.
    #[serde(default)]
    pub next_cursor: Option<String>,
    /// Matching rows, when known.
    #[serde(default)]
    pub total: Option<u64>,
}

/// `AssistSession`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireSession {
    /// `SessionId`.
    pub id: String,
    /// `Timestamp`.
    pub started_at: String,
    /// Decoy.
    #[serde(default)]
    pub decoy_id: Option<String>,
    /// Source address.
    #[serde(default)]
    pub source_ip: Option<String>,
    /// Protocol.
    #[serde(default)]
    pub protocol: Option<String>,
    /// Transactions.
    pub transaction_count: u64,
    /// `AttackStage`.
    #[serde(default)]
    pub max_stage: Option<String>,
    /// Vulnerabilities.
    #[serde(default)]
    pub vulns: Vec<String>,
    /// `SourceClass`.
    #[serde(default)]
    pub source_class: Option<String>,
    /// `ActorId`.
    #[serde(default)]
    pub actor_id: Option<String>,
    /// `Severity`.
    #[serde(default)]
    pub severity: Option<String>,
}

/// `Count`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireCount {
    /// Value.
    pub value: String,
    /// Sessions.
    pub sessions: u64,
}

/// `Activity`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireActivity {
    /// Sessions read.
    pub sessions: u64,
    /// More sessions matched than were read.
    pub truncated: bool,
    /// Earliest session start.
    #[serde(default)]
    pub first_seen: Option<String>,
    /// Latest session start.
    #[serde(default)]
    pub last_seen: Option<String>,
    /// Distinct source addresses.
    pub distinct_sources: u64,
    /// Top sources.
    pub sources: Vec<WireCount>,
    /// Top decoys.
    pub decoys: Vec<WireCount>,
    /// Top protocols.
    pub protocols: Vec<WireCount>,
    /// Top vulnerabilities.
    pub vulns: Vec<WireCount>,
    /// Top actors.
    pub actors: Vec<WireCount>,
    /// Source classes seen.
    pub source_classes: Vec<String>,
    /// Furthest stage.
    #[serde(default)]
    pub max_stage: Option<String>,
    /// Highest severity.
    #[serde(default)]
    pub max_severity: Option<String>,
    /// Credential attempts.
    pub credential_attempts: u64,
    /// Most recent sessions.
    pub recent: Vec<WireSession>,
}

/// `AddressReport`.
#[derive(Clone, Debug, Deserialize)]
pub struct AddressReport {
    /// The address.
    pub address: String,
    /// Activity.
    pub activity: WireActivity,
}

/// `ExploitReport`.
#[derive(Clone, Debug, Deserialize)]
pub struct ExploitReport {
    /// Vulnerability identifier.
    pub vuln: String,
    /// Activity.
    pub activity: WireActivity,
}

/// `ActorReport`.
#[derive(Clone, Debug, Deserialize)]
pub struct ActorReport {
    /// Actor.
    pub actor_id: String,
    /// Activity.
    pub activity: WireActivity,
}

/// `SessionCustody`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireCustody {
    /// `SessionId`.
    pub session: String,
    /// Decoy.
    #[serde(default)]
    pub decoy_id: Option<String>,
    /// `Timestamp`.
    pub generated_at: String,
    /// The recording.
    #[serde(default)]
    pub recording: Option<WireRecording>,
    /// Audit trail, oldest first.
    pub audit: Vec<WireCustodyEvent>,
    /// More audit records exist.
    pub audit_truncated: bool,
}

/// `RecordingCustody`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireRecording {
    /// `Sha256Digest` of the sealed manifest.
    pub manifest_sha256: String,
    /// The object store holds the manifest.
    pub held: bool,
    /// The stored bytes hash to the digest.
    pub digest_verified: bool,
    /// Manifest size.
    #[serde(default)]
    pub size: Option<u64>,
    /// Manifest format.
    #[serde(default)]
    pub format: Option<String>,
    /// Recording software.
    #[serde(default)]
    pub software: Option<String>,
    /// Session the manifest names.
    #[serde(default)]
    pub manifest_session_id: Option<String>,
    /// Recording start.
    #[serde(default)]
    pub started_at: Option<String>,
    /// Recording end.
    #[serde(default)]
    pub finished_at: Option<String>,
    /// Why it ended.
    #[serde(default)]
    pub end_reason: Option<String>,
    /// Why the manifest could not be read.
    #[serde(default)]
    pub problem: Option<String>,
    /// `SealCheck`.
    #[serde(default)]
    pub seal: Option<WireSeal>,
    /// `ChainPosition`.
    #[serde(default)]
    pub chain: Option<WireChain>,
    /// Recorded artifacts.
    pub artifacts: Vec<WireCustodyArtifact>,
    /// More artifacts are listed in the manifest.
    pub artifacts_truncated: bool,
    /// A recording limit truncated the session.
    pub recording_truncated: bool,
    /// Recording limits hit.
    pub limits_hit: u64,
    /// Storage failures.
    pub storage_failures: u64,
}

/// `SealCheck`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireSeal {
    /// `SealStatus`.
    pub status: String,
    /// Algorithm.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// Key identifier.
    #[serde(default)]
    pub key_id: Option<String>,
    /// Public key (hex).
    #[serde(default)]
    pub public_key: Option<String>,
    /// Why the check failed.
    #[serde(default)]
    pub problem: Option<String>,
}

/// `ChainPosition`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireChain {
    /// Decoy whose chain it is.
    pub decoy_id: String,
    /// Position.
    pub sequence: u64,
    /// Previous manifest.
    #[serde(default)]
    pub prev_manifest_sha256: Option<String>,
    /// The previous manifest is held.
    #[serde(default)]
    pub previous_held: Option<bool>,
    /// The previous manifest links back.
    #[serde(default)]
    pub previous_links: Option<bool>,
}

/// `CustodyArtifact`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireCustodyArtifact {
    /// Name in the manifest.
    pub name: String,
    /// Kind.
    pub kind: String,
    /// Declared media type.
    pub media_type: String,
    /// `Sha256Digest`.
    pub sha256: String,
    /// Size.
    pub size: u64,
    /// A recording limit cut it.
    pub truncated: bool,
    /// The object store holds it.
    pub held: bool,
    /// `Withheld`: why the bytes are not given to the caller.
    #[serde(default)]
    pub withheld: Option<String>,
}

/// `CustodyEvent`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireCustodyEvent {
    /// Position in the audit log.
    pub seq: u64,
    /// `Timestamp`.
    pub at: String,
    /// Who.
    pub actor: String,
    /// `PrincipalKind`.
    pub actor_kind: String,
    /// Action (operation id).
    pub action: String,
    /// Object kind.
    pub object_kind: String,
    /// `AuditOutcome`.
    pub outcome: String,
    /// Hash of the record.
    pub record_hash: String,
    /// Hash of the previous record.
    pub prev_hash: String,
}

/// `SessionLabEvidence`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireLab {
    /// `SessionId`.
    pub session: String,
    /// Lab replays, newest first.
    pub replays: Vec<WireReplay>,
    /// Reference responses.
    pub references: Vec<WireReference>,
    /// More reference responses exist.
    pub references_truncated: bool,
    /// Encoding of `data_b64`.
    pub encoding: String,
}

/// `LabReplayResult`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireReplay {
    /// `LabReplayId`.
    pub id: String,
    /// `LabReplayStatus`.
    pub status: String,
    /// When asked.
    #[serde(default)]
    pub requested_at: Option<String>,
    /// Who asked.
    #[serde(default)]
    pub requested_by: Option<String>,
    /// When the lab started.
    #[serde(default)]
    pub started_at: Option<String>,
    /// When it finished.
    #[serde(default)]
    pub completed_at: Option<String>,
    /// What the lab reported.
    #[serde(default)]
    pub detail: Option<String>,
    /// A reference misbehaved.
    #[serde(default)]
    pub reference_misbehaved: Option<bool>,
    /// Reference systems.
    #[serde(default)]
    pub references: Vec<String>,
    /// Per transaction and reference.
    #[serde(default)]
    pub transactions: Vec<WireReplayed>,
}

/// `ReplayedTransaction`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireReplayed {
    /// `TransactionId`.
    pub transaction: String,
    /// Reference system.
    pub reference: String,
    /// `LabComparison`.
    pub comparison: String,
    /// Digest of the reference's response.
    #[serde(default)]
    pub reference_response_sha256: Option<String>,
    /// What the lab noted.
    #[serde(default)]
    pub detail: Option<String>,
}

/// `ReferenceResponse`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireReference {
    /// `TransactionId`.
    pub transaction: String,
    /// Reference system.
    pub reference: String,
    /// `Timestamp`.
    pub captured_at: String,
    /// Media type of the decoded bytes.
    pub media_type: String,
    /// Length of the whole response.
    pub length: u64,
    /// Digest of the whole response.
    pub sha256: String,
    /// Only the first part is in `data_b64`.
    pub truncated: bool,
    /// The bytes, base64.
    pub data_b64: String,
    /// `Withheld`: why the bytes and the differences are empty.
    #[serde(default)]
    pub withheld: Option<String>,
    /// `LabComparison`.
    #[serde(default)]
    pub comparison: Option<String>,
    /// Digest of the decoy's response.
    #[serde(default)]
    pub decoy_response_sha256: Option<String>,
    /// Where they differ.
    #[serde(default)]
    pub differences: Vec<String>,
    /// `LabReplayId`.
    #[serde(default)]
    pub lab_replay: Option<String>,
    /// Patched against the targeted flaw.
    #[serde(default)]
    pub patched: Option<bool>,
}

/// `HuntQuery`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireHunt {
    /// What it is about.
    pub title: String,
    /// `HuntSubject`.
    pub subject: WireHuntSubject,
    /// Window start.
    pub from: String,
    /// Window end.
    pub to: String,
    /// `HuntIndicators`.
    pub indicators: WireHuntIndicators,
    /// KQL.
    pub kql: String,
    /// Lucene.
    pub lucene: String,
    /// `kind,value` lines.
    pub values: String,
    /// Values in the queries.
    pub count: u64,
    /// Values left out.
    pub omitted: u64,
}

/// `HuntSubject`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireHuntSubject {
    /// `HuntSubjectKind`.
    pub kind: String,
    /// Identifier.
    pub id: String,
}

/// `HuntIndicators`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireHuntIndicators {
    /// Source addresses.
    pub sources: Vec<String>,
    /// Account names.
    pub accounts: Vec<String>,
    /// Destination addresses.
    pub destination_addresses: Vec<String>,
    /// Destination domains.
    pub destination_domains: Vec<String>,
    /// URLs.
    pub urls: Vec<String>,
    /// File digests.
    pub hashes: Vec<String>,
}

/// `MissViewPage`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireMissPage {
    /// Misses.
    pub items: Vec<WireMiss>,
    /// Cursor of the next page.
    #[serde(default)]
    pub next_cursor: Option<String>,
    /// Matching rows, when known.
    #[serde(default)]
    pub total: Option<u64>,
}

/// `MissView`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireMiss {
    /// `MissId`.
    pub id: String,
    /// `MissStatus`.
    pub status: String,
    /// `MissBasis`.
    pub basis: String,
    /// Occurrences.
    pub count: u64,
    /// `Timestamp`.
    pub first_seen: String,
    /// `Timestamp`.
    pub last_seen: String,
    /// `ProfileRef`.
    pub profile: String,
    /// Why there was no exact answer.
    pub reason: String,
    /// The request shape.
    pub request: WireMissRequest,
    /// The closest route of the profile.
    #[serde(default)]
    pub near_route: Option<String>,
    /// A route proposed to answer it.
    #[serde(default)]
    pub proposed: Option<WireProposedRoute>,
    /// How it was closed.
    #[serde(default)]
    pub closure: Option<WireMissClosure>,
    /// Decoys that saw it.
    #[serde(default)]
    pub decoys: Vec<String>,
    /// Sessions that made it.
    #[serde(default)]
    pub sessions: Vec<String>,
    /// Lab replays queued for it.
    #[serde(default)]
    pub replays: Vec<WireLabJob>,
}

/// `MissRequest`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireMissRequest {
    /// Protocol.
    pub protocol: String,
    /// Method.
    #[serde(default)]
    pub method: Option<String>,
    /// Target.
    #[serde(default)]
    pub target: Option<String>,
    /// Access used.
    #[serde(default)]
    pub access: Option<String>,
    /// Start of the request.
    #[serde(default)]
    pub excerpt: Option<String>,
    /// `Sha256Digest` of the whole request.
    #[serde(default)]
    pub request_sha256: Option<String>,
}

/// `ProposedRoute`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireProposedRoute {
    /// Route identifier.
    pub route_id: String,
    /// Tier.
    pub tier: String,
    /// Approved.
    #[serde(default)]
    pub approved: bool,
    /// Note.
    #[serde(default)]
    pub detail: Option<String>,
}

/// `MissClosure`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireMissClosure {
    /// `MissResolution`.
    pub resolution: String,
    /// `Timestamp`.
    pub closed_at: String,
    /// Who.
    pub closed_by: String,
    /// `MissId`.
    #[serde(default)]
    pub duplicate_of: Option<String>,
    /// `ProfileRef`.
    #[serde(default)]
    pub fixed_in: Option<String>,
    /// Note.
    #[serde(default)]
    pub note: Option<String>,
}

/// `LabJob` (the members this server shows).
#[derive(Clone, Debug, Deserialize)]
pub struct WireLabJob {
    /// `LabReplayId`.
    pub id: String,
    /// `LabJobState`.
    pub state: String,
    /// `Timestamp`.
    pub queued_at: String,
    /// Reference system.
    #[serde(default)]
    pub reference: Option<String>,
    /// What the reference answered.
    #[serde(default)]
    pub response: Option<WireLabResponse>,
}

/// `LabResponse` (the members this server shows).
#[derive(Clone, Debug, Deserialize)]
pub struct WireLabResponse {
    /// `LabComparison`.
    #[serde(default)]
    pub comparison: Option<String>,
}

/// `ShareDestinations`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireShareDestinations {
    /// Partners.
    pub destinations: Vec<WireShareDestination>,
    /// A CTI connector is configured.
    pub connector_configured: bool,
}

/// `ShareDestination`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireShareDestination {
    /// Identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Kind.
    pub kind: String,
    /// `Tlp`.
    pub max_tlp: String,
    /// Samples may be sent.
    #[serde(default)]
    pub allows_samples: bool,
    /// Who approved it.
    pub approved_by: String,
    /// `Timestamp`.
    pub approved_at: String,
    /// Agreement reference.
    pub reference: String,
}

/// `ClusterOperation`.
#[derive(Clone, Debug, Deserialize)]
pub struct WireClusterOp {
    /// `ActorOperationId`.
    pub id: String,
    /// `ClusterOpStatus`.
    pub status: String,
    /// Cluster identifier of the actor.
    pub cluster_actor: String,
    /// Kind.
    pub kind: String,
    /// The engine's form of the operation (any JSON).
    pub action: serde_json::Value,
    /// `ActorId`.
    #[serde(default)]
    pub actor: Option<String>,
    /// Current cluster revision (stale refusals).
    #[serde(default)]
    pub current_revision: Option<u64>,
    /// What the engine wrote back.
    #[serde(default)]
    pub detail: Option<String>,
    /// The engine's own operation identifier.
    #[serde(default)]
    pub engine_operation: Option<String>,
    /// Expected cluster revision.
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// Actors created, where their rows are known.
    #[serde(default)]
    pub new_actor_ids: Vec<String>,
    /// Actors created (cluster identifiers).
    #[serde(default)]
    pub new_actors: Vec<String>,
    /// Who asked.
    pub requested_by: String,
    /// `Timestamp`.
    pub requested_at: String,
}

/// `Problem` (RFC 9457), read leniently: an error answer must map to a tool error whatever it
/// holds.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Problem {
    /// Stable code.
    #[serde(default)]
    pub code: Option<String>,
    /// Request identifier.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Seconds to wait.
    #[serde(default)]
    pub retry_after_seconds: Option<u64>,
    /// Invalid values.
    #[serde(default)]
    pub errors: Vec<FieldProblem>,
}

/// `FieldProblem`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct FieldProblem {
    /// Parameter name.
    #[serde(default)]
    pub field: String,
    /// What is wrong.
    #[serde(default)]
    pub message: String,
}
