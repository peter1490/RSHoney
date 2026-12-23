//! Records and wire shapes of the lab job queue (docs/03 §9, §10, §13): jobs, leases, results
//! and the lab worker keys. `rsh-lab serve` mirrors the wire shapes; `tests/it/lab_e2e.rs`
//! drives the real worker against these.

use std::sync::LazyLock;

use rsh_core::{AlertId, ProfileRef, SessionId, Sha256Digest, Timestamp, TransactionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::{LabReplayId, LabWorkerId, MissId};
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::profiles::model::{ByteParity, LayerScore, ProbeDiff, SetScore};
use crate::modules::sessions::evidence::LabReplayResult;

/// Most tries of one job before it is failed.
pub const MAX_ATTEMPTS: u32 = 3;
/// Shortest lease a worker may ask for, seconds.
pub const MIN_LEASE_SECONDS: u64 = 30;
/// Longest lease a worker may ask for, seconds.
pub const MAX_LEASE_SECONDS: u64 = 1800;
/// Lease when a worker asks for none, seconds.
pub const DEFAULT_LEASE_SECONDS: u64 = 600;
/// Longest a job may stay leased over all its renewals, seconds.
pub const MAX_RUN_SECONDS: u64 = 4 * 3600;
/// A job no worker finished this long after it was asked for is given up.
pub const MAX_WAIT_SECONDS: u64 = 7 * 86_400;
/// Waits before a job that failed, and may work later, is offered again: after its first try,
/// then after each further one.
pub const RETRY_WAIT_SECONDS: [u64; 2] = [300, 1800];
/// How long a claim in progress keeps another claim of the same worker out.
pub const CLAIM_SECONDS: u64 = 30;
/// Longer than any request lives (`ApiConfig::request_timeout`, 30 s): what a request has not
/// written this long after it started, it never will.
pub const REQUEST_GRACE_SECONDS: u64 = 60;
/// Most jobs waiting or running at once.
pub const MAX_PENDING_JOBS: usize = 500;
/// Jobs kept, finished ones included; the oldest finished ones are dropped beyond it.
pub const MAX_JOBS_KEPT: usize = 2_000;
/// Most requests in one session replay.
pub const MAX_JOB_REQUESTS: usize = 200;
/// Largest request a job names, bytes (the worker refuses larger ones too).
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Largest reference response uploaded, bytes (longer ones are cut, and the report says so).
pub const MAX_ARTIFACT_BYTES: usize = 64 * 1024;
/// Most responses of one result.
pub const MAX_RESPONSES: usize = 200;
/// Most differences listed per comparison.
pub const MAX_DIFFERENCES: usize = 20;
/// Most probes of a score or drift report.
pub const MAX_REPORT_PROBES: usize = 500;
/// Most bytes of one difference or detail text.
pub const MAX_TEXT: usize = 500;

api_enum! {
    /// What a lab job does.
    pub enum LabJobKind {
        /// Replay the raw request of a miss against the reference.
        MissReplay => "miss_replay",
        /// Replay the recorded requests of a session against the reference.
        SessionReplay => "session_replay",
        /// Score a profile version on its bytes. Timing and fingerprints are not measured.
        Score => "score",
        /// Compare a published bundle with the answers of a reference build.
        Drift => "drift",
    }
}

api_enum! {
    /// Where a lab job stands.
    pub enum LabQueueState {
        /// Waiting for a worker.
        Queued => "queued",
        /// Held by a worker until its lease expires.
        Leased => "leased",
        /// Done.
        Done => "done",
        /// Given up.
        Failed => "failed",
    }
}

api_enum! {
    /// The layers a verdict needs.
    pub enum LayerKind {
        /// Response bytes.
        Bytes => "bytes",
        /// Response timing.
        Timing => "timing",
        /// Server fingerprints.
        Fingerprints => "fingerprints",
    }
}

/// A request of a session to replay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabRequest {
    /// Transaction.
    pub transaction: TransactionId,
    /// Protocol as recorded (`http`, `https`…).
    pub protocol: String,
    /// The whole request in the object store, as the client sent it, when it can be
    /// replayed (absent: not kept whole, truncated or rebuilt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sha256: Option<Sha256Digest>,
    /// The response the decoy gave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_response_sha256: Option<Sha256Digest>,
}

/// A probe set the control plane knows, for the lab to compare with its own.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabCorpus {
    /// Set name.
    pub set: String,
    /// Version.
    pub version: u32,
    /// Digest of the set's files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
}

/// What a job is about.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LabJobSpec {
    /// Replay one miss.
    MissReplay {
        /// The miss.
        miss: MissId,
        /// Profile version that missed.
        profile: ProfileRef,
        /// Reference instance asked for (`patched`, `unpatched` or a reference name).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        /// Protocol of the request.
        protocol: String,
        /// The raw request.
        request_sha256: Sha256Digest,
    },
    /// Replay a session.
    SessionReplay {
        /// The session.
        session: SessionId,
        /// Profile version it was answered with.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<String>,
        /// Reference instance asked for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        /// The requests, in order.
        requests: Vec<LabRequest>,
    },
    /// Score a version.
    Score {
        /// Profile version.
        profile: ProfileRef,
        /// SHA-256 of the bundle's `manifest.yaml`: the lab scores that bundle or none.
        bundle_sha256: Sha256Digest,
        /// Probe sets the control plane knows.
        #[serde(default)]
        corpora: Vec<LabCorpus>,
    },
    /// Compare a bundle with a reference build.
    Drift {
        /// Profile version (the published bundle).
        profile: ProfileRef,
        /// SHA-256 of the bundle's `manifest.yaml`.
        bundle_sha256: Sha256Digest,
        /// Reference build to compare with (absent: the one the bundle was compiled from).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        /// Probe sets the control plane knows.
        #[serde(default)]
        corpora: Vec<LabCorpus>,
    },
}

impl LabJobSpec {
    /// The kind.
    pub fn kind(&self) -> LabJobKind {
        match self {
            LabJobSpec::MissReplay { .. } => LabJobKind::MissReplay,
            LabJobSpec::SessionReplay { .. } => LabJobKind::SessionReplay,
            LabJobSpec::Score { .. } => LabJobKind::Score,
            LabJobSpec::Drift { .. } => LabJobKind::Drift,
        }
    }

    /// The reference the job asked for.
    pub fn reference(&self) -> Option<&str> {
        match self {
            LabJobSpec::MissReplay { reference, .. }
            | LabJobSpec::SessionReplay { reference, .. }
            | LabJobSpec::Drift { reference, .. } => reference.as_deref(),
            LabJobSpec::Score { .. } => None,
        }
    }

    /// The object digests the job lets its worker read.
    pub fn inputs(&self) -> Vec<Sha256Digest> {
        match self {
            LabJobSpec::MissReplay { request_sha256, .. } => vec![*request_sha256],
            LabJobSpec::SessionReplay { requests, .. } => requests
                .iter()
                .flat_map(|r| [r.request_sha256, r.decoy_response_sha256])
                .flatten()
                .collect(),
            LabJobSpec::Score { .. } | LabJobSpec::Drift { .. } => Vec::new(),
        }
    }
}

/// The lab worker behind a job and what it reported: the key, and its name at the time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabWorkerRef {
    /// The worker key.
    pub id: LabWorkerId,
    /// The key's name when the worker took the job.
    pub name: String,
}

/// A lease: one worker's right to work on a job until it expires.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabLease {
    /// The worker key holding it.
    pub worker: LabWorkerId,
    /// SHA-256 of the lease token (the token is given to the worker once).
    pub token_sha256: Sha256Digest,
    /// Length asked for, seconds (a renewal adds it from now).
    pub seconds: u64,
    /// When it lapses without a renewal.
    pub expires_at: Timestamp,
    /// No renewal goes past this.
    pub deadline: Timestamp,
}

/// A lab job.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabQueueJob {
    /// Job.
    pub id: LabReplayId,
    /// What it is about.
    pub spec: LabJobSpec,
    /// State.
    pub state: LabQueueState,
    /// Tries so far.
    pub attempts: u32,
    /// Queue time.
    pub queued_at: Timestamp,
    /// Requester.
    pub queued_by: String,
    /// The lease, while a worker holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<LabLease>,
    /// The worker that holds the job, or held it last. Kept when the job ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
    /// First start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// End.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Why it failed, or what the lab noted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Not offered to a worker before this time (a retry after a failure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<Timestamp>,
    /// What the result was measured against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<LabProvenance>,
    /// Answers uploaded for this job: a result may only name these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<Sha256Digest>,
    /// Probe sets published under this job that were not stored (see [`LabJobView`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sets_not_stored: Vec<String>,
    /// Queued, and not offered to a worker yet: the request that asked for it has still to
    /// write it where it is shown (a miss replay).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held_back: bool,
    /// When the worker's report was last taken for writing: from then on the report decides
    /// how the job ends, and it cannot be cancelled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_at: Option<Timestamp>,
}

impl LabQueueJob {
    /// Waiting or held.
    pub fn pending(&self) -> bool {
        matches!(self.state, LabQueueState::Queued | LabQueueState::Leased)
    }

    /// Held by a lease that has not lapsed at `now`.
    pub fn held(&self, now: Timestamp) -> bool {
        self.state == LabQueueState::Leased
            && self.lease.as_ref().is_some_and(|l| now < l.expires_at)
    }
}

/// A job as listed (without the lease token).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LabJobView {
    /// Job.
    pub id: LabReplayId,
    /// Kind.
    pub kind: LabJobKind,
    /// What it is about.
    pub spec: LabJobSpec,
    /// State.
    pub state: LabQueueState,
    /// Tries so far.
    pub attempts: u32,
    /// Queue time.
    pub queued_at: Timestamp,
    /// Requester.
    pub queued_by: String,
    /// The worker that holds it, or held it last: on a finished job, the one that reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
    /// When its lease lapses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<Timestamp>,
    /// First start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// End.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Why it failed, or what the lab noted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Not offered to a worker before this time (a retry after a failure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<Timestamp>,
    /// What the result was measured against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<LabProvenance>,
    /// `set@version` the worker last published under this job that were not stored: there was
    /// no room (delete some), or the version already holds other content (the set needs a new
    /// one).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sets_not_stored: Vec<String>,
    /// Whether a lab worker has been seen.
    pub lab: LabPresence,
}

/// Whether a lab worker has been seen: a job waits while none calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LabPresence {
    /// When a worker whose key still works last called (to the minute); null: never.
    pub worker_last_seen: Option<Timestamp>,
}

impl LabJobView {
    /// The view of `job`.
    pub fn of(job: LabQueueJob) -> Self {
        let lease = job.lease.as_ref();
        LabJobView {
            id: job.id,
            kind: job.spec.kind(),
            worker: job.worker,
            lease_expires_at: lease.map(|l| l.expires_at),
            spec: job.spec,
            state: job.state,
            attempts: job.attempts,
            queued_at: job.queued_at,
            queued_by: job.queued_by,
            started_at: job.started_at,
            finished_at: job.finished_at,
            not_before: job.not_before,
            lab: LabPresence::default(),
            detail: job.detail,
            provenance: job.provenance,
            sets_not_stored: job.sets_not_stored,
        }
    }
}

/// Filterable fields of lab jobs.
pub fn job_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Job identifier.")
            .enumeration(
                "kind",
                "/spec/kind",
                "What it does.",
                crate::enum_values!(LabJobKind),
            )
            .enumeration(
                "state",
                "/state",
                "State.",
                crate::enum_values!(LabQueueState),
            )
            .sortable()
            .keyword("queued_by", "/queued_by", "Requester.")
            .date("queued_at", "/queued_at", "Queue time.")
            .sortable()
            .time()
            .date("finished_at", "/finished_at", "End.")
            .sortable()
            .number("attempts", "/attempts", "Tries.")
            .text("detail", "/detail", "Failure or note.")
            .free_text("/detail")
            .build()
    });
    &SET
}

/// A probe set version a result was measured with.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CorpusVersion {
    /// Set name.
    pub set: String,
    /// Version.
    pub version: u32,
    /// Digest of the set's files as the lab computed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
}

/// What a result was measured against: every result names it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabProvenance {
    /// Lab reference (`nginx-1.30.9`).
    pub reference: String,
    /// Image the reference definition pins.
    pub image: String,
    /// Digest of the image that ran (`sha256:…`).
    pub image_digest: String,
    /// Captures the result rests on.
    pub capture_ids: Vec<String>,
    /// Probe sets and their versions.
    pub corpora: Vec<CorpusVersion>,
}

/// How a reference's answer compares with the decoy's (the `LabComparison` of session
/// evidence, as the worker reports it).
pub use crate::modules::sessions::evidence::LabComparison;

/// One answer of the reference to one request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabResponse {
    /// The transaction whose request was sent (session replays).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<TransactionId>,
    /// The answer, uploaded first as a job artifact (absent: the reference gave none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sha256: Option<Sha256Digest>,
    /// Bytes the reference sent, before any cut.
    pub length: u64,
    /// The artifact holds only the first 64 KiB.
    #[serde(default)]
    pub truncated: bool,
    /// Comparison with the decoy's answer (absent: the decoy's answer was not kept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<LabComparison>,
    /// Where they differ.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<String>,
    /// What the lab noted (why the request was not sent, a reset, a timeout).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A route the compiler proposes from a replay: a candidate, never approved by the lab.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteCandidate {
    /// Route identifier in the candidate bundle.
    pub route_id: String,
    /// Tier (`exact`, `parametric`, `class`).
    pub tier: String,
    /// What the candidate is and where the lab keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The result of a miss or session replay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplayReport {
    /// What it was measured against.
    pub provenance: LabProvenance,
    /// The answers, one per request sent.
    pub responses: Vec<LabResponse>,
    /// Transactions whose request could not be sent, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedRequest>,
    /// A reference misbehaved: a candidate unknown flaw.
    #[serde(default)]
    pub reference_misbehaved: bool,
    /// The candidate route (miss replays).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed: Option<RouteCandidate>,
    /// Why there is no candidate, or what else the lab noted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A request that was not sent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkippedRequest {
    /// Transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<TransactionId>,
    /// Why.
    pub reason: String,
}

/// A measured comparison of a bundle with a reference (score and drift).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MeasureReport {
    /// What it was measured against.
    pub provenance: LabProvenance,
    /// Weighted score 0–100 (trends only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Layers, `timing` as not measured.
    pub layers: Vec<LayerScore>,
    /// Corpus sets.
    pub sets: Vec<SetScore>,
    /// Byte parity over every probe.
    pub byte_parity: ByteParity,
    /// Probes that differ (and, for scores, those that match), at most 500.
    pub probes: Vec<ProbeDiff>,
    /// Probes left out of `probes`.
    #[serde(default)]
    pub omitted: u64,
    /// What the lab noted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The result of a job.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LabReport {
    /// A miss replay.
    MissReplay(ReplayReport),
    /// A session replay.
    SessionReplay(ReplayReport),
    /// A score.
    Score(MeasureReport),
    /// A drift check.
    Drift(MeasureReport),
    /// The job could not be done.
    Failed {
        /// Why, without any attacker byte.
        reason: String,
        /// Trying again could work (the reference was busy, Docker was down).
        retryable: bool,
    },
}

impl LabReport {
    /// What the lab noted.
    pub fn detail(&self) -> Option<&str> {
        match self {
            LabReport::MissReplay(r) | LabReport::SessionReplay(r) => r.detail.as_deref(),
            LabReport::Score(m) | LabReport::Drift(m) => m.detail.as_deref(),
            LabReport::Failed { .. } => None,
        }
    }

    /// The kind a successful report answers.
    pub fn kind(&self) -> Option<LabJobKind> {
        match self {
            LabReport::MissReplay(_) => Some(LabJobKind::MissReplay),
            LabReport::SessionReplay(_) => Some(LabJobKind::SessionReplay),
            LabReport::Score(_) => Some(LabJobKind::Score),
            LabReport::Drift(_) => Some(LabJobKind::Drift),
            LabReport::Failed { .. } => None,
        }
    }

    /// What the result was measured against.
    pub fn provenance(&self) -> Option<&LabProvenance> {
        match self {
            LabReport::MissReplay(r) | LabReport::SessionReplay(r) => Some(&r.provenance),
            LabReport::Score(r) | LabReport::Drift(r) => Some(&r.provenance),
            LabReport::Failed { .. } => None,
        }
    }
}

/// The last drift check of a published bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DriftSummary {
    /// Profile version checked.
    pub profile: ProfileRef,
    /// When.
    pub checked_at: Timestamp,
    /// The job.
    pub job: LabReplayId,
    /// The worker that reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
    /// Probes compared.
    pub compared: u64,
    /// Probes the bundle does not answer as the reference does.
    pub changed: u64,
    /// Some of them (at most 50).
    #[serde(default)]
    pub changed_probes: Vec<String>,
    /// Probes the lab left out of its report, which holds a bounded number.
    #[serde(default)]
    pub not_reported: u64,
    /// What the lab noted about the check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What it was measured against.
    pub provenance: LabProvenance,
    /// The alert raised for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<AlertId>,
}

/// What the lab learned about one session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabSessionRecord {
    /// Session.
    pub session: SessionId,
    /// Replays, newest first.
    #[serde(default)]
    pub replays: Vec<LabReplayResult>,
    /// The references' answers, oldest first (the bytes are in the object store).
    #[serde(default)]
    pub references: Vec<ReferenceRecord>,
}

/// One answer of a reference to a session's request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReferenceRecord {
    /// Transaction whose request was sent.
    pub transaction: TransactionId,
    /// Reference system.
    pub reference: String,
    /// Patched against the flaw the session targets, when the request said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patched: Option<bool>,
    /// When the result arrived.
    pub captured_at: Timestamp,
    /// The replay.
    pub lab_replay: LabReplayId,
    /// The answer in the object store.
    pub sha256: Sha256Digest,
    /// Bytes the reference sent.
    pub length: u64,
    /// The object holds only the beginning.
    #[serde(default)]
    pub truncated: bool,
    /// Digest of the decoy's answer to the same request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_response_sha256: Option<Sha256Digest>,
    /// How they compare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<LabComparison>,
    /// Where they differ.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Worker keys

/// A stored lab worker key (the secret itself is never stored).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabWorkerKey {
    /// Identifier.
    pub id: LabWorkerId,
    /// Which lab machine holds it.
    pub name: String,
    /// SHA-256 of the secret.
    pub secret_sha256: Sha256Digest,
    /// Creator.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// When a use of this revoked key was last recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_use_at: Option<Timestamp>,
}

impl LabWorkerKey {
    /// Not revoked and not expired at `now`.
    pub fn usable(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

/// A worker key as served.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LabWorkerView {
    /// Identifier.
    pub id: LabWorkerId,
    /// Lab machine.
    pub name: String,
    /// Creator.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
}

impl From<LabWorkerKey> for LabWorkerView {
    fn from(k: LabWorkerKey) -> Self {
        LabWorkerView {
            id: k.id,
            name: k.name,
            created_by: k.created_by,
            created_at: k.created_at,
            expires_at: k.expires_at,
            last_used_at: k.last_used_at,
            revoked_at: k.revoked_at,
        }
    }
}

/// Filterable fields of worker keys.
pub fn worker_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Key identifier.")
            .text("name", "/name", "Lab machine.")
            .sortable()
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .date("last_used_at", "/last_used_at", "Last use.")
            .sortable()
            .build()
    });
    &SET
}

/// Request to register a lab worker.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewLabWorker {
    /// Lab machine (1–200 characters).
    pub name: String,
    /// Expiry (default 90 days).
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
}

/// A new worker key; the token is shown once.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CreatedLabWorker {
    /// The key.
    pub worker: LabWorkerView,
    /// `rshl_…`: give it to `rsh-lab serve`.
    pub token: String,
}

// ---------------------------------------------------------------------------------------------
// The worker's wire

/// Asking for a job.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    /// Kinds this worker does (empty: all).
    #[serde(default)]
    pub kinds: Vec<LabJobKind>,
    /// Lease wanted, seconds (30–1800, default 600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_seconds: Option<u64>,
}

/// A leased job.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClaimedJob {
    /// Job.
    pub id: LabReplayId,
    /// What it is about.
    pub spec: LabJobSpec,
    /// Which try this is (1 for the first).
    pub attempt: u32,
    /// Send it with every call about this job.
    pub lease: String,
    /// When the lease lapses without a renewal.
    pub lease_expires_at: Timestamp,
}

/// The answer to a claim.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClaimAnswer {
    /// The job, or nothing to do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<ClaimedJob>,
}

/// The kinds of job waiting for a worker.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct WaitingAnswer {
    /// Kinds with a job to take (none: nothing to claim).
    pub kinds: Vec<LabJobKind>,
}

/// Renewing a lease.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeaseRequest {
    /// The lease token.
    pub lease: String,
}

/// A renewed lease.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LeaseAnswer {
    /// When it now lapses.
    pub lease_expires_at: Timestamp,
}

/// Reading one input of a job.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputRequest {
    /// The lease token.
    pub lease: String,
    /// A digest the job names.
    pub sha256: Sha256Digest,
}

/// Bytes, base64 (attacker bytes: decode as data).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LabBytes {
    /// The bytes.
    pub data_b64: String,
}

/// Uploading a reference's answer.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArtifactUpload {
    /// The lease token.
    pub lease: String,
    /// The answer (at most 64 KiB decoded).
    pub data_b64: String,
}

/// Where an upload went.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactAnswer {
    /// Digest of the bytes kept.
    pub sha256: Sha256Digest,
}

/// Reporting a result.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultRequest {
    /// The lease token.
    pub lease: String,
    /// The result.
    pub report: LabReport,
}

/// What became of a job after its result.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ResultAnswer {
    /// The job's state now.
    pub state: LabQueueState,
}

/// What a publication took.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CorporaPublished {
    /// Set versions written: the ones not published before.
    pub sets: u64,
    /// `set@version` already published with other content, which was kept.
    pub kept: Vec<String>,
    /// `set@version` left out for lack of room.
    pub not_stored: Vec<String>,
}

/// The lab's probe sets, published by a worker that holds a job.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CorpusPublication {
    /// A job the worker holds.
    pub job: LabReplayId,
    /// Its lease token.
    pub lease: String,
    /// At most 200 sets.
    pub sets: Vec<PublishedCorpus>,
}

/// One probe set, as `rsh-lab` read it.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishedCorpus {
    /// Set name.
    pub set: String,
    /// Version.
    pub version: u32,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Probes.
    pub probes: u64,
    /// Services probed.
    #[serde(default)]
    pub services: Vec<String>,
    /// Tags used.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Digest of the set's files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
    /// Lint result (`ok`, `warnings`, `errors`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lint: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Profile jobs, asked by a person

api_enum! {
    /// The measurements a person may ask for.
    pub enum MeasureKind {
        /// Score the version.
        Score => "score",
        /// Check it against a reference build.
        Drift => "drift",
    }
}

/// Asking the lab to measure a version.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMeasurement {
    /// Version (`name@version` is the profile in the path plus this).
    pub version: String,
    /// What to measure.
    pub kind: MeasureKind,
    /// The reference build to compare with (a lab reference name): required for a drift
    /// check, refused for a score.
    #[serde(default)]
    pub reference: Option<String>,
}

/// A queued measurement.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct MeasurementAccepted {
    /// The job.
    pub job: LabJobView,
}
