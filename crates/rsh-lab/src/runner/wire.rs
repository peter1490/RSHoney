//! What the control plane's lab routes (`/api/v1/lab/worker/…`) take and give.
//!
//! Mirrored here so that the lab depends on no control-plane crate. The control plane refuses
//! unknown fields in what it is sent; `rsh-api`'s end-to-end tests drive this worker against
//! the real routes, which keeps the two in step.

use serde::{Deserialize, Serialize};

/// What a job does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// Replay the raw request of a miss against a reference.
    MissReplay,
    /// Replay the recorded requests of a session.
    SessionReplay,
    /// Score a profile version.
    Score,
    /// Compare a published bundle with a reference build.
    Drift,
}

impl JobKind {
    /// Every kind.
    pub const ALL: [JobKind; 4] = [
        JobKind::MissReplay,
        JobKind::SessionReplay,
        JobKind::Score,
        JobKind::Drift,
    ];

    /// The name the control plane uses.
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::MissReplay => "miss_replay",
            JobKind::SessionReplay => "session_replay",
            JobKind::Score => "score",
            JobKind::Drift => "drift",
        }
    }
}

impl std::str::FromStr for JobKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.replace('-', "_");
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| {
                format!("unknown job kind {s:?}: miss-replay, session-replay, score, drift")
            })
    }
}

/// Asking for a job.
#[derive(Debug, Serialize)]
pub struct ClaimRequest {
    /// Kinds this worker does.
    pub kinds: Vec<JobKind>,
    /// Lease wanted, seconds.
    pub lease_seconds: u64,
}

/// The kinds of job waiting.
#[derive(Debug, Deserialize)]
pub struct WaitingAnswer {
    /// Their names (one this worker does not know is left to others).
    #[serde(default)]
    pub kinds: Vec<String>,
}

/// The answer to a claim.
#[derive(Debug, Deserialize)]
pub struct ClaimAnswer {
    /// The job, or nothing to do.
    #[serde(default)]
    pub job: Option<ClaimedJob>,
}

/// A leased job.
#[derive(Deserialize)]
pub struct ClaimedJob {
    /// Job.
    pub id: String,
    /// What it is about.
    pub spec: JobSpec,
    /// Which try this is.
    pub attempt: u32,
    /// Sent with every call about this job. A secret: never logged.
    pub lease: String,
}

impl std::fmt::Debug for ClaimedJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedJob")
            .field("id", &self.id)
            .field("spec", &self.spec)
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

/// A probe set the control plane knows.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Corpus {
    /// Set name.
    pub set: String,
    /// Version.
    pub version: u32,
    /// Digest of the set's files.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// A request of a session.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionRequest {
    /// Transaction.
    pub transaction: String,
    /// Protocol as recorded.
    pub protocol: String,
    /// The request bytes, when they were kept.
    #[serde(default)]
    pub request_sha256: Option<String>,
    /// The response the decoy gave.
    #[serde(default)]
    pub decoy_response_sha256: Option<String>,
}

/// What a job is about.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobSpec {
    /// Replay one miss.
    MissReplay {
        /// The miss.
        miss: String,
        /// Profile version that missed (`name@version`).
        profile: String,
        /// Reference instance asked for.
        #[serde(default)]
        reference: Option<String>,
        /// Protocol of the request.
        protocol: String,
        /// The raw request.
        request_sha256: String,
    },
    /// Replay a session.
    SessionReplay {
        /// The session.
        session: String,
        /// Profile version it was answered with.
        #[serde(default)]
        profile: Option<String>,
        /// Reference instance asked for.
        #[serde(default)]
        reference: Option<String>,
        /// The requests, in order.
        requests: Vec<SessionRequest>,
    },
    /// Score a version.
    Score {
        /// Profile version.
        profile: String,
        /// SHA-256 of the bundle's `manifest.yaml`.
        bundle_sha256: String,
        /// Probe sets the control plane knows.
        #[serde(default)]
        corpora: Vec<Corpus>,
    },
    /// Compare a bundle with a reference build.
    Drift {
        /// Profile version.
        profile: String,
        /// SHA-256 of the bundle's `manifest.yaml`.
        bundle_sha256: String,
        /// Reference build to compare with.
        #[serde(default)]
        reference: Option<String>,
        /// Probe sets the control plane knows.
        #[serde(default)]
        corpora: Vec<Corpus>,
    },
}

impl JobSpec {
    /// The kind.
    pub fn kind(&self) -> JobKind {
        match self {
            JobSpec::MissReplay { .. } => JobKind::MissReplay,
            JobSpec::SessionReplay { .. } => JobKind::SessionReplay,
            JobSpec::Score { .. } => JobKind::Score,
            JobSpec::Drift { .. } => JobKind::Drift,
        }
    }
}

/// Body of a lease renewal.
#[derive(Serialize)]
pub struct LeaseRequest<'a> {
    /// The lease token.
    pub lease: &'a str,
}

/// Body asking for one input.
#[derive(Serialize)]
pub struct InputRequest<'a> {
    /// The lease token.
    pub lease: &'a str,
    /// A digest the job names.
    pub sha256: &'a str,
}

/// Bytes, base64.
#[derive(Deserialize)]
pub struct LabBytes {
    /// The bytes.
    pub data_b64: String,
}

/// Body uploading a reference's answer.
#[derive(Serialize)]
pub struct ArtifactUpload<'a> {
    /// The lease token.
    pub lease: &'a str,
    /// The answer.
    pub data_b64: String,
}

/// Where an upload went.
#[derive(Deserialize)]
pub struct ArtifactAnswer {
    /// Digest of the bytes kept.
    pub sha256: String,
}

/// Body reporting a result.
#[derive(Serialize)]
pub struct ResultRequest<'a> {
    /// The lease token.
    pub lease: &'a str,
    /// The result.
    pub report: &'a Report,
}

/// What became of a job after its result.
#[derive(Debug, Deserialize)]
pub struct ResultAnswer {
    /// The job's state now.
    pub state: String,
}

/// A probe set version a result was measured with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CorpusVersion {
    /// Set name.
    pub set: String,
    /// Version.
    pub version: u32,
    /// Digest of the set's files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// What a result was measured against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Provenance {
    /// Lab reference.
    pub reference: String,
    /// Image the reference definition pins.
    pub image: String,
    /// Digest of the image that ran.
    pub image_digest: String,
    /// Captures the result rests on.
    pub capture_ids: Vec<String>,
    /// Probe sets and their versions.
    pub corpora: Vec<CorpusVersion>,
}

/// How a reference's answer compares with the decoy's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Comparison {
    /// The decoy's answer, after what varies between answers of the reference itself.
    Identical,
    /// The answers differ.
    Different,
    /// The reference gave no answer.
    NoAnswer,
    /// The reference behaved abnormally.
    Misbehaved,
    /// The replay of this transaction failed.
    Error,
}

/// One answer of the reference.
#[derive(Clone, Debug, Serialize)]
pub struct Response {
    /// Transaction whose request was sent (session replays).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<String>,
    /// The answer, uploaded first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_sha256: Option<String>,
    /// Bytes the reference sent.
    pub length: u64,
    /// The upload holds only the beginning.
    pub truncated: bool,
    /// Comparison with the decoy's answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
    /// Where they differ.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<String>,
    /// What the lab noted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A route proposed from a replay. Never approved by the lab.
#[derive(Clone, Debug, Serialize)]
pub struct RouteCandidate {
    /// Route identifier in the candidate bundle.
    pub route_id: String,
    /// Tier.
    pub tier: String,
    /// What the candidate is and where it is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A request that was not sent.
#[derive(Clone, Debug, Serialize)]
pub struct SkippedRequest {
    /// Transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<String>,
    /// Why.
    pub reason: String,
}

/// Result of a miss or session replay.
#[derive(Clone, Debug, Serialize)]
pub struct ReplayReport {
    /// What it was measured against.
    pub provenance: Provenance,
    /// The answers.
    pub responses: Vec<Response>,
    /// Requests that were not sent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedRequest>,
    /// The reference behaved abnormally.
    pub reference_misbehaved: bool,
    /// The candidate route (miss replays).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposed: Option<RouteCandidate>,
    /// Why there is no candidate, or what else the lab noted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// State of one layer of a measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayerState {
    /// Meets its threshold.
    Passed,
    /// Misses its threshold.
    Failed,
    /// Not measured.
    NotMeasured,
    /// Waived by the gate.
    Waived,
}

/// One layer of a measurement.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Layer {
    /// Layer.
    pub name: String,
    /// State.
    pub state: LayerState,
    /// Measured value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    /// Threshold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// What was compared, or why nothing was.
    pub detail: String,
}

/// Verdict of one corpus set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SetVerdict {
    /// Every probe matches.
    Pass,
    /// Something differs.
    Fail,
    /// Something was not replayed.
    Incomplete,
}

/// One corpus set of a measurement.
#[derive(Clone, Debug, Serialize)]
pub struct SetScore {
    /// Set.
    pub set: String,
    /// Probes compared.
    pub probes: u64,
    /// Byte parity, 0–1.
    pub byte_parity: f64,
    /// Verdict.
    pub verdict: SetVerdict,
    /// Kept out of the compilation: not counted in the report's byte parity.
    pub held_out: bool,
}

/// What a publication of probe sets did.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct CorporaPublished {
    /// `set@version` already held with other content.
    #[serde(default)]
    pub kept: Vec<String>,
    /// `set@version` left out for lack of room.
    #[serde(default)]
    pub not_stored: Vec<String>,
}

/// Byte parity over every probe.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ByteParity {
    /// Probes that matched.
    pub passed: u64,
    /// Probes that differed.
    pub failed: u64,
    /// Probes compared.
    pub total: u64,
    /// `passed / total`, 0 when nothing was compared.
    pub ratio: f64,
}

/// One difference.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// Check.
    pub check: String,
    /// Step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<u32>,
    /// Run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<u32>,
    /// Segment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment: Option<String>,
    /// Field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// What differs.
    pub message: String,
    /// The reference's bytes, escaped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// The candidate's bytes, escaped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
}

/// One probe of a measurement.
#[derive(Clone, Debug, Serialize)]
pub struct Probe {
    /// `set/probe`.
    pub probe: String,
    /// Route class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_class: Option<String>,
    /// Whether it matched.
    pub passed: bool,
    /// Differences.
    pub findings: Vec<Finding>,
}

/// Result of a score or drift job.
#[derive(Clone, Debug, Serialize)]
pub struct MeasureReport {
    /// What it was measured against.
    pub provenance: Provenance,
    /// Weighted score 0–100.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Layers.
    pub layers: Vec<Layer>,
    /// Corpus sets.
    pub sets: Vec<SetScore>,
    /// Byte parity over every probe.
    pub byte_parity: ByteParity,
    /// Probes that differ, then those that match.
    pub probes: Vec<Probe>,
    /// Probes left out of `probes`.
    pub omitted: u64,
    /// What the lab noted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The result of a job.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Report {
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
        /// Trying again could work.
        retryable: bool,
    },
}

/// The lab's probe sets, published under a job the worker holds.
#[derive(Debug, Serialize)]
pub struct CorpusPublication {
    /// The job.
    pub job: String,
    /// Its lease.
    pub lease: String,
    /// At most 200 sets.
    pub sets: Vec<PublishedCorpus>,
}

/// One probe set as the lab read it.
#[derive(Clone, Debug, Serialize)]
pub struct PublishedCorpus {
    /// Set name.
    pub set: String,
    /// Version.
    pub version: u32,
    /// Description.
    pub description: String,
    /// Probes.
    pub probes: u64,
    /// Services probed.
    pub services: Vec<String>,
    /// Tags used.
    pub tags: Vec<String>,
    /// Digest of the set's files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Lint result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lint: Option<String>,
}
