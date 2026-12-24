//! Profile studio records: what the registry knows of a bundle (mirroring `rsh-profile`), what
//! the lab measured (mirroring `rsh-lab` `score@1` and `diff@1`), probe corpora, misses, gate
//! overrides, and the shapes the operations serve.

use std::sync::LazyLock;

use rsh_core::{DecoyId, ProfileRef, SessionId, Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::{ApprovalId, LabReplayId, MissId};
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::fleet::model::{ProfileVersion, ReleaseChannel};
use crate::modules::profiles::lab::model::{
    DriftSummary, LabPresence, LabProvenance, LabResponse, LabWorkerRef,
};
use crate::modules::shared::View;

api_enum! {
    /// Bundle signature status (`rsh_profile` `SignatureStatus`).
    pub enum SignatureStatus {
        /// No `signature.yaml`.
        Absent => "absent",
        /// Signed, but no verifier was configured for the key.
        Unverified => "unverified",
        /// Verified against a trusted key.
        Verified => "verified",
        /// The signature does not verify: the bundle is refused everywhere.
        Rejected => "rejected",
    }
}

api_enum! {
    /// Fidelity gate status (`rsh_profile` `GateStatus`, docs/03 §10).
    pub enum GateStatus {
        /// Nothing measured.
        NotMeasured => "not_measured",
        /// Every measured value meets its threshold.
        Passed => "passed",
        /// At least one value misses its threshold.
        Failed => "failed",
    }
}

/// Signature of a bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignatureState {
    /// Status.
    pub status: SignatureStatus,
    /// Signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Algorithm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

/// Fidelity gate of a bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GateState {
    /// Status.
    pub status: GateStatus,
    /// Why it failed (one line per threshold missed).
    #[serde(default)]
    pub reasons: Vec<String>,
    /// When it was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_at: Option<Timestamp>,
}

/// A vulnerability pack of a bundle (identity part, docs/03 §7).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VulnPackInfo {
    /// Identifier.
    pub id: String,
    /// Title (`pack.yaml` `title`); the vulnerability pages show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// CVE identifiers.
    #[serde(default)]
    pub cves: Vec<String>,
    /// Affected builds (an entry ending in `*` matches by prefix).
    #[serde(default)]
    pub affected_builds: Vec<String>,
    /// Builds that fix the flaw.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_builds: Vec<String>,
    /// Outcome the attacker obtains (`file_read`, `session`, `command_execution`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Advisory reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
}

/// What the profile registry knows of one bundle (`rsh_profile::Bundle`: id, spec, digest,
/// signature, gate status, packs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleRecord {
    /// `name@version`.
    pub profile: ProfileRef,
    /// SHA-256 of `manifest.yaml` (the bundle digest).
    pub bundle_sha256: Sha256Digest,
    /// Product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Product version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    /// Platform build pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_build: Option<String>,
    /// When the reference was captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured: Option<Timestamp>,
    /// Corpus sets it was gated against (`set@version`).
    #[serde(default)]
    pub corpus: Vec<String>,
    /// Signature.
    pub signature: SignatureState,
    /// Fidelity gate.
    pub gate: GateState,
    /// Vulnerability packs.
    #[serde(default)]
    pub vuln_packs: Vec<VulnPackInfo>,
    /// Loader warnings.
    #[serde(default)]
    pub warnings: Vec<String>,
}

api_enum! {
    /// LabVerdict of a lab measurement (`rsh-lab` `score@1`).
    pub enum LabVerdict {
        /// The gate passes.
        Pass => "pass",
        /// Something failed.
        Fail => "fail",
        /// Something required was not measured.
        Incomplete => "incomplete",
    }
}

api_enum! {
    /// State of one layer of the scorecard.
    pub enum LayerState {
        /// Meets its threshold.
        Passed => "passed",
        /// Misses its threshold.
        Failed => "failed",
        /// Not measured.
        NotMeasured => "not-measured",
        /// Waived by the gate file.
        Waived => "waived",
    }
}

/// One layer (`score@1` component): `bytes`, `tools`, `timing`, `fingerprints`, `detectors`,
/// `consistency`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LayerScore {
    /// Layer.
    pub name: String,
    /// State.
    pub state: LayerState,
    /// Measured value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    /// Threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// Detail.
    #[serde(default)]
    pub detail: String,
}

/// One corpus set of a build (`build@1` `sets[]`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetScore {
    /// Set.
    pub set: String,
    /// Probes compared.
    pub probes: u64,
    /// Byte parity, 0–1.
    pub byte_parity: f64,
    /// LabVerdict. `pass` needs probes, all of them identical.
    pub verdict: LabVerdict,
    /// Kept out of the compilation. The sets that are not add up to the report's byte parity.
    #[serde(default)]
    pub held_out: bool,
}

/// The lab's scorecard of one profile version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Scorecard {
    /// Version measured.
    pub profile: ProfileRef,
    /// Bundle measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<Sha256Digest>,
    /// When.
    pub measured_at: Timestamp,
    /// LabVerdict.
    pub verdict: LabVerdict,
    /// Weighted score 0–100 (trends only; the verdict decides).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Layers.
    pub layers: Vec<LayerScore>,
    /// Corpus sets.
    #[serde(default)]
    pub sets: Vec<SetScore>,
    /// What the lab noted about the measurement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What it was measured against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<LabProvenance>,
    /// The lab job that made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<LabReplayId>,
    /// The worker that reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
}

/// Byte parity of a diff.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ByteParity {
    /// Probes that matched.
    pub passed: u64,
    /// Probes that differed.
    pub failed: u64,
    /// Probes compared.
    pub total: u64,
    /// `passed / total`.
    pub ratio: f64,
}

/// One difference (`diff@1` `Finding`): `expected` is the reference's bytes, `actual` the
/// decoy's, escaped excerpts from the first differing byte.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffFinding {
    /// Check (`status-line`, `header-names`, `header-values`, `body`, `framing`, `outcome`,
    /// `variables`, `structure`).
    pub check: String,
    /// Step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u32>,
    /// Run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<u32>,
    /// Segment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<String>,
    /// Field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Message.
    pub message: String,
    /// Reference bytes (escaped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// Decoy bytes (escaped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
}

/// One probe of a diff.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeDiff {
    /// Probe (`set/probe`).
    pub probe: String,
    /// Route class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_class: Option<String>,
    /// Whether it matched.
    pub passed: bool,
    /// Differences.
    #[serde(default)]
    pub findings: Vec<DiffFinding>,
}

/// The lab's comparison of a decoy with its reference (`rsh-lab` `diff@1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffReport {
    /// Version compared.
    pub profile: ProfileRef,
    /// Corpus.
    pub corpus: String,
    /// Reference capture identifiers.
    #[serde(default)]
    pub reference: Vec<String>,
    /// When.
    pub measured_at: Timestamp,
    /// Byte parity.
    pub byte_parity: ByteParity,
    /// Timing verdict (absent when no class had enough samples).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing_passed: Option<bool>,
    /// Probes.
    pub probes: Vec<ProbeDiff>,
    /// Probes the lab left out of its report, which holds a bounded number.
    #[serde(default)]
    pub not_reported: u64,
    /// What the lab noted about the measurement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What it was measured against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<LabProvenance>,
    /// The lab job that made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<LabReplayId>,
    /// The worker that reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
}

/// Query of `getProfileDiff`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffQuery {
    /// Version (default: the version on the most advanced channel).
    #[serde(default)]
    pub version: Option<String>,
    /// Only this probe (`set/probe`).
    #[serde(default)]
    pub probe: Option<String>,
    /// Only probes that differ.
    #[serde(default)]
    pub failed_only: Option<bool>,
    /// Most probes returned (1–500, default 100).
    #[serde(default)]
    pub limit: Option<u32>,
}

/// A diff as served.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProfileDiff {
    /// The report (probes filtered and capped).
    #[serde(flatten)]
    pub report: DiffReport,
    /// Probes left out by `probe`, `failed_only` or `limit`.
    pub omitted: u64,
}

/// Query of `deleteCorpusSet`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CorpusDeleteQuery {
    /// Only this version (default: every version of the set).
    #[serde(default)]
    pub version: Option<u32>,
}

/// Query of `getFidelityScorecard`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScorecardQuery {
    /// Only this version.
    #[serde(default)]
    pub version: Option<String>,
}

/// Miss statistics of a profile (docs/03 §9).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct MissStats {
    /// Open misses.
    pub open: u64,
    /// Misses being replayed or replayed and not closed.
    pub in_lab: u64,
    /// Closed misses.
    pub closed: u64,
    /// Requests that had no exact answer (sum of counts of every miss).
    pub requests: u64,
    /// Median hours from first sighting to closure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub median_hours_to_close: Option<u64>,
}

/// One version on a scorecard.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct VersionScore {
    /// `name@version`.
    pub profile: ProfileRef,
    /// Release channel (absent when not registered for deployment).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<ReleaseChannel>,
    /// Gate as the registry records it (`not_measured` when the registry does not know the
    /// bundle: never taken for a pass).
    pub gate: GateState,
    /// Signature as the registry records it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureState>,
    /// The lab's scorecard, when measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scorecard: Option<Scorecard>,
    /// The last drift check of this bundle, when one ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift: Option<DriftSummary>,
    /// The latest gate override of this version, requested or used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate_override: Option<GateOverride>,
}

/// Fidelity of a profile, per version and per layer.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProfileScorecard {
    /// Profile name.
    pub profile: String,
    /// Versions, most advanced channel first.
    pub versions: Vec<VersionScore>,
    /// Misses.
    pub misses: MissStats,
}

/// One version in the profile list.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct VersionSummary {
    /// `name@version`.
    pub profile: ProfileRef,
    /// Version.
    pub version: String,
    /// Release channel (absent: in the registry, not registered for deployment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<ReleaseChannel>,
    /// Registered bundle digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<Sha256Digest>,
    /// Signature status (absent: the registry does not know the bundle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureStatus>,
    /// Gate status (absent: the registry does not know the bundle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<GateStatus>,
    /// False when the registry's digest differs from the registered one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_matches: Option<bool>,
    /// Decoys bound to it.
    pub decoys: u64,
    /// The latest gate override of this version, requested or used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_override: Option<GateOverride>,
}

/// A profile with its versions.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProfileSummary {
    /// Profile name.
    pub name: String,
    /// Versions.
    pub versions: Vec<VersionSummary>,
    /// Version on the fleet channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet: Option<String>,
    /// Version on the canary channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<String>,
    /// Decoys bound to any version.
    pub decoys: u64,
    /// Open misses.
    pub open_misses: u64,
}

/// Filterable fields of the profile list.
pub fn profile_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/name")
            .keyword("name", "/name", "Profile name.")
            .sortable()
            .keyword("version", "/versions/*/version", "A version.")
            .enumeration(
                "channel",
                "/versions/*/channel",
                "Release channel of a version.",
                crate::enum_values!(ReleaseChannel),
            )
            .enumeration(
                "gate",
                "/versions/*/gate",
                "Gate status of a version.",
                crate::enum_values!(GateStatus),
            )
            .enumeration(
                "signature",
                "/versions/*/signature",
                "Signature status of a version.",
                crate::enum_values!(SignatureStatus),
            )
            .keyword("fleet", "/fleet", "Version on the fleet channel.")
            .number("decoys", "/decoys", "Decoys bound.")
            .sortable()
            .number("open_misses", "/open_misses", "Open misses.")
            .sortable()
            .free_text("/name")
            .build()
    });
    &SET
}

/// A probe corpus set (`lab/corpus/<set>`, format v1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CorpusSet {
    /// `set@version`.
    pub id: String,
    /// Set name.
    pub set: String,
    /// Version (bumped on every probe change).
    pub version: u32,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Probes.
    pub probes: u64,
    /// Services probed (`http`, `https`, `ssh`…).
    #[serde(default)]
    pub services: Vec<String>,
    /// Tags used by its probes (`class:root`, `tool:nmap`…), at most 200.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Digest of the set's files, as the lab computed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
    /// Lint result (`ok`, `warnings`, `errors`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lint: Option<String>,
    /// When the lab last published it.
    pub updated_at: Timestamp,
}

/// Filterable fields of corpora.
pub fn corpus_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "`set@version`.")
            .sortable()
            .keyword("set", "/set", "Set name.")
            .sortable()
            .number("version", "/version", "Version.")
            .sortable()
            .number("probes", "/probes", "Probes.")
            .sortable()
            .keyword("service", "/services/*", "Service probed.")
            .keyword("tag", "/tags/*", "Probe tag.")
            .keyword("lint", "/lint", "Lint result.")
            .date("updated_at", "/updated_at", "Last publication.")
            .sortable()
            .time()
            .text("description", "/description", "Description.")
            .free_text("/description")
            .free_text("/set")
            .build()
    });
    &SET
}

api_enum! {
    /// State of a miss.
    pub enum MissStatus {
        /// Waiting for an engineer.
        Open => "open",
        /// Queued or running in the lab.
        Replaying => "replaying",
        /// Replayed; a route may be proposed.
        Replayed => "replayed",
        /// Closed.
        Closed => "closed",
    }
}

api_enum! {
    /// What answered the request.
    pub enum MissBasis {
        /// The nearest class rule (degraded answer: the attacker may have noticed).
        Degraded => "degraded",
        /// A twin (real answer).
        Twin => "twin",
        /// Nothing (connection closed).
        None => "none",
    }
}

api_enum! {
    /// Why a miss was closed.
    pub enum MissResolution {
        /// A profile version answers it exactly.
        Fixed => "fixed",
        /// Same request as another miss.
        Duplicate => "duplicate",
        /// The degraded answer is accepted.
        Accepted => "accepted",
        /// The reference does not reproduce it.
        NotReproducible => "not_reproducible",
        /// Will not be answered.
        WontFix => "wont_fix",
    }
}

api_enum! {
    /// State of a lab job.
    pub enum LabJobState {
        /// Waiting for the lab.
        Queued => "queued",
        /// Running.
        Running => "running",
        /// Done.
        Done => "done",
        /// Failed.
        Failed => "failed",
    }
}

api_enum! {
    /// How the bytes of a miss's example request were kept.
    pub enum RequestForm {
        /// As the client sent them.
        Exact => "exact",
        /// Rebuilt from the parsed request (HTTP/2 has no such bytes on the wire).
        Rebuilt => "rebuilt",
    }
}

api_enum! {
    /// Why a miss has no request a replay can send again.
    pub enum NotReplayable {
        /// The kept request was rebuilt (HTTP/2): it is not the client's.
        Rebuilt => "rebuilt",
        /// The kept request was cut.
        Cut => "cut",
        /// No complete request was kept (the recording's limit, no room, a failed store, or a
        /// record written before this was noted).
        NotKept => "not_kept",
    }
}

/// The request that missed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MissRequest {
    /// Protocol (`http`, `ssh`…).
    pub protocol: String,
    /// Method or verb.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Target, with the values of its parameters and any `user:password@` hidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Printable excerpt (escaped).
    #[serde(default)]
    pub excerpt: String,
    /// Raw request bytes in the object store (needed for a replay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sha256: Option<Sha256Digest>,
    /// The access mark of those bytes (`credential`: they may hold one), when they have one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    /// How the example's bytes were kept, when the record says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<RequestForm>,
    /// Whether the example was cut, when the record says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

impl MissRequest {
    /// Why the example cannot be replayed; `None` when it can.
    pub fn not_replayable(&self) -> Option<NotReplayable> {
        // Records written before `form` was kept name the protocol version in the excerpt.
        let version = self.excerpt.rsplit(' ').next().unwrap_or_default();
        let rebuilt = self.form == Some(RequestForm::Rebuilt)
            || (self.form.is_none()
                && self.request_sha256.is_none()
                && (version.starts_with("HTTP/2") || version.starts_with("HTTP/3")));
        if rebuilt {
            Some(NotReplayable::Rebuilt)
        } else if self.truncated == Some(true) {
            Some(NotReplayable::Cut)
        } else if self.request_sha256.is_none() {
            Some(NotReplayable::NotKept)
        } else {
            None
        }
    }
}

/// A route the compiler proposes after a replay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposedRoute {
    /// Route identifier.
    pub route_id: String,
    /// Tier (`exact`, `parametric`, `class`).
    pub tier: String,
    /// Detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Replay that produced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<LabReplayId>,
    /// The worker that reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
    /// Always false for a route the lab proposes: a person approves it by releasing a bundle
    /// that holds it.
    #[serde(default)]
    pub approved: bool,
}

/// A queued lab job.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabJob {
    /// Job.
    pub id: LabReplayId,
    /// Miss replayed.
    pub miss: MissId,
    /// Profile version whose reference answers.
    pub profile: ProfileRef,
    /// Reference instance label (`patched`, `unpatched`…), when chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Raw request.
    pub request_sha256: Sha256Digest,
    /// State.
    pub state: LabJobState,
    /// Queue time.
    pub queued_at: Timestamp,
    /// Requester.
    pub queued_by: String,
    /// The worker that took it, and reported what follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
    /// The reference's answer (the digest of its bytes, not the bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<LabResponse>,
    /// What the answer was measured against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<LabProvenance>,
    /// Why it failed, or what the lab noted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// How a miss was closed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MissClosure {
    /// Resolution.
    pub resolution: MissResolution,
    /// Version that answers it (resolution `fixed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<ProfileRef>,
    /// The miss it duplicates (resolution `duplicate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<MissId>,
    /// Note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who.
    pub closed_by: String,
    /// When.
    pub closed_at: Timestamp,
}

/// A request that had no exact answer (docs/03 §9), aggregated by profile and request shape.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Miss {
    /// Identifier.
    pub id: MissId,
    /// Profile version that missed.
    pub profile: ProfileRef,
    /// Why (`no_route`, `no_class_rule`, `handler_failed`…).
    pub reason: String,
    /// What answered.
    pub basis: MissBasis,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// Sightings.
    pub count: u64,
    /// Decoys that saw it (at most 32).
    #[serde(default)]
    pub decoys: Vec<DecoyId>,
    /// Latest sessions that sent it (at most 32).
    #[serde(default)]
    pub sessions: Vec<SessionId>,
    /// The request.
    pub request: MissRequest,
    /// Nearest route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_route: Option<String>,
    /// Route proposed by the compiler.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed: Option<ProposedRoute>,
    /// State.
    pub status: MissStatus,
    /// Lab replays, newest last (at most 20).
    #[serde(default)]
    pub replays: Vec<LabJob>,
    /// Closure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure: Option<MissClosure>,
}

/// A miss as served (with its entity tag).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct MissView {
    /// The miss.
    #[serde(flatten)]
    pub miss: Miss,
    /// Revision.
    pub revision: u64,
    /// Entity tag (send it in `If-Match` to close the miss).
    pub etag: String,
    /// Why it cannot be replayed (absent: it can).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_replayable: Option<NotReplayable>,
}

/// Filterable fields of misses.
pub fn miss_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Miss identifier.")
            .keyword("profile", "/profile", "Profile `name@version`.")
            .sortable()
            .keyword("reason", "/reason", "Why it missed.")
            .enumeration(
                "basis",
                "/basis",
                "What answered.",
                crate::enum_values!(MissBasis),
            )
            .enumeration(
                "status",
                "/status",
                "State.",
                crate::enum_values!(MissStatus),
            )
            .sortable()
            .date("first_seen", "/first_seen", "First sighting.")
            .sortable()
            .date("last_seen", "/last_seen", "Last sighting.")
            .sortable()
            .time()
            .number("count", "/count", "Sightings.")
            .sortable()
            .keyword("decoy", "/decoys/*", "A decoy that saw it.")
            .keyword("session", "/sessions/*", "A session that sent it.")
            .keyword("protocol", "/request/protocol", "Protocol.")
            .keyword("method", "/request/method", "Method.")
            .text("target", "/request/target", "Target.")
            .enumeration(
                "resolution",
                "/closure/resolution",
                "Resolution.",
                crate::enum_values!(MissResolution),
            )
            .free_text("/request/target")
            .free_text("/request/excerpt")
            .build()
    });
    &SET
}

/// Request to replay a miss in the lab.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplayMiss {
    /// Reference instance label (`patched`, `unpatched`…; 1–64 of `a-z`, `0-9`, `.`, `_`, `-`).
    #[serde(default)]
    pub reference: Option<String>,
}

/// Accepted replay.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReplayAccepted {
    /// The queued job.
    pub job: LabJob,
    /// The miss after the change.
    pub miss: MissView,
    /// Whether a lab worker is there to take it.
    pub lab: LabPresence,
}

/// Request to close a miss.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseMiss {
    /// Resolution.
    pub resolution: MissResolution,
    /// Version that answers it (required for `fixed`; same profile, registered).
    #[serde(default)]
    pub fixed_in: Option<ProfileRef>,
    /// The miss it duplicates (required for `duplicate`).
    #[serde(default)]
    pub duplicate_of: Option<MissId>,
    /// Note (at most 2000 characters).
    #[serde(default)]
    pub note: Option<String>,
}

/// A gate override, as requested in `promoteProfileVersion`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OverrideInput {
    /// First person: why the gate must be overridden (1–1000 characters).
    #[serde(default)]
    pub reason: Option<String>,
    /// Second person: the pending override request to approve and execute.
    #[serde(default)]
    pub request: Option<ApprovalId>,
    /// Second person: comment.
    #[serde(default)]
    pub comment: Option<String>,
}

/// Request to promote a profile version.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromoteVersion {
    /// Target channel: `canary` (from `development`) or `fleet` (from `canary`).
    pub channel: ReleaseChannel,
    /// Gate override (two persons): when the gate has not passed or the signature is not
    /// verified.
    #[serde(default, rename = "override")]
    pub gate_override: Option<OverrideInput>,
}

api_enum! {
    /// State of a gate override request.
    pub enum OverrideStatus {
        /// Waiting for a second person.
        Pending => "pending",
        /// Approved and executed by the second person.
        Executed => "executed",
        /// Execution failed (the version changed).
        Failed => "failed",
        /// Rejected by a second person (through `/api/v1/approvals`).
        Rejected => "rejected",
        /// Withdrawn by the requester (through `/api/v1/approvals`).
        Cancelled => "cancelled",
    }
}

/// A two-person gate override request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GateOverride {
    /// Identifier.
    pub id: ApprovalId,
    /// Version to promote.
    pub version: ProfileRef,
    /// Channel it leaves.
    pub from: ReleaseChannel,
    /// Channel it enters.
    pub to: ReleaseChannel,
    /// Revision of the version the request is bound to.
    pub version_revision: u64,
    /// What the override bypasses (gate and signature problems at request time).
    pub blockers: Vec<String>,
    /// Digest of `blockers` (a change of gate or signature makes the request stale).
    pub blockers_sha256: Sha256Digest,
    /// Why.
    pub reason: String,
    /// First person.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// State (a pending request past `expires_at` is expired).
    pub status: OverrideStatus,
    /// Second person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Approval time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<Timestamp>,
    /// Second person's comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

api_enum! {
    /// Outcome of a promotion request.
    pub enum PromotionStatus {
        /// The version moved to the target channel.
        Promoted => "promoted",
        /// A gate override waits for a second person.
        PendingApproval => "pending_approval",
    }
}

/// Outcome of `promoteProfileVersion`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PromotionOutcome {
    /// Outcome.
    pub status: PromotionStatus,
    /// Channel left.
    pub from: ReleaseChannel,
    /// Channel entered (or requested).
    pub to: ReleaseChannel,
    /// The version (after the promotion, or unchanged while pending).
    pub version: View<ProfileVersion>,
    /// Gate and signature problems found (empty when the gate passed and the signature is
    /// verified).
    pub blockers: Vec<String>,
    /// The override, when one was requested or used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate_override: Option<GateOverride>,
    /// The fidelity gate the registry recorded for the version promoted (`not_measured` when it
    /// records none: never reported as passed).
    pub gate: GateStatus,
}

/// Vuln packs of one bound profile.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackBinding {
    /// A profile version bound to the decoy.
    pub profile: ProfileRef,
    /// Packs to enable (every other pack of this binding is disabled).
    pub vuln_packs: Vec<String>,
}

/// Request to set a decoy's vuln packs.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetVulnPacks {
    /// Bindings to change; bindings not listed keep their packs.
    pub profiles: Vec<PackBinding>,
    /// Why (at most 1000 characters).
    #[serde(default)]
    pub reason: Option<String>,
}
