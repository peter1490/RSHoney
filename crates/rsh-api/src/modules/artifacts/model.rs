//! Artifact records and the ports of the artifacts module.
//!
//! Shapes mirror `rsh-malware` (`Hashes`, `Provenance`, `AnalysisReport`, `DetonationReport`,
//! `ExportRequest`, `CustodyRecord`) without depending on it: the integration crate adapts one
//! to the other. Everything here is metadata. Sample bytes live only behind [`SampleVault`]
//! and leave it only inside an encrypted archive written by an [`ArchiveBuilder`].

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::{DecoyId, SessionId, Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::ArchiveJobId;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::store::{MemoryRepository, Repository, StoreError, Versioned};

crate::macros::api_enum! {
    /// How a sample reached the platform (`rsh_malware::ArrivalChannel`).
    pub enum ArrivalKind {
        /// Uploaded through a protocol.
        Upload => "upload",
        /// Retrieved by the fetch proxy when the attacker tried to download it.
        FetchAttempt => "fetch_attempt",
        /// Passed inline in a command.
        CommandArgument => "command_argument",
        /// Attached to a message received by a mail decoy.
        MailAttachment => "mail_attachment",
        /// Produced by analysis of another sample.
        Derived => "derived",
        /// Anything else.
        Other => "other",
    }
}

crate::macros::api_enum! {
    /// Sandbox verdict (`rsh_malware::Verdict`).
    pub enum Verdict {
        /// Nothing harmful observed.
        Benign => "benign",
        /// Some suspicious behaviour.
        Suspicious => "suspicious",
        /// Harmful behaviour observed.
        Malicious => "malicious",
        /// The sandbox could not decide.
        Unknown => "unknown",
    }
}

crate::macros::api_enum! {
    /// State of a sandbox run (`rsh_malware::DetonationStatus`, plus "never submitted").
    pub enum DetonationState {
        /// Not submitted to a sandbox.
        NotSubmitted => "not_submitted",
        /// Accepted, not started.
        Queued => "queued",
        /// Running.
        Running => "running",
        /// Finished; the report is available.
        Completed => "completed",
        /// The run failed.
        Failed => "failed",
    }
}

crate::macros::api_enum! {
    /// Confidence of a rule or assignment (`rsh_malware::rules::Confidence`).
    pub enum Confidence {
        /// Weak heuristic.
        Low => "low",
        /// Usually right.
        Medium => "medium",
        /// Specific; rarely wrong.
        High => "high",
    }
}

crate::macros::api_enum! {
    /// Severity of an analysis finding (`rsh_malware::report::Severity`).
    pub enum FindingSeverity {
        /// Informational.
        Info => "info",
        /// Low.
        Low => "low",
        /// Medium.
        Medium => "medium",
        /// High.
        High => "high",
    }
}

crate::macros::api_enum! {
    /// How a family was assigned (`rsh_malware::family::FamilyMethod`).
    pub enum FamilyMethod {
        /// A signature rule naming the family matched.
        Signature => "signature",
        /// The structural digest equals a reference.
        StructuralDigest => "structural_digest",
        /// TLSH distance to a reference is within the threshold.
        SimilarityDigest => "similarity_digest",
        /// Structural similarity is above the threshold.
        StructuralSimilarity => "structural_similarity",
    }
}

/// One artifact, as listed. Never carries sample bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Artifact {
    /// SHA-256 (the identifier).
    pub sha256: Sha256Digest,
    /// SHA-1, lower-case hex.
    pub sha1: String,
    /// MD5, lower-case hex.
    pub md5: String,
    /// Size in bytes.
    pub size: u64,
    /// TLSH similarity digest, when TLSH can characterise the content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlsh: Option<String>,
    /// File type from identification (`elf`, `pe`, `script:sh`, `zip`…).
    pub file_type: String,
    /// Media type, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Names the attacker gave it (display only, lossy UTF-8, bounded).
    #[serde(default)]
    pub names: Vec<String>,
    /// Family, when assigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Confidence of the family assignment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_confidence: Option<Confidence>,
    /// Capability tags, sorted.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Sandbox state.
    pub detonation: DetonationState,
    /// Sandbox verdict, when a run completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// Sightings recorded.
    pub sightings: u64,
    /// Decoys it was seen on.
    #[serde(default)]
    pub decoys: Vec<DecoyId>,
    /// Sources that brought it.
    #[serde(default)]
    pub source_ips: Vec<IpAddr>,
    /// How it arrived.
    #[serde(default)]
    pub channels: Vec<ArrivalKind>,
    /// Analyst tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// The platform holds the bytes (an archive can be built).
    pub sample_held: bool,
}

/// One observation of an artifact (`rsh_malware::Provenance`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactSighting {
    /// When it was observed.
    pub observed_at: Timestamp,
    /// How it arrived.
    pub channel: ArrivalKind,
    /// Protocol, URL, command excerpt, message identifier or derivation, by channel
    /// (attacker-controlled text; display only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_detail: Option<String>,
    /// Session it was captured in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Decoy it was captured on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<DecoyId>,
    /// Source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Name the attacker gave it (lossy UTF-8; display only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
    /// Parent artifact, for derived ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_sha256: Option<Sha256Digest>,
}

/// One layer of the unpacking tree (`rsh_malware::LayerReport`, without content).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AnalysisLayer {
    /// Layer number; the root is 0.
    pub id: u32,
    /// Parent layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<u32>,
    /// Depth.
    pub depth: u32,
    /// How it was obtained (`root`, `zip entry`, `base64`…).
    pub origin: String,
    /// SHA-256 of the layer content.
    pub sha256: Sha256Digest,
    /// Size in bytes.
    pub size: u64,
    /// File type.
    pub file_type: String,
    /// Output was cut by a limit.
    pub truncated: bool,
}

/// An indicator extracted from the sample (`rsh_malware::extract::Indicator`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactIndicator {
    /// Kind (`ipv4`, `domain`, `url`, `hash`…).
    pub kind: String,
    /// Normalised value (URLs without user information).
    pub value: String,
    /// Sub-type (hash algorithm, wallet network).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualifier: Option<String>,
    /// Occurrences.
    pub count: u32,
}

/// A credential found in the sample (`rsh_malware::ExtractedCredential`) without its secret:
/// the secret stays protected in the analysis store.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactCredential {
    /// Rule that found it.
    pub rule: String,
    /// What it is for (`webshell_access`, `ssh`, `database`…).
    pub context: String,
    /// User name paired with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// `password`, `hash:md5`, `token`…
    pub secret_kind: String,
    /// Layer.
    pub layer: u32,
}

/// A persistence action (`rsh_malware::extract::PersistenceAction`, without its excerpt).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactPersistence {
    /// Kind (`cron`, `systemd`, `registry_run`…).
    pub kind: String,
    /// Rule that matched.
    pub rule: String,
    /// File, unit or key affected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Layer.
    pub layer: u32,
}

/// A fetch-and-run chain (`rsh_malware::extract::NextStage`). The URL is never fetched here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactNextStage {
    /// Address (user information removed).
    pub url: String,
    /// Tool or API used.
    pub fetcher: String,
    /// Where the content is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_to: Option<String>,
    /// Made executable afterwards.
    pub made_executable: bool,
    /// Run afterwards.
    pub executed: bool,
    /// Layer.
    pub layer: u32,
}

/// A capability tag with its rule (`rsh_malware::rules::CapabilityHit`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactCapability {
    /// Tag.
    pub tag: String,
    /// Rule that assigned it.
    pub rule: String,
    /// Layer.
    pub layer: u32,
    /// Confidence of the rule.
    pub confidence: Confidence,
}

/// A signature match (`rsh_malware::signature::SignatureMatch`, without offsets).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactSignature {
    /// Engine.
    pub engine: String,
    /// Rule.
    pub rule: String,
    /// Family the rule names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Rule tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Layer.
    pub layer: u32,
}

/// A family assignment (`rsh_malware::family::FamilyAssignment`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactFamily {
    /// Family.
    pub family: String,
    /// Method.
    pub method: FamilyMethod,
    /// Confidence.
    pub confidence: Confidence,
    /// Layer whose content matched.
    pub layer: u32,
    /// Distance or similarity score, for the similarity methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Evidence.
    pub reason: String,
}

/// A structural finding (`rsh_malware::report::Finding`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactFinding {
    /// Layer.
    pub layer: u32,
    /// Severity.
    pub severity: FindingSeverity,
    /// Machine code.
    pub code: String,
    /// Detail (never sample content).
    pub message: String,
}

/// Static analysis of an artifact (`rsh_malware::AnalysisReport`, content-free).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArtifactAnalysis {
    /// Analyser name and version.
    pub analyser: String,
    /// Rules version.
    pub rules_version: String,
    /// Layers, root first.
    #[serde(default)]
    pub layers: Vec<AnalysisLayer>,
    /// Indicators.
    #[serde(default)]
    pub indicators: Vec<ArtifactIndicator>,
    /// Credentials found (without secrets).
    #[serde(default)]
    pub credentials: Vec<ArtifactCredential>,
    /// Persistence actions.
    #[serde(default)]
    pub persistence: Vec<ArtifactPersistence>,
    /// Fetch-and-run chains.
    #[serde(default)]
    pub next_stages: Vec<ArtifactNextStage>,
    /// Capabilities.
    #[serde(default)]
    pub capabilities: Vec<ArtifactCapability>,
    /// Signature matches.
    #[serde(default)]
    pub signatures: Vec<ArtifactSignature>,
    /// Family assignment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<ArtifactFamily>,
    /// Findings.
    #[serde(default)]
    pub findings: Vec<ArtifactFinding>,
    /// Limits reached during analysis.
    #[serde(default)]
    pub limits_hit: Vec<String>,
}

/// A connection the sample attempted in the sandbox (`rsh_malware::NetworkAttempt`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SandboxContact {
    /// Protocol.
    pub protocol: String,
    /// Destination host or address.
    pub destination: String,
    /// Destination port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// URL, for HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The sandbox blocked or simulated it.
    pub blocked: bool,
}

/// What a sandbox observed (`rsh_malware::DetonationReport`, summarised).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SandboxResult {
    /// State of the run.
    pub state: DetonationState,
    /// Sandbox name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// Verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// Score, 0 to 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
    /// Behaviour signatures that fired.
    #[serde(default)]
    pub signatures: Vec<String>,
    /// Connections attempted.
    #[serde(default)]
    pub network: Vec<SandboxContact>,
    /// Processes started.
    pub processes: u32,
    /// Files touched.
    pub files: u32,
    /// Run duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Why the run failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

/// An artifact with its analysis, as the catalog stores it. The list row is the flattened
/// [`Artifact`], so list fields point into both.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredArtifact {
    /// The listed part.
    #[serde(flatten)]
    pub artifact: Artifact,
    /// Static analysis.
    #[serde(default)]
    pub analysis: Option<ArtifactAnalysis>,
    /// Sandbox result.
    #[serde(default)]
    pub sandbox: Option<SandboxResult>,
    /// Most recent sightings (the producer bounds them).
    #[serde(default)]
    pub recent_sightings: Vec<ArtifactSighting>,
}

/// List fields of artifacts.
pub fn artifact_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/sha256")
            .keyword("sha256", "/sha256", "SHA-256.")
            .keyword("sha1", "/sha1", "SHA-1.")
            .keyword("md5", "/md5", "MD5.")
            .number("size", "/size", "Size in bytes.")
            .sortable()
            .keyword("file_type", "/file_type", "File type.")
            .sortable()
            .keyword("mime", "/mime", "Media type.")
            .text("name", "/names", "Name the attacker gave it.")
            .keyword("family", "/family", "Family.")
            .sortable()
            .enumeration(
                "family_confidence",
                "/family_confidence",
                "Confidence of the family.",
                crate::enum_values!(Confidence),
            )
            .keyword("capability", "/capabilities", "Capability tag.")
            .enumeration(
                "detonation",
                "/detonation",
                "Sandbox state.",
                crate::enum_values!(DetonationState),
            )
            .enumeration(
                "verdict",
                "/verdict",
                "Sandbox verdict.",
                crate::enum_values!(Verdict),
            )
            .sortable()
            .date("first_seen", "/first_seen", "First sighting.")
            .sortable()
            .date("last_seen", "/last_seen", "Last sighting.")
            .sortable()
            .time()
            .number("sightings", "/sightings", "Sightings.")
            .sortable()
            .keyword("decoy", "/decoys", "Decoy.")
            .ip("source.ip", "/source_ips", "Source that brought it.")
            .enumeration(
                "channel",
                "/channels",
                "How it arrived.",
                crate::enum_values!(ArrivalKind),
            )
            .keyword("tag", "/tags", "Tag.")
            .boolean(
                "sample_held",
                "/sample_held",
                "The platform holds the bytes.",
            )
            .free_text("/names")
            .free_text("/family")
            .free_text("/file_type")
            .free_text("/capabilities")
            .build()
    });
    &SET
}

/// Why an artifact port failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ArtifactPortError {
    /// The backing service cannot be reached.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// A configured limit was reached.
    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),
}

// --- Catalog ------------------------------------------------------------------------------

/// Read side of artifacts (production: `rsh-malware` sample records and analysis reports,
/// assembled by the analysis pipeline).
pub trait ArtifactCatalog: Send + Sync + 'static {
    /// Artifacts matching `query` (fields of [`artifact_fields`]).
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Artifact>, StoreError>>;
    /// One artifact with its analysis and its revision (changes when the analysis does).
    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Versioned<StoredArtifact>>, StoreError>>;
}

/// In-memory [`ArtifactCatalog`], bounded.
pub struct MemoryArtifactCatalog {
    repo: MemoryRepository<StoredArtifact>,
}

impl Default for MemoryArtifactCatalog {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl MemoryArtifactCatalog {
    /// A catalog of at most `capacity` artifacts.
    pub fn new(capacity: usize) -> Self {
        Self {
            repo: MemoryRepository::new(capacity),
        }
    }

    /// Inserts or replaces an artifact; replacing bumps its revision.
    pub async fn upsert(&self, a: StoredArtifact) -> Result<Versioned<StoredArtifact>, StoreError> {
        let id = a.artifact.sha256.to_hex();
        match self.repo.get(&id).await? {
            Some(cur) => self.repo.update(&id, cur.revision, a).await,
            None => self.repo.insert(&id, a).await,
        }
    }
}

impl ArtifactCatalog for MemoryArtifactCatalog {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Artifact>, StoreError>> {
        Box::pin(async move {
            let page = self.repo.list(query).await?;
            Ok(PageOut {
                items: page
                    .items
                    .into_iter()
                    .map(|(_, v)| v.value.artifact)
                    .collect(),
                next: page.next,
                total: page.total,
            })
        })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Versioned<StoredArtifact>>, StoreError>> {
        Box::pin(async move { self.repo.get(&sha256.to_hex()).await })
    }
}

// --- Sample vault -------------------------------------------------------------------------

/// Where sample bytes are kept (production: `rsh_malware::store::SampleStore`, encrypted at
/// rest). Deliberately separate from the shared `ObjectStore`, which `downloadObject` serves
/// raw: a sample must never be reachable there.
pub trait SampleVault: Send + Sync + 'static {
    /// Whether the vault holds `sha256`.
    fn contains<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<bool, ArtifactPortError>>;
    /// The bytes of `sha256`, for an archive builder only.
    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, ArtifactPortError>>;
}

/// In-memory [`SampleVault`], bounded in total bytes.
pub struct MemorySampleVault {
    max_total: u64,
    inner: Mutex<(u64, BTreeMap<Sha256Digest, Bytes>)>,
}

impl Default for MemorySampleVault {
    fn default() -> Self {
        Self::new(256 * 1024 * 1024)
    }
}

impl MemorySampleVault {
    /// A vault holding at most `max_total_bytes`.
    pub fn new(max_total_bytes: u64) -> Self {
        Self {
            max_total: max_total_bytes,
            inner: Mutex::new((0, BTreeMap::new())),
        }
    }

    /// Stores `bytes` under their SHA-256 and returns it.
    pub fn put(&self, bytes: Bytes) -> Result<Sha256Digest, ArtifactPortError> {
        let sha = Sha256Digest::of(&bytes);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut g = self.inner.lock();
        if g.1.contains_key(&sha) {
            return Ok(sha);
        }
        let total = g.0.checked_add(size).filter(|t| *t <= self.max_total);
        let Some(total) = total else {
            return Err(ArtifactPortError::LimitExceeded("sample vault size"));
        };
        g.0 = total;
        g.1.insert(sha, bytes);
        Ok(sha)
    }
}

impl SampleVault for MemorySampleVault {
    fn contains<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<bool, ArtifactPortError>> {
        Box::pin(async move { Ok(self.inner.lock().1.contains_key(sha256)) })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, ArtifactPortError>> {
        Box::pin(async move { Ok(self.inner.lock().1.get(sha256).cloned()) })
    }
}

// --- Archive builder ----------------------------------------------------------------------

crate::macros::api_enum! {
    /// Archive encryption (`rsh_malware::export::ArchiveEncryption`).
    pub enum ArchiveEncryption {
        /// WinZip AES-256 (AE-2).
        Aes256 => "aes256",
        /// Legacy PKWARE ZipCrypto: weak, but readable by every `unzip`.
        ZipCrypto => "zip_crypto",
    }
}

/// The archive password convention for exchanging malware between analysts.
pub const CONVENTIONAL_PASSWORD: &str = "infected";

/// What to put in an archive (`rsh_malware::export::ExportRequest`).
#[derive(Clone, Serialize)]
pub struct ArchiveSpec {
    /// Archive identifier (custody record `export_id`).
    pub archive_id: ArchiveJobId,
    /// Authenticated requester.
    pub requested_by: String,
    /// Why the samples leave the vault.
    pub reason: String,
    /// Case reference.
    pub case_id: Option<String>,
    /// Samples to include.
    pub samples: Vec<Sha256Digest>,
    /// Encryption.
    pub encryption: ArchiveEncryption,
    /// Password; never logged, never serialised.
    #[serde(skip)]
    pub password: String,
    /// When the request was accepted.
    pub requested_at: Timestamp,
}

impl std::fmt::Debug for ArchiveSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveSpec")
            .field("archive_id", &self.archive_id)
            .field("requested_by", &self.requested_by)
            .field("samples", &self.samples)
            .field("encryption", &self.encryption)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// One sample in an archive (`rsh_malware::export::ExportedEntry`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ArchiveEntry {
    /// Sample.
    pub sha256: Sha256Digest,
    /// Size in bytes.
    pub size: u64,
    /// Name inside the archive (derived from the digest, never from attacker names).
    pub archive_name: String,
}

/// A written archive.
#[derive(Clone)]
pub struct BuiltArchive {
    /// The encrypted archive.
    pub bytes: Bytes,
    /// Samples it holds.
    pub entries: Vec<ArchiveEntry>,
    /// Encryption used.
    pub encryption: ArchiveEncryption,
}

/// Why an archive could not be built.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveError {
    /// The builder does not write this encryption.
    #[error("encryption not supported by this builder")]
    UnsupportedEncryption,
    /// A sample is not in the vault.
    #[error("sample not held")]
    SampleMissing(Sha256Digest),
    /// The request is invalid (password, sizes).
    #[error("invalid archive request: {0}")]
    Invalid(String),
    /// The vault or the builder failed.
    #[error("unavailable: {0}")]
    Unavailable(String),
}

/// Writes encrypted archives of samples (production: `rsh_malware::export::export_archive`,
/// AES-256 with a `custody.json` entry).
pub trait ArchiveBuilder: Send + Sync + 'static {
    /// Encryption used when the request names none.
    fn default_encryption(&self) -> ArchiveEncryption;
    /// Whether this builder writes `encryption`.
    fn supports(&self, encryption: ArchiveEncryption) -> bool;
    /// Reads the samples of `spec` from `vault` and writes the archive.
    fn build<'a>(
        &'a self,
        vault: &'a dyn SampleVault,
        spec: &'a ArchiveSpec,
    ) -> BoxFuture<'a, Result<BuiltArchive, ArchiveError>>;
}

/// Development [`ArchiveBuilder`]: stored ZIP entries under ZipCrypto (see [`super::zip`]),
/// one `<sha256>.bin` per sample and a `custody.json`. Refuses AES-256, which only the
/// production builder writes.
pub struct DevArchiveBuilder {
    env: Arc<dyn Env>,
    max_bytes: u64,
}

impl DevArchiveBuilder {
    /// A builder that refuses archives over `max_bytes` of samples.
    pub fn new(env: Arc<dyn Env>, max_bytes: u64) -> Self {
        Self { env, max_bytes }
    }
}

impl ArchiveBuilder for DevArchiveBuilder {
    fn default_encryption(&self) -> ArchiveEncryption {
        ArchiveEncryption::ZipCrypto
    }

    fn supports(&self, encryption: ArchiveEncryption) -> bool {
        encryption == ArchiveEncryption::ZipCrypto
    }

    fn build<'a>(
        &'a self,
        vault: &'a dyn SampleVault,
        spec: &'a ArchiveSpec,
    ) -> BoxFuture<'a, Result<BuiltArchive, ArchiveError>> {
        Box::pin(async move {
            if spec.encryption != ArchiveEncryption::ZipCrypto {
                return Err(ArchiveError::UnsupportedEncryption);
            }
            let mut samples = Vec::with_capacity(spec.samples.len());
            let mut total = 0u64;
            for sha in &spec.samples {
                let bytes = vault
                    .get(sha)
                    .await
                    .map_err(|e| ArchiveError::Unavailable(e.to_string()))?
                    .ok_or(ArchiveError::SampleMissing(*sha))?;
                total = total
                    .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                    .filter(|t| *t <= self.max_bytes)
                    .ok_or_else(|| {
                        ArchiveError::Invalid("samples exceed the archive size limit".into())
                    })?;
                samples.push((*sha, bytes));
            }
            let entries: Vec<ArchiveEntry> = samples
                .iter()
                .map(|(sha, b)| ArchiveEntry {
                    sha256: *sha,
                    size: u64::try_from(b.len()).unwrap_or(u64::MAX),
                    archive_name: format!("{}.bin", sha.to_hex()),
                })
                .collect();
            let custody = serde_json::to_vec_pretty(&serde_json::json!({
                "export_id": spec.archive_id,
                "requested_by": spec.requested_by,
                "reason": spec.reason,
                "case_id": spec.case_id,
                "requested_at": spec.requested_at,
                "encryption": spec.encryption.as_str(),
                "entries": entries,
            }))
            .map_err(|e| ArchiveError::Unavailable(e.to_string()))?;
            let mut files: Vec<(String, &[u8])> = entries
                .iter()
                .zip(&samples)
                .map(|(e, (_, b))| (e.archive_name.clone(), b.as_ref()))
                .collect();
            files.push(("custody.json".to_owned(), &custody));
            let zip = super::zip::write_encrypted(&files, &spec.password, self.env.as_ref())
                .map_err(|e| ArchiveError::Invalid(e.to_string()))?;
            Ok(BuiltArchive {
                bytes: Bytes::from(zip),
                entries,
                encryption: spec.encryption,
            })
        })
    }
}

// --- Sharing ------------------------------------------------------------------------------

crate::macros::api_enum! {
    /// Traffic Light Protocol 2.0 marking.
    pub enum Tlp {
        /// TLP:CLEAR.
        Clear => "clear",
        /// TLP:GREEN.
        Green => "green",
        /// TLP:AMBER.
        Amber => "amber",
        /// TLP:AMBER+STRICT.
        AmberStrict => "amber_strict",
        /// TLP:RED.
        Red => "red",
    }
}

/// An established sharing partner (docs/07 §6: sharing only with established security
/// partners). The list is configuration, approved outside the API; it is empty by default.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShareDestination {
    /// Identifier used in `shareArtifact`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Kind (`misp`, `opencti`, `taxii`…), for the sink.
    pub kind: String,
    /// Who approved the partnership.
    pub approved_by: String,
    /// When.
    pub approved_at: Timestamp,
    /// Agreement or ticket reference.
    pub reference: String,
    /// Samples (as encrypted archives) may be sent, not only metadata.
    #[serde(default)]
    pub allows_samples: bool,
    /// Most restrictive marking the partner may receive.
    pub max_tlp: Tlp,
}

/// Sharing configuration: the established partners.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShareSettings {
    /// Established partners.
    #[serde(default)]
    pub destinations: Vec<ShareDestination>,
}

/// What goes to the CTI platform: metadata, and the encrypted archive when samples are
/// shared.
#[derive(Clone, Debug, Serialize)]
pub struct CtiBundle {
    /// Share identifier.
    pub share_id: String,
    /// Destination.
    pub destination: ShareDestination,
    /// Marking.
    pub tlp: Tlp,
    /// The artifact (metadata only).
    pub artifact: Artifact,
    /// Indicators from the analysis.
    pub indicators: Vec<ArtifactIndicator>,
    /// Who shares.
    pub shared_by: String,
    /// When.
    pub shared_at: Timestamp,
    /// SHA-256 of the attached encrypted archive.
    pub archive_sha256: Option<Sha256Digest>,
    /// Encryption of the attached archive.
    pub archive_encryption: Option<ArchiveEncryption>,
    /// The encrypted archive (never raw sample bytes).
    #[serde(skip)]
    pub archive: Option<Bytes>,
}

/// Why the sink did not send.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CtiError {
    /// Sharing is not configured: nothing was sent.
    #[error("no CTI platform is configured")]
    Disabled,
    /// The platform refused the bundle.
    #[error("refused by the CTI platform: {0}")]
    Refused(String),
    /// The platform cannot be reached.
    #[error("CTI platform unavailable: {0}")]
    Unavailable(String),
}

/// Sends bundles outside the organisation (production: the CTI connector of the integration
/// layer, MISP or OpenCTI). Returns the remote reference.
pub trait CtiSink: Send + Sync + 'static {
    /// Sends `bundle`.
    fn send<'a>(&'a self, bundle: &'a CtiBundle) -> BoxFuture<'a, Result<String, CtiError>>;
    /// Whether a CTI platform is configured behind it (default true).
    fn configured(&self) -> bool {
        true
    }
}

/// The default sink: refuses, sends nothing.
#[derive(Debug, Default)]
pub struct DisabledCtiSink;

impl CtiSink for DisabledCtiSink {
    fn send<'a>(&'a self, _bundle: &'a CtiBundle) -> BoxFuture<'a, Result<String, CtiError>> {
        Box::pin(async { Err(CtiError::Disabled) })
    }
    fn configured(&self) -> bool {
        false
    }
}

/// A sink that records bundles in memory (tests). Sends nothing anywhere.
#[derive(Default)]
pub struct MemoryCtiSink {
    sent: Mutex<Vec<CtiBundle>>,
}

impl MemoryCtiSink {
    /// Bundles received.
    pub fn sent(&self) -> Vec<CtiBundle> {
        self.sent.lock().clone()
    }
}

impl CtiSink for MemoryCtiSink {
    fn send<'a>(&'a self, bundle: &'a CtiBundle) -> BoxFuture<'a, Result<String, CtiError>> {
        Box::pin(async move {
            let mut g = self.sent.lock();
            if g.len() >= 10_000 {
                return Err(CtiError::Unavailable("memory sink full".into()));
            }
            g.push(bundle.clone());
            Ok(format!("memory:{}", g.len()))
        })
    }
}
