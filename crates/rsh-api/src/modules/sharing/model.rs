//! Shapes of the sharing module: feeds, their entries, the allow-list and disclosure packages.
//! Inputs reject unknown fields; stored shapes are what filters address.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use rsh_core::{SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::modules::artifacts::model::Tlp;
use crate::ids::{AllowEntryId, DisclosureId, FeedId, NoveltyCandidateId};
use crate::list::FieldSet;
use crate::macros::api_enum;

api_enum! {
    /// What a feed is for.
    pub enum FeedPurpose {
        /// Consumed by firewalls and proxies to block traffic. The strictest rules apply.
        Blocking => "blocking",
        /// Consumed by EDR and CTI platforms as indicators.
        IndicatorSet => "indicator_set",
    }
}

api_enum! {
    /// Output format of a feed (rendered by the publication engine).
    pub enum FeedFormat {
        /// Plain list, one value per line (firewall external feeds).
        Plain => "plain",
        /// CSV.
        Csv => "csv",
        /// JSON lines.
        Jsonl => "jsonl",
        /// STIX 2.1 bundle, served over TAXII.
        Stix => "stix",
        /// MISP event.
        Misp => "misp",
    }
}

api_enum! {
    /// Who a feed or a package is for.
    pub enum Audience {
        /// Consumers inside the organisation.
        Internal => "internal",
        /// A recipient outside the organisation (needs a second approver).
        External => "external",
    }
}

api_enum! {
    /// Kind of an indicator.
    pub enum IndicatorKind {
        /// A single IPv4 or IPv6 address.
        Address => "address",
        /// A CIDR network.
        Network => "network",
        /// A URL.
        Url => "url",
        /// A domain name.
        Domain => "domain",
        /// A file digest.
        FileHash => "file_hash",
        /// A client fingerprint (JA3, JA4, HASSH…).
        ClientFingerprint => "client_fingerprint",
    }
}

api_enum! {
    /// Digest algorithm of a file hash.
    pub enum HashAlgorithm {
        /// MD5 (32 hex digits).
        Md5 => "md5",
        /// SHA-1 (40 hex digits).
        Sha1 => "sha1",
        /// SHA-256 (64 hex digits).
        Sha256 => "sha256",
        /// SHA-512 (128 hex digits).
        Sha512 => "sha512",
    }
}

impl HashAlgorithm {
    /// Number of hexadecimal digits of a digest.
    pub fn hex_len(self) -> usize {
        match self {
            HashAlgorithm::Md5 => 32,
            HashAlgorithm::Sha1 => 40,
            HashAlgorithm::Sha256 => 64,
            HashAlgorithm::Sha512 => 128,
        }
    }
}

api_enum! {
    /// The furthest exploit stage a session reached (docs/06 §4.3).
    pub enum ExploitStage {
        /// Checked whether the target is vulnerable. A probe, not an exploit.
        Check => "check",
        /// Sent the triggering request.
        Trigger => "trigger",
        /// Delivered a payload.
        PayloadDelivery => "payload_delivery",
        /// Achieved execution.
        Execution => "execution",
        /// Worked interactively.
        Interactive => "interactive",
    }
}

api_enum! {
    /// Source classes (docs/06 §4.4).
    pub enum FeedSourceClass {
        /// Not classified.
        Unknown => "unknown",
        /// A known research scanner. Never on a blocking feed.
        ResearchScanner => "research_scanner",
        /// The organisation's own tooling. Never published.
        OwnTooling => "own_tooling",
        /// High volume, one behaviour, many targets.
        CommodityBot => "commodity_bot",
        /// One exploit, many targets, automatic follow-up.
        ExploitSprayer => "exploit_sprayer",
        /// Irregular timing, adaptation, interactive commands.
        HandsOnOperator => "hands_on_operator",
        /// Only touches branded decoys, uses organisation-specific names.
        Targeted => "targeted",
    }
}

api_enum! {
    /// Publication state of a feed.
    pub enum PublicationState {
        /// Published to its consumers.
        Active => "active",
        /// An external feed waiting for a second person; nothing leaves the organisation.
        PendingApproval => "pending_approval",
        /// The second person refused external publication.
        Rejected => "rejected",
        /// The request was not decided in time.
        Expired => "expired",
    }
}

api_enum! {
    /// A second person's decision.
    pub enum TwoPersonVerdict {
        /// Approve.
        Approve => "approve",
        /// Reject.
        Reject => "reject",
    }
}

/// A two-person request carried by a feed or a disclosure (the requester cannot decide it).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TwoPerson {
    /// Requester.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
    /// Why it is requested.
    pub reason: String,
    /// The decision must come before this time.
    pub expires_at: Timestamp,
    /// The decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<TwoPersonVerdict>,
    /// Second person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Decision time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<Timestamp>,
    /// Decision comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// The platform approval the request is decided through (listed in `/api/v1/approvals`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<crate::ids::ApprovalId>,
}

/// A decision on a two-person request.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TwoPersonDecision {
    /// Approve or reject.
    pub verdict: TwoPersonVerdict,
    /// Comment (at most 1000 characters).
    #[serde(default)]
    pub comment: Option<String>,
}

/// A new feed.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewFeed {
    /// Name (1–200 characters).
    pub name: String,
    /// Description (at most 2000 characters).
    #[serde(default)]
    pub description: Option<String>,
    /// Blocking feed or indicator set.
    pub purpose: FeedPurpose,
    /// Indicator kinds the feed carries (at least one).
    pub kinds: BTreeSet<IndicatorKind>,
    /// Output format.
    pub format: FeedFormat,
    /// Internal consumers, or an external recipient (two-person approval).
    #[serde(default = "internal")]
    pub audience: Audience,
    /// External recipient (organisation name); required for an external feed.
    #[serde(default)]
    pub recipient: Option<String>,
    /// Lowest confidence published (0–100).
    #[serde(default)]
    pub min_confidence: u8,
    /// Longest lifetime of an entry, in seconds (1 hour to 90 days; default 7 days).
    #[serde(default = "default_ttl")]
    pub max_ttl_secs: u64,
    /// Most entries in the feed (1–1 000 000; default 100 000).
    #[serde(default = "default_max_entries")]
    pub max_entries: u32,
    /// Why the feed is published outside the organisation (required for an external feed).
    #[serde(default)]
    pub reason: Option<String>,
    /// TLP 2.0 marking of what the feed carries (optional; shown on the feed and its entries).
    #[serde(default)]
    pub tlp: Option<Tlp>,
}

/// Changes to a feed; absent members are kept. Purpose, audience and recipient do not change:
/// that takes a new feed (and, for an external one, a second person). On an external feed only
/// the name and the description change, so that nothing more leaves than was approved.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FeedPatch {
    /// Name (1–200 characters).
    #[serde(default)]
    pub name: Option<String>,
    /// Description (at most 2000 characters; empty removes it).
    #[serde(default)]
    pub description: Option<String>,
    /// Indicator kinds the feed carries (at least one). Entries of a removed kind stay stored
    /// and are no longer served.
    #[serde(default)]
    pub kinds: Option<BTreeSet<IndicatorKind>>,
    /// Output format.
    #[serde(default)]
    pub format: Option<FeedFormat>,
    /// Lowest confidence published and served (0–100).
    #[serde(default)]
    pub min_confidence: Option<u8>,
    /// Longest lifetime of entries published from now on, seconds (1 hour to 90 days).
    #[serde(default)]
    pub max_ttl_secs: Option<u64>,
    /// Most entries (1–1 000 000). Entries already held stay.
    #[serde(default)]
    pub max_entries: Option<u32>,
    /// TLP 2.0 marking.
    #[serde(default)]
    pub tlp: Option<Tlp>,
}

/// Changes to one published entry; absent members are kept.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntryPatch {
    /// New expiry: in the future, and within the feed's maximum lifetime.
    #[serde(default)]
    pub expires: Option<Timestamp>,
    /// Confidence, 0–100.
    #[serde(default)]
    pub confidence: Option<u8>,
    /// Context tags (replaces them).
    #[serde(default)]
    pub tags: Option<BTreeSet<String>>,
}

/// Entries to take out of a feed.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WithdrawEntries {
    /// Canonical keys (`address:203.0.113.7`), 1–1000.
    pub keys: Vec<String>,
    /// Why they are withdrawn (1–1000 characters).
    pub reason: String,
}

fn internal() -> Audience {
    Audience::Internal
}
fn default_ttl() -> u64 {
    7 * 86_400
}
fn default_max_entries() -> u32 {
    100_000
}

api_enum! {
    /// Who writes a feed.
    #[derive(Default)]
    pub enum FeedOrigin {
        /// Created through the API; entries are added through the API.
        #[default]
        Api => "api",
        /// Written by the pipeline (the workers' publish stage): read-only through the API, its
        /// entries are the indicators the pipeline published to it.
        Pipeline => "pipeline",
    }
}

/// A feed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Feed {
    /// Identifier.
    pub id: FeedId,
    /// Name.
    pub name: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Purpose.
    pub purpose: FeedPurpose,
    /// Kinds carried.
    pub kinds: BTreeSet<IndicatorKind>,
    /// Output format.
    pub format: FeedFormat,
    /// Audience.
    pub audience: Audience,
    /// External recipient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    /// Lowest confidence published.
    pub min_confidence: u8,
    /// Longest lifetime of an entry, seconds.
    pub max_ttl_secs: u64,
    /// Most entries.
    pub max_entries: u32,
    /// Publication state (stored; see `effective_publication` in views).
    pub publication: PublicationState,
    /// Two-person request of an external feed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<TwoPerson>,
    /// Creator.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// TLP 2.0 marking, when the creator set one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlp: Option<Tlp>,
    /// Who writes the feed (`pipeline` feeds are read-only here).
    #[serde(default)]
    pub origin: FeedOrigin,
}

impl Feed {
    /// The publication state at `now` (an undecided request past its expiry is expired).
    pub fn effective_publication(&self, now: Timestamp) -> PublicationState {
        match (&self.publication, &self.approval) {
            (PublicationState::PendingApproval, Some(a)) if now >= a.expires_at => {
                PublicationState::Expired
            }
            (s, _) => *s,
        }
    }
}

/// An indicator value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Indicator {
    /// Kind.
    pub kind: IndicatorKind,
    /// Value as observed (canonicalised on publication).
    pub value: String,
    /// Digest algorithm (file hashes only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<HashAlgorithm>,
    /// Fingerprint method, lower case (`ja3`, `ja4`, `hassh`…; client fingerprints only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

/// One session that justifies an indicator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    /// Session identifier.
    pub session_id: String,
    /// When the session was observed.
    pub observed_at: Timestamp,
    /// The furthest exploit stage reached in that session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<ExploitStage>,
    /// Whether a honey credential was used in that session.
    #[serde(default)]
    pub honey_credential: bool,
    /// Vulnerability identifiers attributed in that session.
    #[serde(default)]
    pub vulns: Vec<String>,
}

/// An indicator proposed for publication (mirrors `rsh_publish::IndicatorCandidate`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// The value.
    pub indicator: Indicator,
    /// Confidence, 0–100.
    pub confidence: u8,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// Expiry; mandatory for publication.
    #[serde(default)]
    pub expires: Option<Timestamp>,
    /// Who produced it.
    pub source_class: FeedSourceClass,
    /// Context tags (`[A-Za-z0-9_.:/=-]`, at most 64 bytes each).
    #[serde(default)]
    pub tags: BTreeSet<String>,
    /// The sessions that justify it; mandatory.
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
}

/// Most candidates in one request.
pub const MAX_CANDIDATES: usize = 1000;

/// Entries to publish.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddFeedEntries {
    /// Candidates (1–1000). Each is accepted or refused with its reason.
    pub entries: Vec<Candidate>,
}

/// One published entry (mirrors `rsh_publish::FeedEntry`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishedEntry {
    /// Feed.
    pub feed_id: FeedId,
    /// Canonical key (`address:203.0.113.7`).
    pub key: String,
    /// Kind.
    pub kind: IndicatorKind,
    /// Canonical value.
    pub value: String,
    /// Digest algorithm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<HashAlgorithm>,
    /// Fingerprint method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Confidence (highest of the merged candidates).
    pub confidence: u8,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// Expiry, never later than publication time plus the feed's maximum lifetime.
    pub expires: Timestamp,
    /// Source class (latest).
    pub source_class: FeedSourceClass,
    /// Furthest exploit stage in the evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stage: Option<ExploitStage>,
    /// Whether any session used a honey credential.
    pub honey_credential: bool,
    /// Context tags.
    pub tags: BTreeSet<String>,
    /// Vulnerability identifiers.
    pub vulns: BTreeSet<String>,
    /// Session references (the justification; at most the configured number).
    pub sessions: Vec<String>,
    /// Distinct sessions seen.
    pub session_count: u64,
    /// First publication.
    pub published_at: Timestamp,
    /// Who published it first.
    pub published_by: String,
    /// Last merge.
    pub updated_at: Timestamp,
    /// TLP 2.0 marking, the feed's at publication (read-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlp: Option<Tlp>,
}

/// One accepted candidate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AcceptedEntry {
    /// Index in the request.
    pub index: usize,
    /// Canonical key.
    pub key: String,
    /// Whether it merged into an entry already in the feed (or earlier in the request).
    pub merged: bool,
}

/// One refused candidate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RejectedEntry {
    /// Index in the request.
    pub index: usize,
    /// Canonical key, when the value could be canonicalised (raw input is never echoed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Reason code.
    pub reason: super::guard::RejectionCode,
    /// Explanation.
    pub detail: String,
}

/// A non-fatal adjustment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EntryWarning {
    /// Index in the request.
    pub index: usize,
    /// What was adjusted.
    pub detail: String,
}

/// The outcome of a publication request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SubmitReport {
    /// Feed.
    pub feed_id: FeedId,
    /// Accepted candidates.
    pub accepted: Vec<AcceptedEntry>,
    /// Refused candidates, each with its reason.
    pub rejected: Vec<RejectedEntry>,
    /// Adjustments (shortened expiries, dropped tags).
    pub warnings: Vec<EntryWarning>,
    /// Entries in the feed afterwards.
    pub entry_count: u64,
}

api_enum! {
    /// Why an address or a name is on the allow-list.
    pub enum AllowCategory {
        /// A known research scanner.
        ResearchScanner => "research_scanner",
        /// A content-delivery network.
        ContentDelivery => "content_delivery",
        /// A large shared egress point (cloud NAT, mobile carrier, corporate proxy).
        SharedEgress => "shared_egress",
        /// The organisation's own addresses and names.
        OwnOrganisation => "own_organisation",
        /// A partner's addresses and names.
        Partner => "partner",
        /// Anything else the operator declared.
        Operator => "operator",
    }
}

api_enum! {
    /// What an allow-list entry matches.
    pub enum AllowKind {
        /// Any address inside, and any network or URL host overlapping it.
        Network => "network",
        /// The domain, its subdomains, URLs on them, and its parents.
        Domain => "domain",
        /// One file digest.
        Hash => "hash",
        /// One client fingerprint.
        Fingerprint => "fingerprint",
    }
}

/// A new allow-list entry.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAllowEntry {
    /// Why it is allowed.
    pub category: AllowCategory,
    /// What it matches.
    pub kind: AllowKind,
    /// Network (or address), domain, digest or fingerprint.
    pub value: String,
    /// Digest algorithm (hashes only).
    #[serde(default)]
    pub algorithm: Option<HashAlgorithm>,
    /// Fingerprint method (fingerprints only).
    #[serde(default)]
    pub method: Option<String>,
    /// Note for the audit trail (at most 1000 characters).
    #[serde(default)]
    pub note: String,
}

/// An allow-list entry (mirrors `rsh_publish::policy::AllowEntry`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowEntry {
    /// Identifier.
    pub id: AllowEntryId,
    /// Category.
    pub category: AllowCategory,
    /// Matcher kind.
    pub kind: AllowKind,
    /// Canonical value.
    pub value: String,
    /// Digest algorithm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<HashAlgorithm>,
    /// Fingerprint method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Note.
    pub note: String,
    /// Creator.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last change, when the entry was changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
}

/// Changes to an allow-list entry; absent members are kept. The matcher kind of an entry does
/// not change.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowPatch {
    /// Why it is allowed.
    #[serde(default)]
    pub category: Option<AllowCategory>,
    /// What it matches.
    #[serde(default)]
    pub value: Option<String>,
    /// Digest algorithm (hashes only).
    #[serde(default)]
    pub algorithm: Option<HashAlgorithm>,
    /// Fingerprint method (fingerprints only).
    #[serde(default)]
    pub method: Option<String>,
    /// Note (at most 1000 characters).
    #[serde(default)]
    pub note: Option<String>,
}

api_enum! {
    /// Who receives a disclosure.
    pub enum RecipientKind {
        /// The product's vendor.
        Vendor => "vendor",
        /// A CERT or CSIRT.
        Cert => "cert",
        /// Another recipient.
        Other => "other",
    }
}

api_enum! {
    /// State of a disclosure.
    pub enum DisclosureState {
        /// Waiting for a second person; nothing leaves the organisation.
        PendingApproval => "pending_approval",
        /// Approved and handed to the disclosure channel.
        Approved => "approved",
        /// Refused by the second person.
        Rejected => "rejected",
        /// Not decided in time.
        Expired => "expired",
    }
}

api_enum! {
    /// What the disclosure channel did with an approved package.
    pub enum DeliveryState {
        /// Not handed over (pending, rejected or expired).
        NotSent => "not_sent",
        /// Kept inside the organisation: no channel is configured (the default). Someone
        /// sends the package by hand.
        Held => "held",
        /// Sent to the recipient.
        Sent => "sent",
        /// The channel failed.
        Failed => "failed",
    }
}

/// A disclosure request: the content of the package (mirrors `rsh_publish::DisclosureInput`).
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewDisclosure {
    /// Recipient (vendor or CERT name, 1–200 characters).
    pub recipient: String,
    /// Recipient kind.
    pub recipient_kind: RecipientKind,
    /// Title (1–300 characters).
    pub title: String,
    /// Summary (1–20 000 characters).
    pub summary: String,
    /// Product (1–200 characters).
    pub product: String,
    /// Builds where the lab reproduced the behaviour (at most 100).
    #[serde(default)]
    pub affected_builds: Vec<String>,
    /// Builds where it did not (at most 100).
    #[serde(default)]
    pub unaffected_builds: Vec<String>,
    /// Protocol of the request (`http`, `ssh`…; `[a-z0-9-]`, 1–32).
    pub protocol: String,
    /// The request as received, base64 (at most 256 KiB decoded). Packaged as scrubbed text.
    #[serde(default)]
    pub request_base64: Option<String>,
    /// Lab replay result (1–20 000 characters).
    pub lab_result: String,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Distinct sources seen sending it.
    #[serde(default)]
    pub sources: u32,
    /// Related public identifiers (at most 50).
    #[serde(default)]
    pub related: Vec<String>,
    /// Reporter contact (1–300 characters).
    pub contact: String,
    /// Sessions behind it (kept internal; never packaged).
    #[serde(default)]
    pub sessions: Vec<SessionId>,
    /// Novelty candidate behind it.
    #[serde(default)]
    pub novelty_candidate: Option<NoveltyCandidateId>,
    /// Why it should be disclosed (for the second person, 1–1000 characters).
    pub reason: String,
    /// Keep decoy addresses, sensor identities and internal host names in the package.
    /// Needs `deception.manage`.
    #[serde(default)]
    pub include_internals: bool,
    /// TLP 2.0 marking of the disclosure (optional).
    #[serde(default)]
    pub tlp: Option<Tlp>,
}

/// One file of a package manifest (mirrors `rsh_publish::package::ManifestFile`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    /// Path inside the archive.
    pub name: String,
    /// Media type.
    pub media_type: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256, hex.
    pub sha256: String,
    /// Whether the content was redacted before packaging.
    pub redacted: bool,
}

/// A package manifest (mirrors `rsh_publish::package::Manifest`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    /// Format identifier.
    pub format: String,
    /// Case or reference identifier.
    pub reference: String,
    /// Creation time.
    pub created: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Files, in archive order.
    pub files: Vec<ManifestFile>,
    /// SHA-256 of the manifest's canonical JSON (without this field).
    pub manifest_sha256: String,
}

/// A disclosure package.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Disclosure {
    /// Identifier (also the package reference).
    pub id: DisclosureId,
    /// Recipient.
    pub recipient: String,
    /// Recipient kind.
    pub recipient_kind: RecipientKind,
    /// Title as packaged (scrubbed unless internals were kept).
    pub title: String,
    /// Product as packaged.
    pub product: String,
    /// Protocol.
    pub protocol: String,
    /// Sessions behind it (internal).
    #[serde(default)]
    pub sessions: Vec<SessionId>,
    /// Novelty candidate behind it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub novelty_candidate: Option<NoveltyCandidateId>,
    /// Whether internals were kept (by explicit request of an allowed role).
    pub include_internals: bool,
    /// Redactions applied by the operational-security filter.
    pub redactions: u32,
    /// The package.
    pub package: PackageManifest,
    /// Stored state (see `effective_state` in views).
    pub state: DisclosureState,
    /// What the channel did.
    pub delivery: DeliveryState,
    /// Channel detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_detail: Option<String>,
    /// The two-person request.
    pub approval: TwoPerson,
    /// TLP 2.0 marking, as requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlp: Option<Tlp>,
}

impl Disclosure {
    /// The state at `now`.
    pub fn effective_state(&self, now: Timestamp) -> DisclosureState {
        match self.state {
            DisclosureState::PendingApproval if now >= self.approval.expires_at => {
                DisclosureState::Expired
            }
            s => s,
        }
    }
}

/// Filterable fields of feeds.
pub fn feed_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Feed identifier.")
            .text("name", "/name", "Name.")
            .sortable()
            .enumeration(
                "purpose",
                "/purpose",
                "Purpose.",
                crate::enum_values!(FeedPurpose),
            )
            .sortable()
            .enumeration(
                "kind",
                "/kinds",
                "Kind carried.",
                crate::enum_values!(IndicatorKind),
            )
            .enumeration(
                "format",
                "/format",
                "Format.",
                crate::enum_values!(FeedFormat),
            )
            .enumeration(
                "audience",
                "/audience",
                "Audience.",
                crate::enum_values!(Audience),
            )
            .enumeration(
                "origin",
                "/origin",
                "Who writes the feed.",
                crate::enum_values!(FeedOrigin),
            )
            .sortable()
            .keyword("recipient", "/recipient", "External recipient.")
            .enumeration(
                "publication",
                "/publication",
                "Stored publication state.",
                crate::enum_values!(PublicationState),
            )
            .sortable()
            .keyword("created_by", "/created_by", "Creator.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .free_text("/name")
            .free_text("/description")
            .build()
    });
    &SET
}

/// Filterable fields of feed entries.
pub fn entry_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/key")
            .keyword("key", "/key", "Canonical key.")
            .keyword("feed", "/feed_id", "Feed.")
            .not_exported()
            .enumeration("kind", "/kind", "Kind.", crate::enum_values!(IndicatorKind))
            .sortable()
            .keyword("value", "/value", "Canonical value.")
            .sortable()
            .ip("address", "/value", "Address (address entries).")
            .not_exported()
            .number("confidence", "/confidence", "Confidence.")
            .sortable()
            .date("first_seen", "/first_seen", "First sighting.")
            .sortable()
            .date("last_seen", "/last_seen", "Last sighting.")
            .sortable()
            .time()
            .date("expires", "/expires", "Expiry.")
            .sortable()
            .enumeration(
                "source_class",
                "/source_class",
                "Source class.",
                crate::enum_values!(FeedSourceClass),
            )
            .enumeration(
                "stage",
                "/max_stage",
                "Furthest stage.",
                crate::enum_values!(ExploitStage),
            )
            .boolean(
                "honey_credential",
                "/honey_credential",
                "Honey credential used.",
            )
            .keyword("tag", "/tags", "Tag.")
            .keyword("vuln", "/vulns", "Vulnerability.")
            .keyword("session", "/sessions", "Session reference.")
            .keyword("published_by", "/published_by", "Publisher.")
            .free_text("/value")
            .build()
    });
    &SET
}

/// Filterable fields of allow-list entries.
pub fn allow_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Entry identifier.")
            .enumeration(
                "category",
                "/category",
                "Category.",
                crate::enum_values!(AllowCategory),
            )
            .sortable()
            .enumeration(
                "kind",
                "/kind",
                "Matcher kind.",
                crate::enum_values!(AllowKind),
            )
            .sortable()
            .keyword("value", "/value", "Canonical value.")
            .sortable()
            .text("note", "/note", "Note.")
            .keyword("created_by", "/created_by", "Creator.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .free_text("/value")
            .free_text("/note")
            .build()
    });
    &SET
}

/// Filterable fields of disclosures.
pub fn disclosure_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Disclosure identifier.")
            .keyword("recipient", "/recipient", "Recipient.")
            .sortable()
            .enumeration(
                "recipient_kind",
                "/recipient_kind",
                "Recipient kind.",
                crate::enum_values!(RecipientKind),
            )
            .text("title", "/title", "Title.")
            .keyword("product", "/product", "Product.")
            .sortable()
            .enumeration(
                "state",
                "/state",
                "Stored state.",
                crate::enum_values!(DisclosureState),
            )
            .sortable()
            .enumeration(
                "delivery",
                "/delivery",
                "Delivery.",
                crate::enum_values!(DeliveryState),
            )
            .keyword("requested_by", "/approval/requested_by", "Requester.")
            .keyword("decided_by", "/approval/decided_by", "Second person.")
            .date("requested_at", "/approval/requested_at", "Request time.")
            .sortable()
            .time()
            .boolean("include_internals", "/include_internals", "Internals kept.")
            .keyword("session", "/sessions", "Session behind it.")
            .free_text("/title")
            .free_text("/product")
            .build()
    });
    &SET
}
