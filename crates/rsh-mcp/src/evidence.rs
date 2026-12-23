//! Data of the opt-in tools: a session's chain of custody, its lab evidence (reference
//! responses and replays), SIEM hunt queries, sharing partners, clustering requests and the
//! queue of misses (requests no route answered exactly).
//!
//! The rules of [`crate::output`] hold here too: keys come from these types only, identifiers,
//! digests, timestamps and enumerations are validated (and dropped, counted, when they fail),
//! and every other API string is an [`Untrusted`] object. Captured bytes appear only as a
//! [`CapturedBytes`] object (bounded hex, flagged `captured_hostile_content`), and only when
//! the caller asked for them.

use base64::Engine;
use serde::Serialize;

use crate::config::{DecoyIds, Limits};
use crate::ids;
use crate::links::{Links, Page};
use crate::output::Shrink;
use crate::sanitize::{TextPolicy, Untrusted, untrusted};
use crate::wire::{
    WireClusterOp, WireCustody, WireHunt, WireLab, WireMiss, WireMissPage, WireRecording,
    WireReference, WireReplay, WireShareDestinations,
};

/// Drops the second half of `v` (at least one element); returns how many were dropped.
fn halve<T>(v: &mut Vec<T>) -> usize {
    if v.is_empty() {
        return 0;
    }
    let keep = v.len() / 2;
    let dropped = v.len().saturating_sub(keep);
    v.truncate(keep);
    dropped
}

/// Untrusted fields of `session_custody`.
pub const CUSTODY_UNTRUSTED: &[&str] = &[
    "data.decoy",
    "data.recording.format",
    "data.recording.software",
    "data.recording.end_reason",
    "data.recording.problem",
    "data.recording.seal.algorithm",
    "data.recording.seal.key_id",
    "data.recording.seal.problem",
    "data.recording.chain.decoy",
    "data.recording.artifacts[].name",
    "data.recording.artifacts[].kind",
    "data.recording.artifacts[].media_type",
    "data.audit[].actor",
    "data.audit[].action",
    "data.audit[].object_kind",
];

/// Untrusted fields of `session_lab_evidence`.
pub const LAB_UNTRUSTED: &[&str] = &[
    "data.references[].reference",
    "data.references[].media_type",
    "data.references[].differences[]",
    "data.references[].captured_bytes",
    "data.replays[].requested_by",
    "data.replays[].detail",
    "data.replays[].references[]",
    "data.replays[].transactions[].reference",
    "data.replays[].transactions[].detail",
];

/// Untrusted fields of `hunt_query`.
pub const HUNT_UNTRUSTED: &[&str] = &[
    "data.title",
    "data.indicators.accounts[]",
    "data.indicators.destination_domains[]",
    "data.indicators.urls[]",
    "data.kql",
    "data.lucene",
    "data.values",
];

/// Untrusted fields of `share_destinations`.
pub const SHARE_UNTRUSTED: &[&str] = &[
    "data.destinations[].id",
    "data.destinations[].name",
    "data.destinations[].kind",
    "data.destinations[].approved_by",
    "data.destinations[].reference",
];

/// Untrusted fields of `cluster_operation`.
pub const CLUSTER_UNTRUSTED: &[&str] = &[
    "data.cluster_actor",
    "data.action",
    "data.engine_operation",
    "data.detail",
    "data.new_actors[]",
    "data.requested_by",
];

/// A seal check.
#[derive(Clone, Debug, Serialize)]
pub struct SealOut {
    /// Contract `SealStatus`.
    pub status: Option<&'static str>,
    /// Algorithm.
    pub algorithm: Option<Untrusted>,
    /// Key identifier the manifest names.
    pub key_id: Option<Untrusted>,
    /// Public key the manifest names (validated hex).
    pub public_key: Option<String>,
    /// Why the check failed.
    pub problem: Option<Untrusted>,
}

/// A position in a decoy's manifest chain.
#[derive(Clone, Debug, Serialize)]
pub struct ChainOut {
    /// The decoy (null when decoy identifiers are omitted by configuration).
    pub decoy: Option<Untrusted>,
    /// Position in the chain.
    pub sequence: u64,
    /// Digest of the previous manifest (validated).
    pub prev_manifest_sha256: Option<String>,
    /// The previous manifest is held.
    pub previous_held: Option<bool>,
    /// The previous manifest links back (false: a gap, a deletion or an alteration).
    pub previous_links: Option<bool>,
}

/// An artifact of a recording.
#[derive(Clone, Debug, Serialize)]
pub struct CustodyArtifactOut {
    /// Name in the manifest.
    pub name: Untrusted,
    /// Kind.
    pub kind: Untrusted,
    /// Declared media type.
    pub media_type: Untrusted,
    /// Digest (validated).
    pub sha256: Option<String>,
    /// Size in bytes.
    pub size: u64,
    /// A recording limit cut it.
    pub truncated: bool,
    /// The object store holds it.
    pub held: bool,
    /// Why the API withholds its bytes, when it does (contract `Withheld`).
    pub withheld: Option<&'static str>,
}

/// The recording's custody.
#[derive(Clone, Debug, Serialize)]
pub struct RecordingOut {
    /// Digest of the sealed manifest (validated).
    pub manifest_sha256: Option<String>,
    /// The object store holds the manifest.
    pub held: bool,
    /// The stored manifest hashes to its digest.
    pub digest_verified: bool,
    /// Manifest size.
    pub size: Option<u64>,
    /// Manifest format.
    pub format: Option<Untrusted>,
    /// Recording software.
    pub software: Option<Untrusted>,
    /// Session the manifest names (validated).
    pub manifest_session_id: Option<String>,
    /// Recording start.
    pub started_at: Option<String>,
    /// Recording end.
    pub finished_at: Option<String>,
    /// Why the recording ended.
    pub end_reason: Option<Untrusted>,
    /// Why the manifest could not be read.
    pub problem: Option<Untrusted>,
    /// The seal check.
    pub seal: Option<SealOut>,
    /// The chain position.
    pub chain: Option<ChainOut>,
    /// Recorded artifacts.
    pub artifacts: Vec<CustodyArtifactOut>,
    /// Artifacts left out by this server's limits.
    pub artifacts_omitted: usize,
    /// The manifest lists more artifacts than the API returned.
    pub more_artifacts_in_manifest: bool,
    /// A recording limit truncated the session.
    pub recording_truncated: bool,
    /// Recording limits hit.
    pub limits_hit: u64,
    /// Storage failures while recording.
    pub storage_failures: u64,
}

/// One audited action on the session.
#[derive(Clone, Debug, Serialize)]
pub struct CustodyEventOut {
    /// Position in the audit log.
    pub seq: u64,
    /// When.
    pub at: Option<String>,
    /// Who.
    pub actor: Untrusted,
    /// Contract `PrincipalKind`.
    pub actor_kind: Option<&'static str>,
    /// Action (operation id).
    pub action: Untrusted,
    /// Object kind.
    pub object_kind: Untrusted,
    /// Contract `AuditOutcome`.
    pub outcome: Option<&'static str>,
    /// Hash of the record (validated).
    pub record_hash: Option<String>,
    /// Hash of the previous record (validated).
    pub prev_hash: Option<String>,
}

/// Data of `session_custody`.
#[derive(Clone, Debug, Serialize)]
pub struct CustodyData {
    /// The session (validated).
    pub session: Option<String>,
    /// Its decoy (null when omitted by configuration).
    pub decoy: Option<Untrusted>,
    /// When the API assembled the record.
    pub generated_at: Option<String>,
    /// The recording (null when the pipeline reported no manifest).
    pub recording: Option<RecordingOut>,
    /// The audit trail, oldest first.
    pub audit: Vec<CustodyEventOut>,
    /// Audit records left out by this server's limits.
    pub audit_omitted: usize,
    /// More audit records exist than the API returned.
    pub more_audit_records: bool,
}

impl Shrink for CustodyData {
    fn shrink(&mut self) -> bool {
        let arts = self.recording.as_ref().map_or(0, |r| r.artifacts.len());
        if self.audit.len() >= arts {
            let n = halve(&mut self.audit);
            self.audit_omitted = self.audit_omitted.saturating_add(n);
            return n > 0;
        }
        match self.recording.as_mut() {
            Some(r) => {
                let n = halve(&mut r.artifacts);
                r.artifacts_omitted = r.artifacts_omitted.saturating_add(n);
                n > 0
            }
            None => false,
        }
    }
}

/// Leading bytes of a captured response, shown only when asked for.
#[derive(Clone, Debug, Serialize)]
pub struct CapturedBytes {
    /// Always true: these bytes were captured from a system answering attacker traffic.
    pub captured_hostile_content: bool,
    /// The bytes, lowercase hex.
    pub untrusted_hex: String,
    /// Bytes shown.
    pub shown_bytes: usize,
    /// Bytes the API served for this response.
    pub served_bytes: usize,
    /// Length of the whole response.
    pub response_length: u64,
    /// Fewer bytes are shown than the response holds.
    pub truncated: bool,
}

/// A reference response.
#[derive(Clone, Debug, Serialize)]
pub struct ReferenceOut {
    /// Transaction whose request was replayed (validated).
    pub transaction: Option<String>,
    /// Reference system.
    pub reference: Untrusted,
    /// When the lab captured it.
    pub captured_at: Option<String>,
    /// Media type of the bytes.
    pub media_type: Untrusted,
    /// Length of the whole response.
    pub length: u64,
    /// Digest of the whole response (validated).
    pub sha256: Option<String>,
    /// The API served only the first part.
    pub truncated: bool,
    /// Bytes the API served (decoded length).
    pub served_bytes: Option<usize>,
    /// Contract `LabComparison`.
    pub comparison: Option<&'static str>,
    /// Digest of the decoy's response (validated).
    pub decoy_response_sha256: Option<String>,
    /// Where they differ.
    pub differences: Vec<Untrusted>,
    /// Differences left out by this server's limits.
    pub differences_omitted: usize,
    /// The replay that produced it (validated).
    pub lab_replay: Option<String>,
    /// Patched against the targeted flaw, when known.
    pub patched: Option<bool>,
    /// The API withholds the bytes and the differences, and why (contract `Withheld`):
    /// there is no answer to read, not an empty one.
    pub withheld: Option<&'static str>,
    /// Leading bytes (only with `include_bytes`).
    pub captured_bytes: Option<CapturedBytes>,
}

/// A replayed transaction.
#[derive(Clone, Debug, Serialize)]
pub struct ReplayedOut {
    /// Transaction (validated).
    pub transaction: Option<String>,
    /// Reference system.
    pub reference: Untrusted,
    /// Contract `LabComparison`.
    pub comparison: Option<&'static str>,
    /// Digest of the reference's response (validated).
    pub reference_response_sha256: Option<String>,
    /// What the lab noted.
    pub detail: Option<Untrusted>,
}

/// A lab replay.
#[derive(Clone, Debug, Serialize)]
pub struct ReplayOut {
    /// Replay (validated `LabReplayId`).
    pub id: Option<String>,
    /// Contract `LabReplayStatus`.
    pub status: Option<&'static str>,
    /// When asked.
    pub requested_at: Option<String>,
    /// Who asked.
    pub requested_by: Option<Untrusted>,
    /// When the lab started.
    pub started_at: Option<String>,
    /// When it finished.
    pub completed_at: Option<String>,
    /// What the lab reported.
    pub detail: Option<Untrusted>,
    /// A reference misbehaved (a candidate unknown flaw).
    pub reference_misbehaved: Option<bool>,
    /// Reference systems.
    pub references: Vec<Untrusted>,
    /// Per transaction and reference.
    pub transactions: Vec<ReplayedOut>,
    /// Transactions left out by this server's limits.
    pub transactions_omitted: usize,
}

/// Data of `session_lab_evidence`.
#[derive(Clone, Debug, Serialize)]
pub struct LabData {
    /// The session (validated).
    pub session: Option<String>,
    /// Reference responses.
    pub references: Vec<ReferenceOut>,
    /// Reference responses left out by this server's limits.
    pub references_omitted: usize,
    /// More reference responses exist than the API returned.
    pub more_references: bool,
    /// Lab replays, newest first.
    pub replays: Vec<ReplayOut>,
    /// Replays left out by this server's limits.
    pub replays_omitted: usize,
}

impl Shrink for LabData {
    fn shrink(&mut self) -> bool {
        // Bytes go first, then the longest list.
        if let Some(r) = self
            .references
            .iter_mut()
            .rev()
            .find(|r| r.captured_bytes.is_some())
        {
            r.captured_bytes = None;
            return true;
        }
        if self.references.len().saturating_mul(2) >= self.replays.len() {
            let n = halve(&mut self.references);
            self.references_omitted = self.references_omitted.saturating_add(n);
            n > 0
        } else {
            let n = halve(&mut self.replays);
            self.replays_omitted = self.replays_omitted.saturating_add(n);
            n > 0
        }
    }
}

/// The subject of a hunt.
#[derive(Clone, Debug, Serialize)]
pub struct HuntSubjectOut {
    /// Contract `HuntSubjectKind`.
    pub kind: Option<&'static str>,
    /// Identifier (validated for its kind).
    pub id: Option<String>,
}

/// Indicators of a hunt.
#[derive(Clone, Debug, Default, Serialize)]
pub struct HuntIndicatorsOut {
    /// Source addresses (validated).
    pub sources: Vec<String>,
    /// Account names.
    pub accounts: Vec<Untrusted>,
    /// Destination addresses (validated).
    pub destination_addresses: Vec<String>,
    /// Destination domains.
    pub destination_domains: Vec<Untrusted>,
    /// URLs (defanged).
    pub urls: Vec<Untrusted>,
    /// File digests (validated hex).
    pub hashes: Vec<String>,
}

/// Indicators left out by this server's limits, per list.
#[derive(Clone, Debug, Default, Serialize)]
pub struct HuntOmitted {
    /// Sources.
    pub sources: usize,
    /// Accounts.
    pub accounts: usize,
    /// Destination addresses.
    pub destination_addresses: usize,
    /// Destination domains.
    pub destination_domains: usize,
    /// URLs.
    pub urls: usize,
    /// Hashes.
    pub hashes: usize,
}

/// Data of `hunt_query`.
#[derive(Clone, Debug, Serialize)]
pub struct HuntData {
    /// What the hunt is about.
    pub title: Untrusted,
    /// The subject.
    pub subject: HuntSubjectOut,
    /// Window start.
    pub from: Option<String>,
    /// Window end.
    pub to: Option<String>,
    /// The indicators in the queries.
    pub indicators: HuntIndicatorsOut,
    /// Indicators left out by this server's limits.
    pub indicators_omitted: HuntOmitted,
    /// The KQL query (escaped and defanged: not verbatim when `altered`).
    pub kql: Untrusted,
    /// The Lucene query (escaped and defanged: not verbatim when `altered`).
    pub lucene: Untrusted,
    /// `kind,value` lines.
    pub values: Untrusted,
    /// Values in the queries.
    pub count: u64,
    /// Values the API left out (over its number or length bound).
    pub omitted_by_api: u64,
}

impl Shrink for HuntData {
    fn shrink(&mut self) -> bool {
        let i = &mut self.indicators;
        let o = &mut self.indicators_omitted;
        let lens = [
            i.urls.len(),
            i.accounts.len(),
            i.destination_domains.len(),
            i.sources.len(),
            i.destination_addresses.len(),
            i.hashes.len(),
        ];
        let Some((k, &n)) = lens.iter().enumerate().max_by_key(|(_, n)| **n) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        match k {
            0 => o.urls = o.urls.saturating_add(halve(&mut i.urls)),
            1 => o.accounts = o.accounts.saturating_add(halve(&mut i.accounts)),
            2 => {
                o.destination_domains = o
                    .destination_domains
                    .saturating_add(halve(&mut i.destination_domains));
            }
            3 => o.sources = o.sources.saturating_add(halve(&mut i.sources)),
            4 => {
                o.destination_addresses = o
                    .destination_addresses
                    .saturating_add(halve(&mut i.destination_addresses));
            }
            _ => o.hashes = o.hashes.saturating_add(halve(&mut i.hashes)),
        }
        true
    }
}

/// A sharing partner.
#[derive(Clone, Debug, Serialize)]
pub struct DestinationOut {
    /// Identifier (the `destination` of `shareArtifact`).
    pub id: Untrusted,
    /// Display name.
    pub name: Untrusted,
    /// Kind (`misp`, `opencti`…).
    pub kind: Untrusted,
    /// Contract `Tlp`: most restrictive marking the partner may receive.
    pub max_tlp: Option<&'static str>,
    /// Samples may be sent, not only metadata.
    pub allows_samples: bool,
    /// Who approved the partnership.
    pub approved_by: Untrusted,
    /// When.
    pub approved_at: Option<String>,
    /// Agreement or ticket reference.
    pub reference: Untrusted,
}

/// Data of `share_destinations`.
#[derive(Clone, Debug, Serialize)]
pub struct ShareData {
    /// The partners.
    pub destinations: Vec<DestinationOut>,
    /// Partners left out by this server's limits.
    pub destinations_omitted: usize,
    /// A CTI connector is configured (false: a share request is recorded, nothing is sent).
    pub connector_configured: bool,
}

impl Shrink for ShareData {
    fn shrink(&mut self) -> bool {
        let n = halve(&mut self.destinations);
        self.destinations_omitted = self.destinations_omitted.saturating_add(n);
        n > 0
    }
}

/// Data of `cluster_operation`.
#[derive(Clone, Debug, Serialize)]
pub struct ClusterData {
    /// The request (validated `ActorOperationId`).
    pub id: Option<String>,
    /// Contract `ClusterOpStatus`.
    pub status: Option<&'static str>,
    /// Kind (`merge`, `split`, `pin_together`, `pin_apart`, `undo`).
    pub kind: Option<&'static str>,
    /// Cluster identifier of the actor.
    pub cluster_actor: Untrusted,
    /// The actor (validated `ActorId`).
    pub actor_id: Option<String>,
    /// The engine's form of the operation (compact JSON).
    pub action: Untrusted,
    /// The engine's own operation identifier (never what an undo names).
    pub engine_operation: Option<Untrusted>,
    /// What the engine wrote back.
    pub detail: Option<Untrusted>,
    /// Cluster revision the request expected.
    pub expected_revision: Option<u64>,
    /// Current cluster revision (stale refusals).
    pub current_revision: Option<u64>,
    /// Actors created (validated `ActorId`s).
    pub new_actor_ids: Vec<String>,
    /// Actors created (cluster identifiers).
    pub new_actors: Vec<Untrusted>,
    /// Entries left out of the two lists above.
    pub new_actors_omitted: usize,
    /// Who asked.
    pub requested_by: Untrusted,
    /// When.
    pub requested_at: Option<String>,
    /// The identifier an undo names (this request's `id`, once applied).
    pub undo_names: Option<String>,
}

impl Shrink for ClusterData {
    fn shrink(&mut self) -> bool {
        let n = halve(&mut self.new_actors).saturating_add(halve(&mut self.new_actor_ids));
        self.new_actors_omitted = self.new_actors_omitted.saturating_add(n);
        n > 0
    }
}

/// Untrusted fields of `misses`.
pub const MISSES_UNTRUSTED: &[&str] = &[
    "data.misses[].profile",
    "data.misses[].reason",
    "data.misses[].protocol",
    "data.misses[].method",
    "data.misses[].target",
    "data.misses[].access",
    "data.misses[].excerpt",
    "data.misses[].near_route",
    "data.misses[].proposed.route_id",
    "data.misses[].proposed.tier",
    "data.misses[].proposed.detail",
    "data.misses[].closure.closed_by",
    "data.misses[].closure.fixed_in",
    "data.misses[].closure.note",
    "data.misses[].decoys[]",
    "data.misses[].replays[].reference",
];

/// A route proposed to answer a miss.
#[derive(Clone, Debug, Serialize)]
pub struct ProposedOut {
    /// Route identifier.
    pub route_id: Untrusted,
    /// Tier.
    pub tier: Untrusted,
    /// Someone approved it.
    pub approved: bool,
    /// Note.
    pub detail: Option<Untrusted>,
}

/// How a miss was closed.
#[derive(Clone, Debug, Serialize)]
pub struct ClosureOut {
    /// Resolution (contract enumeration).
    pub resolution: Option<&'static str>,
    /// When.
    pub closed_at: Option<String>,
    /// Who.
    pub closed_by: Untrusted,
    /// The miss this one duplicates (validated).
    pub duplicate_of: Option<String>,
    /// Profile version that fixes it.
    pub fixed_in: Option<Untrusted>,
    /// Note.
    pub note: Option<Untrusted>,
}

/// A lab replay queued for a miss.
#[derive(Clone, Debug, Serialize)]
pub struct MissReplayOut {
    /// Replay identifier (validated).
    pub id: Option<String>,
    /// State (contract enumeration).
    pub state: Option<&'static str>,
    /// When.
    pub queued_at: Option<String>,
    /// Reference system.
    pub reference: Option<Untrusted>,
    /// How the reference's answer compared (contract enumeration).
    pub comparison: Option<&'static str>,
}

/// One miss: a request shape no route of the profile answered exactly.
#[derive(Clone, Debug, Serialize)]
pub struct MissOut {
    /// Identifier (validated).
    pub id: Option<String>,
    /// Status (contract enumeration).
    pub status: Option<&'static str>,
    /// What answered it instead (contract enumeration): a degraded answer, a twin, nothing.
    pub basis: Option<&'static str>,
    /// Occurrences.
    pub count: u64,
    /// First occurrence.
    pub first_seen: Option<String>,
    /// Last occurrence.
    pub last_seen: Option<String>,
    /// Profile version.
    pub profile: Untrusted,
    /// Why there was no exact answer.
    pub reason: Untrusted,
    /// Protocol.
    pub protocol: Untrusted,
    /// Method.
    pub method: Option<Untrusted>,
    /// Target (the API hides parameter values and user information).
    pub target: Option<Untrusted>,
    /// Access used.
    pub access: Option<Untrusted>,
    /// Printable excerpt.
    pub excerpt: Option<Untrusted>,
    /// Digest of the whole request, when the bytes are held.
    pub request_sha256: Option<String>,
    /// The closest route of the profile.
    pub near_route: Option<Untrusted>,
    /// A route proposed after a replay.
    pub proposed: Option<ProposedOut>,
    /// How it was closed.
    pub closure: Option<ClosureOut>,
    /// Decoys that saw it (empty when decoy identifiers are omitted).
    pub decoys: Vec<Untrusted>,
    /// Decoys left out by limits.
    pub decoys_omitted: usize,
    /// Sessions that made it (validated identifiers).
    pub sessions: Vec<String>,
    /// Sessions left out by limits.
    pub sessions_omitted: usize,
    /// Lab replays queued for it.
    pub replays: Vec<MissReplayOut>,
    /// Replays left out by limits.
    pub replays_omitted: usize,
}

/// Data of `misses`.
#[derive(Clone, Debug, Serialize)]
pub struct MissesData {
    /// Misses, in the API's order.
    pub misses: Vec<MissOut>,
    /// Misses left out by this server's limits.
    pub misses_omitted: usize,
    /// Matching misses, when the API knows.
    pub total: Option<u64>,
    /// Pass as `cursor` (with the same other arguments) for the next page.
    pub next_cursor: Option<String>,
}

impl Shrink for MissesData {
    fn shrink(&mut self) -> bool {
        let n = halve(&mut self.misses);
        self.misses_omitted = self.misses_omitted.saturating_add(n);
        n > 0
    }
}

/// Decoded length of standard base64 text (padding optional), without decoding it.
fn b64_len(s: &str) -> Option<usize> {
    let s = s.trim_end_matches('=');
    let full = (s.len() / 4).checked_mul(3)?;
    let tail = match s.len() % 4 {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return None,
    };
    full.checked_add(tail)
}

/// The first `n` bytes of standard base64 text, decoding only a bounded prefix.
fn b64_prefix(s: &str, n: usize) -> Option<Vec<u8>> {
    let chars = n.div_ceil(3).checked_mul(4)?;
    let prefix = s.get(..chars.min(s.len()))?;
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine
        .decode(prefix)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(prefix))
        .ok()?;
    Some(bytes.into_iter().take(n).collect())
}

/// Turns the API data of the opt-in tools into output types, counting invalid values.
pub struct EvidenceRenderer<'a> {
    text: TextPolicy,
    query_text: TextPolicy,
    limits: &'a Limits,
    links: &'a Links,
    decoys: DecoyIds,
    /// Values dropped for failing validation.
    pub invalid: u64,
}

impl<'a> EvidenceRenderer<'a> {
    /// A renderer for one result.
    pub fn new(limits: &'a Limits, links: &'a Links, decoys: DecoyIds) -> Self {
        Self {
            text: limits.text_policy(),
            query_text: limits.query_text_policy(),
            limits,
            links,
            decoys,
            invalid: 0,
        }
    }

    /// The `decoy_ids` value of the limits report.
    pub fn decoy_mode(&self) -> &'static str {
        match self.decoys {
            DecoyIds::Show => "shown",
            DecoyIds::Omit => "omitted",
        }
    }

    fn bad(&mut self) {
        self.invalid = self.invalid.saturating_add(1);
    }

    fn checked<T>(&mut self, v: Option<&str>, f: impl Fn(&str) -> Option<T>) -> Option<T> {
        let v = v?;
        let r = f(v);
        if r.is_none() {
            self.bad();
        }
        r
    }

    fn id(&mut self, v: Option<&str>, ok: fn(&str) -> bool) -> Option<String> {
        self.checked(v, |s| ok(s).then(|| s.to_owned()))
    }

    fn ts(&mut self, v: Option<&str>) -> Option<String> {
        self.checked(v, ids::canonical_timestamp)
    }

    fn known(&mut self, set: &'static [&'static str], v: Option<&str>) -> Option<&'static str> {
        self.checked(v, |s| ids::known(set, s))
    }

    fn text(&self, s: &str) -> Untrusted {
        untrusted(s, &self.text)
    }

    fn opt_text(&self, s: Option<&str>) -> Option<Untrusted> {
        s.map(|s| self.text(s))
    }

    fn decoy(&self, s: Option<&str>) -> Option<Untrusted> {
        match self.decoys {
            DecoyIds::Show => self.opt_text(s),
            DecoyIds::Omit => None,
        }
    }

    fn texts(&self, v: &[String], max: usize) -> (Vec<Untrusted>, usize) {
        let out: Vec<Untrusted> = v.iter().take(max).map(|s| self.text(s)).collect();
        let omitted = v.len().saturating_sub(out.len());
        (out, omitted)
    }

    fn recording(&mut self, r: &WireRecording) -> RecordingOut {
        let max = self.limits.max_top;
        let seal = r.seal.as_ref().map(|s| SealOut {
            status: self.known(ids::SEAL_STATUSES, Some(&s.status)),
            algorithm: self.opt_text(s.algorithm.as_deref()),
            key_id: self.opt_text(s.key_id.as_deref()),
            public_key: self.checked(s.public_key.as_deref(), ids::canonical_hex_key),
            problem: self.opt_text(s.problem.as_deref()),
        });
        let chain = r.chain.as_ref().map(|c| ChainOut {
            decoy: self.decoy(Some(&c.decoy_id)),
            sequence: c.sequence,
            prev_manifest_sha256: self.id(c.prev_manifest_sha256.as_deref(), ids::is_sha256),
            previous_held: c.previous_held,
            previous_links: c.previous_links,
        });
        let mut artifacts = Vec::new();
        for a in r.artifacts.iter().take(max) {
            let sha256 = self.id(Some(&a.sha256), ids::is_sha256);
            artifacts.push(CustodyArtifactOut {
                name: self.text(&a.name),
                kind: self.text(&a.kind),
                media_type: self.text(&a.media_type),
                sha256,
                size: a.size,
                truncated: a.truncated,
                held: a.held,
                withheld: self.known(ids::WITHHELD, a.withheld.as_deref()),
            });
        }
        RecordingOut {
            manifest_sha256: self.id(Some(&r.manifest_sha256), ids::is_sha256),
            held: r.held,
            digest_verified: r.digest_verified,
            size: r.size,
            format: self.opt_text(r.format.as_deref()),
            software: self.opt_text(r.software.as_deref()),
            manifest_session_id: self.id(r.manifest_session_id.as_deref(), ids::is_session_id),
            started_at: self.ts(r.started_at.as_deref()),
            finished_at: self.ts(r.finished_at.as_deref()),
            end_reason: self.opt_text(r.end_reason.as_deref()),
            problem: self.opt_text(r.problem.as_deref()),
            seal,
            chain,
            artifacts_omitted: r.artifacts.len().saturating_sub(artifacts.len()),
            artifacts,
            more_artifacts_in_manifest: r.artifacts_truncated,
            recording_truncated: r.recording_truncated,
            limits_hit: r.limits_hit,
            storage_failures: r.storage_failures,
        }
    }

    /// `getSessionCustody`.
    pub fn custody(&mut self, c: &WireCustody) -> CustodyData {
        let max = self.limits.max_recent;
        let recording = c.recording.as_ref().map(|r| self.recording(r));
        let mut audit = Vec::new();
        for e in c.audit.iter().take(max) {
            audit.push(CustodyEventOut {
                seq: e.seq,
                at: self.ts(Some(&e.at)),
                actor: self.text(&e.actor),
                actor_kind: self.known(ids::PRINCIPAL_KINDS, Some(&e.actor_kind)),
                action: self.text(&e.action),
                object_kind: self.text(&e.object_kind),
                outcome: self.known(ids::AUDIT_OUTCOMES, Some(&e.outcome)),
                record_hash: self.id(Some(&e.record_hash), ids::is_sha256),
                prev_hash: self.id(Some(&e.prev_hash), ids::is_sha256),
            });
        }
        CustodyData {
            session: self.id(Some(&c.session), ids::is_session_id),
            decoy: self.decoy(c.decoy_id.as_deref()),
            generated_at: self.ts(Some(&c.generated_at)),
            recording,
            audit_omitted: c.audit.len().saturating_sub(audit.len()),
            audit,
            more_audit_records: c.audit_truncated,
        }
    }

    fn reference(&mut self, r: &WireReference, include_bytes: usize) -> ReferenceOut {
        let served = b64_len(&r.data_b64);
        if served.is_none() {
            self.bad();
        }
        let captured_bytes = match (include_bytes, served) {
            _ if r.withheld.is_some() => None,
            (0, _) | (_, None) => None,
            (n, Some(served_bytes)) => match b64_prefix(&r.data_b64, n.min(served_bytes)) {
                Some(bytes) => Some(CapturedBytes {
                    captured_hostile_content: true,
                    untrusted_hex: hex::encode(&bytes),
                    shown_bytes: bytes.len(),
                    served_bytes,
                    response_length: r.length,
                    truncated: u64::try_from(bytes.len()).unwrap_or(u64::MAX) < r.length,
                }),
                None => {
                    self.bad();
                    None
                }
            },
        };
        let (differences, differences_omitted) =
            self.texts(&r.differences, self.limits.max_vulns_per_session);
        ReferenceOut {
            transaction: self.id(Some(&r.transaction), ids::is_transaction_id),
            reference: self.text(&r.reference),
            captured_at: self.ts(Some(&r.captured_at)),
            media_type: self.text(&r.media_type),
            length: r.length,
            sha256: self.id(Some(&r.sha256), ids::is_sha256),
            truncated: r.truncated,
            served_bytes: served,
            comparison: self.known(ids::LAB_COMPARISONS, r.comparison.as_deref()),
            decoy_response_sha256: self.id(r.decoy_response_sha256.as_deref(), ids::is_sha256),
            differences,
            differences_omitted,
            lab_replay: self.id(r.lab_replay.as_deref(), ids::is_lab_replay_id),
            patched: r.patched,
            withheld: self.known(ids::WITHHELD, r.withheld.as_deref()),
            captured_bytes,
        }
    }

    fn replay(&mut self, r: &WireReplay) -> ReplayOut {
        let max = self.limits.max_top;
        let mut transactions = Vec::new();
        for t in r.transactions.iter().take(max) {
            transactions.push(ReplayedOut {
                transaction: self.id(Some(&t.transaction), ids::is_transaction_id),
                reference: self.text(&t.reference),
                comparison: self.known(ids::LAB_COMPARISONS, Some(&t.comparison)),
                reference_response_sha256: self
                    .id(t.reference_response_sha256.as_deref(), ids::is_sha256),
                detail: self.opt_text(t.detail.as_deref()),
            });
        }
        let (references, _) = self.texts(&r.references, max);
        ReplayOut {
            id: self.id(Some(&r.id), ids::is_lab_replay_id),
            status: self.known(ids::LAB_REPLAY_STATUSES, Some(&r.status)),
            requested_at: self.ts(r.requested_at.as_deref()),
            requested_by: self.opt_text(r.requested_by.as_deref()),
            started_at: self.ts(r.started_at.as_deref()),
            completed_at: self.ts(r.completed_at.as_deref()),
            detail: self.opt_text(r.detail.as_deref()),
            reference_misbehaved: r.reference_misbehaved,
            references,
            transactions_omitted: r.transactions.len().saturating_sub(transactions.len()),
            transactions,
        }
    }

    /// `getSessionLabEvidence`; `include_bytes` leading bytes of each reference (0: none).
    pub fn lab(&mut self, l: &WireLab, include_bytes: usize) -> LabData {
        let max = self.limits.max_top;
        let include = if l.encoding == "base64" {
            include_bytes
        } else {
            0
        };
        let references: Vec<ReferenceOut> = l
            .references
            .iter()
            .take(max)
            .map(|r| self.reference(r, include))
            .collect();
        let replays: Vec<ReplayOut> = l.replays.iter().take(max).map(|r| self.replay(r)).collect();
        LabData {
            session: self.id(Some(&l.session), ids::is_session_id),
            references_omitted: l.references.len().saturating_sub(references.len()),
            references,
            more_references: l.references_truncated,
            replays_omitted: l.replays.len().saturating_sub(replays.len()),
            replays,
        }
    }

    fn addresses(&mut self, v: &[String], omitted: &mut usize) -> Vec<String> {
        let max = self.limits.max_top;
        *omitted = v.len().saturating_sub(max);
        let mut out = Vec::new();
        for s in v.iter().take(max) {
            match ids::canonical_ip(s) {
                Some(ip) => out.push(ip),
                None => self.bad(),
            }
        }
        out
    }

    /// `buildHuntQuery`.
    pub fn hunt(&mut self, h: &WireHunt) -> HuntData {
        let max = self.limits.max_top;
        let mut o = HuntOmitted::default();
        let i = &h.indicators;
        let sources = self.addresses(&i.sources, &mut o.sources);
        let destination_addresses =
            self.addresses(&i.destination_addresses, &mut o.destination_addresses);
        let (accounts, n) = self.texts(&i.accounts, max);
        o.accounts = n;
        let (destination_domains, n) = self.texts(&i.destination_domains, max);
        o.destination_domains = n;
        let (urls, n) = self.texts(&i.urls, max);
        o.urls = n;
        let mut hashes = Vec::new();
        for s in i.hashes.iter().take(max) {
            match ids::canonical_hash(s) {
                Some(x) => hashes.push(x),
                None => self.bad(),
            }
        }
        o.hashes = i.hashes.len().saturating_sub(max);
        let kind = self.known(ids::HUNT_SUBJECT_KINDS, Some(&h.subject.kind));
        let id = match kind {
            Some("session") => self.id(Some(&h.subject.id), ids::is_session_id),
            Some("artifact") => self.id(Some(&h.subject.id), ids::is_sha256),
            Some(_) => self.id(Some(&h.subject.id), ids::is_directory_match_id),
            None => None,
        };
        HuntData {
            title: self.text(&h.title),
            subject: HuntSubjectOut { kind, id },
            from: self.ts(Some(&h.from)),
            to: self.ts(Some(&h.to)),
            indicators: HuntIndicatorsOut {
                sources,
                accounts,
                destination_addresses,
                destination_domains,
                urls,
                hashes,
            },
            indicators_omitted: o,
            kql: untrusted(&h.kql, &self.query_text),
            lucene: untrusted(&h.lucene, &self.query_text),
            values: untrusted(&h.values, &self.query_text),
            count: h.count,
            omitted_by_api: h.omitted,
        }
    }

    /// `listShareDestinations`.
    pub fn share(&mut self, s: &WireShareDestinations) -> ShareData {
        let max = self.limits.max_top;
        let mut destinations = Vec::new();
        for d in s.destinations.iter().take(max) {
            destinations.push(DestinationOut {
                id: self.text(&d.id),
                name: self.text(&d.name),
                kind: self.text(&d.kind),
                max_tlp: self.known(ids::TLP_MARKINGS, Some(&d.max_tlp)),
                allows_samples: d.allows_samples,
                approved_by: self.text(&d.approved_by),
                approved_at: self.ts(Some(&d.approved_at)),
                reference: self.text(&d.reference),
            });
        }
        ShareData {
            destinations_omitted: s.destinations.len().saturating_sub(destinations.len()),
            destinations,
            connector_configured: s.connector_configured,
        }
    }

    fn miss(&mut self, m: &WireMiss) -> MissOut {
        let max = self.limits.max_top;
        let r = &m.request;
        let proposed = m.proposed.as_ref().map(|p| ProposedOut {
            route_id: self.text(&p.route_id),
            tier: self.text(&p.tier),
            approved: p.approved,
            detail: self.opt_text(p.detail.as_deref()),
        });
        let closure = m.closure.as_ref().map(|c| ClosureOut {
            resolution: self.known(ids::MISS_RESOLUTIONS, Some(&c.resolution)),
            closed_at: self.ts(Some(&c.closed_at)),
            closed_by: self.text(&c.closed_by),
            duplicate_of: self.id(c.duplicate_of.as_deref(), ids::is_miss_id),
            fixed_in: self.opt_text(c.fixed_in.as_deref()),
            note: self.opt_text(c.note.as_deref()),
        });
        let decoys: Vec<Untrusted> = match self.decoys {
            DecoyIds::Show => m.decoys.iter().take(max).map(|d| self.text(d)).collect(),
            DecoyIds::Omit => Vec::new(),
        };
        let decoys_omitted = match self.decoys {
            DecoyIds::Show => m.decoys.len().saturating_sub(decoys.len()),
            DecoyIds::Omit => 0,
        };
        let mut sessions = Vec::new();
        for s in m.sessions.iter().take(max) {
            if ids::is_session_id(s) {
                sessions.push(s.clone());
            } else {
                self.bad();
            }
        }
        let mut replays = Vec::new();
        for j in m.replays.iter().take(max) {
            replays.push(MissReplayOut {
                id: self.id(Some(&j.id), ids::is_lab_replay_id),
                state: self.known(ids::LAB_JOB_STATES, Some(&j.state)),
                queued_at: self.ts(Some(&j.queued_at)),
                reference: self.opt_text(j.reference.as_deref()),
                comparison: self.known(
                    ids::LAB_COMPARISONS,
                    j.response.as_ref().and_then(|x| x.comparison.as_deref()),
                ),
            });
        }
        MissOut {
            id: self.id(Some(&m.id), ids::is_miss_id),
            status: self.known(ids::MISS_STATUSES, Some(&m.status)),
            basis: self.known(ids::MISS_BASES, Some(&m.basis)),
            count: m.count,
            first_seen: self.ts(Some(&m.first_seen)),
            last_seen: self.ts(Some(&m.last_seen)),
            profile: self.text(&m.profile),
            reason: self.text(&m.reason),
            protocol: self.text(&r.protocol),
            method: self.opt_text(r.method.as_deref()),
            target: self.opt_text(r.target.as_deref()),
            access: self.opt_text(r.access.as_deref()),
            excerpt: self.opt_text(r.excerpt.as_deref().filter(|x| !x.is_empty())),
            request_sha256: self.id(r.request_sha256.as_deref(), ids::is_sha256),
            near_route: self.opt_text(m.near_route.as_deref()),
            proposed,
            closure,
            decoys,
            decoys_omitted,
            sessions_omitted: m.sessions.len().saturating_sub(max),
            sessions,
            replays_omitted: m.replays.len().saturating_sub(max),
            replays,
        }
    }

    /// `listMisses`; at most `limit` rows.
    pub fn misses(&mut self, p: &WireMissPage, limit: usize) -> MissesData {
        let misses: Vec<MissOut> = p.items.iter().take(limit).map(|m| self.miss(m)).collect();
        let next_cursor = match p.next_cursor.as_deref() {
            Some(c) => {
                let e = ids::encode_cursor(c);
                if e.is_none() {
                    self.bad();
                }
                e
            }
            None => None,
        };
        MissesData {
            misses_omitted: p.items.len().saturating_sub(misses.len()),
            misses,
            total: p.total,
            next_cursor,
        }
    }

    /// `getClusterOperation`; the console link of its actor, when valid.
    pub fn cluster(&mut self, c: &WireClusterOp) -> (ClusterData, Option<String>) {
        let max = self.limits.max_top;
        let id = self.id(Some(&c.id), ids::is_actor_operation_id);
        let status = self.known(ids::CLUSTER_OP_STATUSES, Some(&c.status));
        let actor_id = self.id(c.actor.as_deref(), ids::is_actor_id);
        let mut new_actor_ids = Vec::new();
        for a in c.new_actor_ids.iter().take(max) {
            if ids::is_actor_id(a) {
                new_actor_ids.push(a.clone());
            } else {
                self.bad();
            }
        }
        let (new_actors, n) = self.texts(&c.new_actors, max);
        let action = serde_json::to_string(&c.action).unwrap_or_default();
        let link = actor_id
            .as_deref()
            .and_then(|a| self.links.link(Page::Actor, a));
        let data = ClusterData {
            undo_names: id.clone().filter(|_| status == Some("applied")),
            id,
            status,
            kind: self.known(ids::CLUSTER_OP_KINDS, Some(&c.kind)),
            cluster_actor: self.text(&c.cluster_actor),
            actor_id,
            action: self.text(&action),
            engine_operation: self.opt_text(c.engine_operation.as_deref()),
            detail: self.opt_text(c.detail.as_deref()),
            expected_revision: c.expected_revision,
            current_revision: c.current_revision,
            new_actors_omitted: n.saturating_add(
                c.new_actor_ids
                    .len()
                    .saturating_sub(max.min(c.new_actor_ids.len())),
            ),
            new_actor_ids,
            new_actors,
            requested_by: self.text(&c.requested_by),
            requested_at: self.ts(Some(&c.requested_at)),
        };
        (data, link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_withheld_answer_is_said_to_be_withheld_not_shown_as_empty() {
        let Ok(settings) = crate::config::Config::with_api_url("https://api.example/").validate()
        else {
            unreachable!()
        };
        let (limits, links) = (Limits::default(), Links::new(&settings));
        let mut renderer = EvidenceRenderer::new(&limits, &links, DecoyIds::Show);
        let answer = serde_json::json!({
            "transaction": "txn_01kc2v4m5d8y7q3w9e6r2t1y0a", "reference": "synthetic",
            "captured_at": "2026-01-01T00:00:00Z", "media_type": "text/plain", "length": 12,
            "sha256": "0".repeat(64), "truncated": false, "data_b64": "",
            "withheld": "credential"
        });
        let Ok(answer) = serde_json::from_value::<WireReference>(answer) else {
            unreachable!()
        };
        let out = renderer.reference(&answer, 64);
        assert_eq!(out.withheld, Some("credential"));
        assert!(out.captured_bytes.is_none());
    }
}
