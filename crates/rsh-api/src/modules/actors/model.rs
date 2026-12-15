//! Actor and campaign models: what the API serves (views, list rows) and accepts (analyst
//! operations). Field names mirror `rsh-cluster` (`ActorRecord`, `CampaignView`, `OpRecord`,
//! `ActorProfile`), so an adapter over the clustering engine maps one to one.

use std::net::IpAddr;

use rsh_core::ids::Id;
use rsh_core::vocab::{AttackStage, Severity, SourceClass};
use rsh_core::{ActorId, CampaignId, SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::ApiError;
use crate::macros::api_enum;

/// Identifier kinds defined by this module.
pub mod kind {
    /// An analyst operation on actors (`aop_`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum ActorOperation {}
    impl rsh_core::ids::IdKind for ActorOperation {
        const PREFIX: &'static str = "aop";
        const NAME: &'static str = "ActorOperation";
    }
}

/// Identifier of an analyst operation on actors (`aop_`).
pub type ActorOpId = Id<kind::ActorOperation>;

/// Longest actor name, characters.
pub const MAX_NAME: usize = 200;
/// Longest note, characters.
pub const MAX_NOTE: usize = 4000;
/// Longest reason, characters.
pub const MAX_REASON: usize = 1000;
/// Longest source identifier, bytes.
pub const MAX_SOURCE: usize = 256;
/// Most actors one merge absorbs.
pub const MAX_MERGE: usize = 50;
/// Most sources one split moves.
pub const MAX_SPLIT: usize = 1000;

api_enum! {
    /// Lifecycle of an actor.
    pub enum ActorStatus {
        /// Current.
        Live => "live",
        /// Absorbed by another actor (`merged_into`).
        Merged => "merged",
        /// Its sources went to several actors.
        Split => "split",
        /// No sources left (an undone split child, a pinned-out last source).
        Retired => "retired",
    }
}

api_enum! {
    /// Kind of client fingerprint (docs/06 §4.1), as the clustering engine names them.
    pub enum FingerprintKind {
        /// TLS client hello (JA3/JA4).
        TlsClient => "tls_client",
        /// SSH client (version string, key-exchange proposal).
        SshClient => "ssh_client",
        /// HTTP/2 settings.
        Http2Client => "http2_client",
        /// HTTP header order and casing.
        HttpHeaderOrder => "http_header_order",
        /// TCP options and window.
        TcpClient => "tcp_client",
        /// A tool's identifying traits.
        ToolIdentity => "tool_identity",
    }
}

api_enum! {
    /// Role of an actor in a campaign, from the furthest stage it reached.
    pub enum CampaignRole {
        /// No stage reported.
        Participant => "participant",
        /// Checked for the flaw.
        Scanner => "scanner",
        /// Triggered the exploit or delivered a payload.
        Exploiter => "exploiter",
        /// Executed the payload or worked interactively.
        Operator => "operator",
    }
}

impl CampaignRole {
    /// Role for a furthest stage (as `rsh-cluster` maps it).
    pub fn from_stage(stage: Option<AttackStage>) -> Self {
        match stage {
            None => CampaignRole::Participant,
            Some(AttackStage::Check) => CampaignRole::Scanner,
            Some(AttackStage::Trigger | AttackStage::PayloadDelivery) => CampaignRole::Exploiter,
            Some(AttackStage::Execution | AttackStage::Interactive) => CampaignRole::Operator,
        }
    }
}

api_enum! {
    /// What a campaign is organised around.
    pub enum ThemeKind {
        /// A vulnerability identifier.
        Vuln => "vuln",
        /// A payload or malware family.
        PayloadFamily => "payload_family",
        /// A payload hash or callback (digest of the evidence value).
        Artifact => "artifact",
    }
}

api_enum! {
    /// Pin direction.
    pub enum PinMode {
        /// Keep the two sources in the same actor.
        Together => "together",
        /// Keep the two sources in different actors.
        Apart => "apart",
    }
}

api_enum! {
    /// Kind of a timeline entry.
    pub enum TimelineKind {
        /// A source was first seen.
        FirstSeen => "first_seen",
        /// A session attributed to the actor.
        Session => "session",
        /// An analyst operation touched the actor.
        Operation => "operation",
    }
}

/// One client fingerprint carried by a source.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    /// Kind.
    pub kind: FingerprintKind,
    /// Value as computed by the sensor (opaque).
    pub value: String,
}

/// Everything known about one source (what the engine's profile is computed from). The
/// in-memory port stores these; an actor's page is their aggregate over its members.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceFacts {
    /// Source identifier (`ip:203.0.113.5`, `ssh:…`).
    pub source: String,
    /// First observation.
    pub first_seen: Timestamp,
    /// Last observation.
    pub last_seen: Timestamp,
    /// Source class.
    #[serde(default)]
    pub class: Option<SourceClass>,
    /// Addresses used.
    #[serde(default)]
    pub addresses: Vec<IpAddr>,
    /// Networks (CIDR text).
    #[serde(default)]
    pub networks: Vec<String>,
    /// Autonomous systems.
    #[serde(default)]
    pub autonomous_systems: Vec<u32>,
    /// Hosting classes (`residential_proxy`, `cloud`…).
    #[serde(default)]
    pub hosting: Vec<String>,
    /// Client fingerprints.
    #[serde(default)]
    pub fingerprints: Vec<Fingerprint>,
    /// Tools identified.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Decoys touched.
    #[serde(default)]
    pub decoys: Vec<String>,
    /// Products targeted.
    #[serde(default)]
    pub products: Vec<String>,
    /// Vulnerabilities attempted.
    #[serde(default)]
    pub vulns: Vec<String>,
    /// ATT&CK techniques observed.
    #[serde(default)]
    pub techniques: Vec<String>,
    /// Honeytokens handed to this source.
    #[serde(default)]
    pub honeytokens_taken: Vec<String>,
    /// Honeytokens this source used.
    #[serde(default)]
    pub honeytokens_used: Vec<String>,
    /// Linked threat-intelligence objects.
    #[serde(default)]
    pub intel_refs: Vec<String>,
    /// Sessions from this source.
    #[serde(default)]
    pub sessions: u64,
}

/// A value and how many of the actor's sources carry it.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ValueCount {
    /// Value.
    pub value: String,
    /// Sources carrying it.
    pub sources: u64,
}

/// A fingerprint and how many of the actor's sources carry it.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct FingerprintCount {
    /// Kind.
    pub kind: FingerprintKind,
    /// Value.
    pub value: String,
    /// Sources carrying it.
    pub sources: u64,
}

/// An actor as a list row.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ActorSummary {
    /// Identifier.
    pub id: ActorId,
    /// Analyst-given name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Lifecycle.
    pub status: ActorStatus,
    /// Current sources.
    pub source_count: u64,
    /// Sessions from its sources.
    pub sessions: u64,
    /// First observation of any source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<Timestamp>,
    /// Last observation of any source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Timestamp>,
    /// Source classes across sources.
    pub source_classes: Vec<SourceClass>,
    /// Addresses used (at most 50).
    pub addresses: Vec<IpAddr>,
    /// Vulnerabilities attempted.
    pub vulns: Vec<String>,
    /// Tools identified.
    pub tools: Vec<String>,
    /// ATT&CK techniques observed.
    pub techniques: Vec<String>,
    /// Decoys touched.
    pub decoys: Vec<String>,
    /// Confidence in the cluster's cohesion (0–1), from the engine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cohesion: Option<f64>,
    /// Automatic growth stopped at the review limit.
    pub review_required: bool,
    /// Notes.
    pub note_count: u64,
    /// The actor this one was merged into.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<ActorId>,
    /// Creation (processing time).
    pub created_at: Timestamp,
    /// Last change.
    pub updated_at: Timestamp,
    /// Revision (changes with every membership, name or note change).
    pub revision: u64,
    /// Entity tag to send in `If-Match`.
    pub etag: String,
}

/// One source of an actor.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct SourceView {
    /// Source identifier.
    pub source: String,
    /// First observation.
    pub first_seen: Timestamp,
    /// Last observation.
    pub last_seen: Timestamp,
    /// Class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<SourceClass>,
    /// Sessions.
    pub sessions: u64,
}

/// Infrastructure used by an actor.
#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct Infrastructure {
    /// Addresses.
    pub addresses: Vec<IpAddr>,
    /// Networks.
    pub networks: Vec<ValueCount>,
    /// Autonomous systems.
    pub autonomous_systems: Vec<u32>,
    /// Hosting classes.
    pub hosting: Vec<ValueCount>,
}

/// Honeytokens taken and reused by an actor.
#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct HoneytokenUse {
    /// Honeytokens handed to its sources.
    pub taken: Vec<String>,
    /// Honeytokens its sources used (reuse links sources near-certainly).
    pub reused: Vec<String>,
}

/// An analyst note.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NoteView {
    /// Author (principal identifier).
    pub author: String,
    /// Text.
    pub text: String,
    /// When.
    pub at: Timestamp,
    /// Operation that added it (undo removes it).
    pub op: ActorOpId,
}

/// Where an actor comes from and where it went.
#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct Lineage {
    /// The actor this one was merged into.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<ActorId>,
    /// The actor this one split from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_from: Option<ActorId>,
    /// Actors this one absorbed.
    pub absorbed: Vec<ActorId>,
}

/// A campaign an actor takes part in.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct CampaignRef {
    /// Campaign.
    pub id: CampaignId,
    /// The actor's role.
    pub role: CampaignRole,
    /// Still active.
    pub ongoing: bool,
}

/// One entry of an actor's timeline.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct TimelineEntry {
    /// When.
    pub at: Timestamp,
    /// Kind.
    pub kind: TimelineKind,
    /// One line.
    pub detail: String,
    /// Session, for session entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
    /// Operation, for operation entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<ActorOpId>,
}

/// A session attributed to an actor (compact).
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct SessionBrief {
    /// Session.
    pub id: SessionId,
    /// First event.
    pub started_at: Timestamp,
    /// Decoy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
    /// Source address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Application protocol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Vulnerabilities attributed.
    pub vulns: Vec<String>,
    /// Furthest stage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_stage: Option<AttackStage>,
    /// Severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

impl From<crate::modules::sessions::model::SessionSummary> for SessionBrief {
    fn from(s: crate::modules::sessions::model::SessionSummary) -> Self {
        Self {
            id: s.id,
            started_at: s.started_at,
            decoy_id: s.decoy_id,
            source_ip: s.source_ip,
            protocol: s.protocol,
            vulns: s.vulns,
            max_stage: s.max_stage,
            severity: s.severity,
        }
    }
}

/// The actor page (docs/05 §2.4): infrastructure, fingerprints, tools, decoys, timeline,
/// ATT&CK view, honeytokens, linked intelligence, lineage and notes.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ActorDetail {
    /// Summary (the list row).
    #[serde(flatten)]
    pub summary: ActorSummary,
    /// Sources (at most 500, most recent first).
    pub sources: Vec<SourceView>,
    /// More sources exist than listed.
    pub sources_truncated: bool,
    /// Infrastructure.
    pub infrastructure: Infrastructure,
    /// Client fingerprints, most shared first.
    pub fingerprints: Vec<FingerprintCount>,
    /// Tools, most shared first.
    pub tool_counts: Vec<ValueCount>,
    /// Decoys touched, most shared first.
    pub decoy_counts: Vec<ValueCount>,
    /// Products targeted.
    pub products: Vec<ValueCount>,
    /// ATT&CK view: techniques with the number of sources showing each.
    pub attack: Vec<ValueCount>,
    /// Honeytokens taken and reused.
    pub honeytokens: HoneytokenUse,
    /// Linked threat-intelligence objects.
    pub intel_refs: Vec<String>,
    /// Analyst notes, oldest first.
    pub notes: Vec<NoteView>,
    /// Lineage.
    pub lineage: Lineage,
    /// Campaigns.
    pub campaigns: Vec<CampaignRef>,
    /// Timeline, newest first (at most 100 entries).
    pub timeline: Vec<TimelineEntry>,
    /// Most recent sessions of the actor and the actors it absorbed (at most 20).
    pub recent_sessions: Vec<SessionBrief>,
    /// Sessions matching in the session store, when it knows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recent_sessions_total: Option<u64>,
}

/// What an analyst operation does. Mirrors `rsh_cluster::AnalystAction` (plus `undo`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnalystAction {
    /// Merge actors into `survivor`, which keeps its identifier.
    Merge {
        /// Surviving actor.
        survivor: ActorId,
        /// Absorbed actors.
        absorbed: Vec<ActorId>,
    },
    /// Move `sources` out of `actor` into a new actor; the two parts are kept apart.
    Split {
        /// The actor.
        actor: ActorId,
        /// Sources moved out.
        sources: Vec<String>,
        /// The new actor (set once applied).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_actor: Option<ActorId>,
        /// Name of the new actor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Keep two sources in the same actor (`b` joins `a`'s actor).
    PinTogether {
        /// Source of the actor named in the path.
        a: String,
        /// The other source.
        b: String,
    },
    /// Keep two sources in different actors (`b` leaves when they share one).
    PinApart {
        /// Source of the actor named in the path.
        a: String,
        /// The other source.
        b: String,
    },
    /// Name (or unname) an actor.
    Name {
        /// The actor.
        actor: ActorId,
        /// The name, `null` to clear.
        name: Option<String>,
    },
    /// Add a note to an actor.
    Annotate {
        /// The actor.
        actor: ActorId,
        /// The note.
        note: String,
    },
    /// Undo an earlier operation.
    Undo {
        /// The operation undone.
        op: ActorOpId,
    },
}

impl AnalystAction {
    /// Wire name of the kind.
    pub fn kind(&self) -> &'static str {
        match self {
            AnalystAction::Merge { .. } => "merge",
            AnalystAction::Split { .. } => "split",
            AnalystAction::PinTogether { .. } => "pin_together",
            AnalystAction::PinApart { .. } => "pin_apart",
            AnalystAction::Name { .. } => "name",
            AnalystAction::Annotate { .. } => "annotate",
            AnalystAction::Undo { .. } => "undo",
        }
    }
}

/// Wire names of [`AnalystAction`] kinds (filter vocabulary).
pub const ACTION_KINDS: &[&str] = &[
    "merge",
    "split",
    "pin_together",
    "pin_apart",
    "name",
    "annotate",
    "undo",
];

/// How an operation was undone.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct UndoInfo {
    /// The undo operation.
    pub op: ActorOpId,
    /// Author.
    pub author: String,
    /// Reason.
    pub reason: String,
    /// When.
    pub at: Timestamp,
}

/// A recorded analyst operation (mirrors `rsh_cluster::OpRecord`).
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ActorOperation {
    /// Identifier.
    pub id: ActorOpId,
    /// When.
    pub at: Timestamp,
    /// Author (principal identifier).
    pub author: String,
    /// Reason given.
    pub reason: String,
    /// What was asked.
    pub action: AnalystAction,
    /// Actors it changed.
    pub actors: Vec<ActorId>,
    /// In force (not undone, and not itself an undo).
    pub active: bool,
    /// Set once undone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undone: Option<UndoInfo>,
}

/// The answer to an analyst operation.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct OperationResult {
    /// Operations recorded, in order.
    pub operations: Vec<ActorOperation>,
    /// Actors as they are now: the actor named in the path first, then the others changed.
    pub actors: Vec<ActorSummary>,
}

/// A campaign theme.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CampaignTheme {
    /// Kind.
    pub kind: ThemeKind,
    /// Value (vulnerability, family, digest).
    pub value: String,
}

/// A pause that ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Resumption {
    /// Last activity before the pause.
    pub quiet_from: Timestamp,
    /// Activity that resumed the campaign.
    pub resumed_at: Timestamp,
    /// Length of the pause, seconds.
    pub quiet_secs: u64,
}

/// An actor's part in a campaign.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct CampaignActorView {
    /// The actor (sources whose actor is unknown have none).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorId>,
    /// The actor's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Role from the furthest stage reached.
    pub role: CampaignRole,
    /// Contains the campaign's first participant.
    pub originator: bool,
    /// Its sources in the campaign.
    pub sources: Vec<String>,
    /// First activity.
    pub first: Timestamp,
    /// Last activity.
    pub last: Timestamp,
}

/// A campaign as a list row.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct CampaignSummary {
    /// Identifier.
    pub id: CampaignId,
    /// Still active (no `end`).
    pub ongoing: bool,
    /// First activity.
    pub start: Timestamp,
    /// Last activity, once ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
    /// Last activity.
    pub last_seen: Timestamp,
    /// Themes.
    pub themes: Vec<CampaignTheme>,
    /// Vulnerabilities targeted.
    pub vulns: Vec<String>,
    /// Products targeted.
    pub products: Vec<String>,
    /// Tools seen.
    pub tools: Vec<String>,
    /// Techniques seen.
    pub techniques: Vec<String>,
    /// Current actors taking part.
    pub actor_ids: Vec<ActorId>,
    /// Actors taking part.
    pub actor_count: u64,
    /// Sources taking part.
    pub source_count: u64,
}

/// A campaign as the analyst sees it (mirrors `rsh_cluster::CampaignView`).
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Campaign {
    /// Summary.
    #[serde(flatten)]
    pub summary: CampaignSummary,
    /// Decoy groups touched.
    pub decoy_groups: Vec<String>,
    /// Actors and their roles, with sources mapped to their current actors.
    pub actors: Vec<CampaignActorView>,
    /// Pauses that ended.
    pub resumptions: Vec<Resumption>,
    /// Participants not tracked (engine cap).
    pub participants_dropped: u64,
}

/// `PATCH /actors/{id}`: name and/or annotate.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateActor {
    /// New name (1–200 characters); `null` clears it; absent leaves it.
    #[serde(default, deserialize_with = "present")]
    pub name: Option<Option<String>>,
    /// A note to add (1–4000 characters).
    #[serde(default)]
    pub note: Option<String>,
    /// Why (1–1000 characters), recorded with each operation.
    pub reason: String,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// `POST /actors/{id}/merge`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MergeActors {
    /// Actors absorbed into the one named in the path (1–50, live, distinct).
    pub actors: Vec<ActorId>,
    /// Why (1–1000 characters).
    pub reason: String,
}

/// `POST /actors/{id}/split`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SplitActor {
    /// Sources moved to a new actor: a non-empty proper subset of the members (at most 1000).
    pub sources: Vec<String>,
    /// Name of the new actor.
    #[serde(default)]
    pub name: Option<String>,
    /// Why (1–1000 characters).
    pub reason: String,
}

/// `POST /actors/{id}/pins`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PinSources {
    /// Together or apart.
    pub mode: PinMode,
    /// A source of the actor named in the path.
    pub a: String,
    /// The other source.
    pub b: String,
    /// Why (1–1000 characters).
    pub reason: String,
}

/// `POST /actor-operations/{op}/undo`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UndoOperation {
    /// Why (1–1000 characters).
    pub reason: String,
}

/// Extra parameters of `listActors`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActorListParams {
    /// Also list merged, split and retired actors (default: live actors only).
    #[serde(default)]
    pub include_retired: Option<bool>,
}

/// Checks free text: `min..=max` characters, no control characters except newline and tab
/// when `multiline`.
pub fn check_text(
    field: &str,
    value: &str,
    min: usize,
    max: usize,
    multiline: bool,
) -> Result<(), ApiError> {
    let n = value.chars().count();
    if n < min || n > max || (min > 0 && value.trim().is_empty()) {
        return Err(ApiError::invalid_field(
            field,
            format!("{min} to {max} characters, not blank"),
        ));
    }
    let bad = value
        .chars()
        .any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\t')));
    if bad {
        return Err(ApiError::invalid_field(
            field,
            "control characters are not allowed",
        ));
    }
    Ok(())
}

/// Checks a source identifier: 1–256 bytes of visible ASCII.
pub fn check_source(field: &str, value: &str) -> Result<(), ApiError> {
    if value.is_empty() || value.len() > MAX_SOURCE || !value.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::invalid_field(
            field,
            "1 to 256 visible ASCII characters",
        ));
    }
    Ok(())
}
