//! The state-store entities (docs/05 §7). One table each; `jsonb` only for documents whose
//! shape is open (persona descriptors, desired-state documents, link evidence, integration
//! settings, saved queries, matchers, trip details).

use ipnet::IpNet;
use rsh_core::event::SealedSecret;
use rsh_core::fleet::DesiredState;
use rsh_core::ids::{Id, kind as core};
use rsh_core::{ExposureClass, Severity, Timestamp};

use super::entity::{entity, kinds, vocab};
use super::table::Check;
use super::value::Doc;

/// Identifier kinds owned by the state store.
pub mod kind {
    use super::kinds;

    kinds! {
        /// A version of a product profile bundle.
        ProfileVersion => "prv",
        /// A vulnerability pack.
        VulnPack => "vpk",
        /// A link between two decoys (breadcrumbs, reused credentials…).
        DecoyLink => "dlk",
        /// A desired-state document.
        DesiredStateDoc => "dsd",
        /// A link from an actor to evidence-backed attributes.
        ActorLink => "alk",
        /// A honeytoken trip.
        TokenTrip => "trp",
        /// An item attached to a case.
        CaseItem => "cit",
        /// A threat-intelligence feed.
        Feed => "fed",
        /// An indicator published in a feed.
        Indicator => "ind",
        /// A suppression or mute rule.
        SuppressionRule => "sup",
        /// A console user.
        User => "usr",
        /// A role granted to a user.
        RoleGrant => "rgr",
        /// A named grant (clear-text passwords, live twin access…).
        NamedGrant => "ngr",
        /// An API key.
        ApiKey => "key",
        /// An outbound integration (SIEM, ticketing, chat…).
        Integration => "itg",
        /// A saved search.
        SavedSearch => "svs",
        /// A two-person approval.
        Approval => "apr",
        /// A stored object (capture, body, artifact) known to the state store.
        ObjectRecord => "obj",
        /// An erasure request.
        ErasureRequest => "era",
        /// A setting.
        Setting => "set",
    }
}

/// Identifier of a user.
pub type UserId = Id<kind::User>;

vocab! {
    /// Lifecycle of a profile version (R1: only verified bundles are deployed).
    pub enum ProfileStatus {
        /// Being written.
        Draft => "draft",
        /// Verified against a reference system.
        Verified => "verified",
        /// Deployed somewhere.
        Active => "active",
        /// No longer deployable.
        Retired => "retired",
    }
}

vocab! {
    /// State of a sensor.
    pub enum SensorStatus {
        /// Registered, never seen.
        Pending => "pending",
        /// Reporting.
        Online => "online",
        /// Silent.
        Offline => "offline",
        /// Decommissioned.
        Retired => "retired",
    }
}

vocab! {
    /// State of a decoy.
    pub enum DecoyStatus {
        /// Being prepared.
        Draft => "draft",
        /// Serving.
        Deployed => "deployed",
        /// Temporarily off.
        Paused => "paused",
        /// Decommissioned.
        Retired => "retired",
    }
}

vocab! {
    /// State of a desired-state document.
    pub enum DesiredStatus {
        /// Being edited.
        Draft => "draft",
        /// Approved, not yet pushed.
        Approved => "approved",
        /// The document nodes run.
        Active => "active",
        /// Replaced by a newer generation.
        Superseded => "superseded",
    }
}

vocab! {
    /// State of a campaign.
    pub enum CampaignStatus {
        /// Ongoing.
        Active => "active",
        /// Quiet for a while.
        Dormant => "dormant",
        /// Closed by an analyst.
        Closed => "closed",
    }
}

vocab! {
    /// State of a honeytoken.
    pub enum TokenState {
        /// Planted, never used.
        Planted => "planted",
        /// Used at least once.
        Tripped => "tripped",
        /// Withdrawn.
        Retired => "retired",
    }
}

vocab! {
    /// State of an alert.
    pub enum AlertStatus {
        /// New.
        Open => "open",
        /// Someone is on it.
        Acknowledged => "acknowledged",
        /// Done.
        Resolved => "resolved",
        /// Matched a suppression rule.
        Suppressed => "suppressed",
    }
}

vocab! {
    /// State of a case.
    pub enum CaseStatus {
        /// Opened.
        Open => "open",
        /// Under investigation.
        Investigating => "investigating",
        /// Closed (evidence kept for the legal period).
        Closed => "closed",
    }
}

vocab! {
    /// What a case item points at.
    pub enum CaseItemKind {
        /// An event (by store key).
        Event => "event",
        /// A session.
        Session => "session",
        /// A stored object (by SHA-256).
        Object => "object",
        /// An alert.
        Alert => "alert",
        /// An actor.
        Actor => "actor",
        /// An indicator.
        Indicator => "indicator",
        /// A free-text note.
        Note => "note",
    }
}

vocab! {
    /// Traffic Light Protocol marking of a feed.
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

vocab! {
    /// Kind of rule.
    pub enum RuleKind {
        /// Matching alerts are created suppressed.
        Suppress => "suppress",
        /// Matching notifications are not sent.
        Mute => "mute",
    }
}

vocab! {
    /// Console roles (docs/05 §4).
    pub enum Role {
        /// Read-only console.
        Viewer => "viewer",
        /// Triage and investigation.
        Analyst => "analyst",
        /// Intelligence and publication.
        Intel => "intel",
        /// Detection rules.
        Detection => "detection",
        /// Deception design and deployment.
        Deception => "deception",
        /// Administration.
        Admin => "admin",
        /// Read-only access to the audit log.
        Auditor => "auditor",
    }
}

vocab! {
    /// State of a two-person approval.
    pub enum ApprovalStatus {
        /// Waiting for a second person.
        Pending => "pending",
        /// Approved.
        Approved => "approved",
        /// Rejected.
        Rejected => "rejected",
        /// Expired before a decision.
        Expired => "expired",
        /// Withdrawn by the requester.
        Cancelled => "cancelled",
    }
}

vocab! {
    /// Which bucket an object lives in.
    pub enum ObjectKind {
        /// Packet captures and raw streams.
        Capture => "capture",
        /// Request and response bodies, fetched artifacts.
        Artifact => "artifact",
        /// Malware samples.
        Sample => "sample",
        /// Profile bundles.
        Profile => "profile",
    }
}

vocab! {
    /// State of an erasure request.
    pub enum ErasureStatus {
        /// Recorded.
        Pending => "pending",
        /// Done (see the report).
        Completed => "completed",
        /// Failed (see the report); safe to re-run.
        Failed => "failed",
    }
}

entity! {
    /// A persona: the fictional identity of a host. The descriptor is the persona document
    /// consumed by the protocol crates.
    pub struct Persona {
        table: "personas",
        id: core::Persona,
        fields: {
            /// Unique name.
            name: String,
            /// Free text.
            description: Option<String>,
            /// Persona descriptor (open shape, owned by the engines).
            descriptor: serde_json::Value,
        },
        unique: [["name"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A version of a product profile bundle (content-addressed in the profiles bucket).
    pub struct ProfileVersion {
        table: "profile_versions",
        id: kind::ProfileVersion,
        fields: {
            /// Profile name (`fortinet-fortigate`).
            profile: String,
            /// Version label (`7.2.4`).
            version: String,
            /// SHA-256 of the bundle.
            bundle_sha256: String,
            /// Lifecycle.
            status: ProfileStatus,
            /// Where the evidence was captured (R1), when verified.
            verified_against: Option<String>,
            /// Notes.
            notes: Option<String>,
        },
        unique: [["profile", "version"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A vulnerability pack.
    pub struct VulnPack {
        table: "vuln_packs",
        id: kind::VulnPack,
        fields: {
            /// Name.
            name: String,
            /// Version.
            version: String,
            /// Vulnerabilities covered (`CVE-…`).
            cves: Vec<String>,
            /// SHA-256 of the pack.
            bundle_sha256: String,
            /// Whether decoys may load it.
            enabled: bool,
        },
        unique: [["name", "version"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// An edge sensor.
    pub struct Sensor {
        table: "sensors",
        id: core::Sensor,
        fields: {
            /// Unique name.
            name: String,
            /// Site.
            site: Option<String>,
            /// Management address.
            address: Option<IpNet>,
            /// State.
            status: SensorStatus,
            /// Software version reported.
            software_version: Option<String>,
            /// Last report.
            last_seen: Option<Timestamp>,
            /// Labels.
            labels: Vec<String>,
        },
        unique: [["name"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A decoy: a persona plus profiles, reachable on an address.
    pub struct Decoy {
        table: "decoys",
        id: core::Decoy,
        fields: {
            /// Unique name.
            name: String,
            /// Sensor that exposes it.
            sensor_id: Option<Id<core::Sensor>>,
            /// Persona.
            persona_id: Id<core::Persona>,
            /// Profile version served.
            profile_version_id: Option<Id<kind::ProfileVersion>>,
            /// Exposure class.
            exposure: ExposureClass,
            /// State.
            status: DecoyStatus,
            /// Address.
            address: Option<IpNet>,
        },
        unique: [["name"]],
        references: [
            ("sensor_id", "sensors"),
            ("persona_id", "personas"),
            ("profile_version_id", "profile_versions"),
        ],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A link between two decoys.
    pub struct DecoyLink {
        table: "decoy_links",
        id: kind::DecoyLink,
        fields: {
            /// From.
            from_decoy: Id<core::Decoy>,
            /// To.
            to_decoy: Id<core::Decoy>,
            /// Relation (`breadcrumb`, `credential_reuse`…).
            relation: String,
            /// Note.
            note: Option<String>,
        },
        unique: [["from_decoy", "to_decoy", "relation"]],
        references: [("from_decoy", "decoys"), ("to_decoy", "decoys")],
        checks: [Check::Distinct("from_decoy", "to_decoy")],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A desired-state document (one per generation), with its history.
    pub struct DesiredStateDoc {
        table: "desired_state_documents",
        id: kind::DesiredStateDoc,
        fields: {
            /// Generation (unique, increasing).
            generation: i64,
            /// Lifecycle.
            status: DesiredStatus,
            /// The document.
            document: Doc<DesiredState>,
            /// Who approved it.
            approved_by: Option<UserId>,
        },
        unique: [["generation"]],
        references: [("approved_by", "users")],
        checks: [],
        indexes: [["status"]],
        soft_delete: false,
        history: true,
    }
}

entity! {
    /// An actor: a cluster of sources.
    pub struct Actor {
        table: "actors",
        id: core::Actor,
        fields: {
            /// Label.
            label: String,
            /// Summary.
            summary: Option<String>,
            /// Clustering confidence, 0–1.
            confidence: f64,
            /// First activity.
            first_seen: Timestamp,
            /// Last activity.
            last_seen: Timestamp,
            /// Tags.
            tags: Vec<String>,
        },
        unique: [],
        references: [],
        checks: [],
        indexes: [["last_seen"]],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A campaign.
    pub struct Campaign {
        table: "campaigns",
        id: core::Campaign,
        fields: {
            /// Unique name.
            name: String,
            /// State.
            status: CampaignStatus,
            /// Summary.
            summary: Option<String>,
            /// First activity.
            first_seen: Timestamp,
            /// Last activity.
            last_seen: Timestamp,
            /// Tags.
            tags: Vec<String>,
        },
        unique: [["name"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A link from an actor to something it is tied to, with the evidence.
    pub struct ActorLink {
        table: "actor_links",
        id: kind::ActorLink,
        fields: {
            /// Actor.
            actor_id: Id<core::Actor>,
            /// Kind of target (`source`, `campaign`, `credential`, `artifact`, `tool`…).
            target_kind: String,
            /// Target (address, identifier, hash…).
            target: String,
            /// Relation.
            relation: String,
            /// Confidence, 0–1.
            confidence: f64,
            /// Evidence items (open shape).
            evidence: serde_json::Value,
        },
        unique: [["actor_id", "target_kind", "target", "relation"]],
        references: [("actor_id", "actors")],
        checks: [],
        indexes: [["target_kind", "target"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A honeytoken. The token value itself is never stored: only a keyed fingerprint.
    pub struct Honeytoken {
        table: "honeytokens",
        id: core::Honeytoken,
        fields: {
            /// Kind (`aws_key`, `document`, `credential`, `dns`…).
            kind: String,
            /// Label.
            label: String,
            /// Decoy it is planted on.
            decoy_id: Option<Id<core::Decoy>>,
            /// Where it is planted.
            placement: Option<String>,
            /// Keyed hash of the token value (`SecretBox::keyed_hash`).
            fingerprint: String,
            /// State.
            state: TokenState,
        },
        unique: [["fingerprint"]],
        references: [("decoy_id", "decoys")],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A honeytoken trip.
    pub struct TokenTrip {
        table: "honeytoken_trips",
        id: kind::TokenTrip,
        fields: {
            /// Token.
            token_id: Id<core::Honeytoken>,
            /// When.
            tripped_at: Timestamp,
            /// From where.
            source_ip: Option<IpNet>,
            /// Event that recorded it.
            event_key: Option<String>,
            /// Details (open shape: depends on the token kind).
            detail: serde_json::Value,
        },
        unique: [],
        references: [("token_id", "honeytokens")],
        checks: [],
        indexes: [["tripped_at"]],
        later_indexes: [["created_at", "id"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// An alert, with its history.
    pub struct Alert {
        table: "alerts",
        id: core::Alert,
        fields: {
            /// Rule that raised it.
            rule: String,
            /// Severity.
            severity: Severity,
            /// State.
            status: AlertStatus,
            /// Title.
            title: String,
            /// Summary.
            summary: Option<String>,
            /// Source address.
            source_ip: Option<IpNet>,
            /// Session.
            session_id: Option<String>,
            /// Actor.
            actor_id: Option<Id<core::Actor>>,
            /// Case.
            case_id: Option<Id<core::Case>>,
            /// First occurrence.
            first_seen: Timestamp,
            /// Last occurrence.
            last_seen: Timestamp,
            /// Occurrences folded into it.
            occurrences: i64,
            /// Assignee.
            assignee: Option<UserId>,
        },
        unique: [],
        references: [("actor_id", "actors"), ("case_id", "cases"), ("assignee", "users")],
        checks: [],
        indexes: [["status"], ["rule"], ["last_seen"]],
        soft_delete: false,
        history: true,
    }
}

entity! {
    /// A case, with its history.
    pub struct Case {
        table: "cases",
        id: core::Case,
        fields: {
            /// Title.
            title: String,
            /// State.
            status: CaseStatus,
            /// Severity.
            severity: Severity,
            /// Summary.
            summary: Option<String>,
            /// Assignee.
            assignee: Option<UserId>,
            /// Legal hold: evidence is exempt from retention while set.
            legal_hold: bool,
            /// When closed.
            closed_at: Option<Timestamp>,
            /// Evidence kept until (closure plus the legal period).
            retain_until: Option<Timestamp>,
        },
        unique: [],
        references: [("assignee", "users")],
        checks: [],
        indexes: [["status"]],
        soft_delete: true,
        history: true,
    }
}

entity! {
    /// An item attached to a case.
    pub struct CaseItem {
        table: "case_items",
        id: kind::CaseItem,
        fields: {
            /// Case.
            case_id: Id<core::Case>,
            /// What it points at.
            item_kind: CaseItemKind,
            /// Reference (event key, session id, SHA-256…).
            item_ref: String,
            /// Note.
            note: Option<String>,
            /// SHA-256 sealing the item's content when attached.
            sha256: Option<String>,
            /// Who attached it.
            added_by: Option<UserId>,
        },
        unique: [],
        references: [("case_id", "cases"), ("added_by", "users")],
        checks: [],
        indexes: [["item_kind", "item_ref"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A threat-intelligence feed.
    pub struct Feed {
        table: "feeds",
        id: kind::Feed,
        fields: {
            /// Unique name.
            name: String,
            /// Format (`stix21`, `misp`, `csv`…).
            format: String,
            /// Audience.
            audience: String,
            /// Marking.
            tlp: Tlp,
            /// Whether it is published.
            enabled: bool,
        },
        unique: [["name"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// An indicator published in a feed.
    pub struct Indicator {
        table: "published_indicators",
        id: kind::Indicator,
        fields: {
            /// Feed.
            feed_id: Id<kind::Feed>,
            /// Type (`ipv4`, `sha256`, `url`, `ja4`…).
            indicator_type: String,
            /// Value.
            value: String,
            /// Confidence, 0–1.
            confidence: Option<f64>,
            /// First published.
            first_published: Timestamp,
            /// Expiry.
            expires_at: Option<Timestamp>,
            /// Withdrawn.
            withdrawn_at: Option<Timestamp>,
        },
        unique: [["feed_id", "indicator_type", "value"]],
        references: [("feed_id", "feeds")],
        checks: [],
        indexes: [["value"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A suppression or mute rule.
    pub struct SuppressionRule {
        table: "suppression_rules",
        id: kind::SuppressionRule,
        fields: {
            /// Kind.
            kind: RuleKind,
            /// Name.
            name: String,
            /// Matcher document (an events filter; open shape).
            matcher: serde_json::Value,
            /// Why.
            reason: String,
            /// Expiry.
            expires_at: Option<Timestamp>,
            /// Author.
            created_by: Option<UserId>,
            /// Whether it applies.
            enabled: bool,
        },
        unique: [],
        references: [("created_by", "users")],
        checks: [],
        indexes: [["kind"]],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A console user.
    pub struct User {
        table: "users",
        id: kind::User,
        fields: {
            /// Unique login.
            username: String,
            /// Display name.
            display_name: Option<String>,
            /// E-mail.
            email: Option<String>,
            /// Whether the account is disabled.
            disabled: bool,
            /// Identity provider (`oidc`, `local`…).
            auth_provider: String,
            /// Subject at the provider.
            external_id: Option<String>,
        },
        unique: [["username"], ["auth_provider", "external_id"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A role granted to a user.
    pub struct RoleGrant {
        table: "role_grants",
        id: kind::RoleGrant,
        fields: {
            /// User.
            user_id: UserId,
            /// Role.
            role: Role,
            /// Granted by.
            granted_by: Option<UserId>,
        },
        unique: [["user_id", "role"]],
        references: [("user_id", "users"), ("granted_by", "users")],
        checks: [],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A named grant (docs/05 §4 ○), possibly time-boxed and tied to an approval.
    pub struct NamedGrant {
        table: "named_grants",
        id: kind::NamedGrant,
        fields: {
            /// User.
            user_id: UserId,
            /// Grant name (`credentials.clear_text`…).
            grant_name: String,
            /// Granted by.
            granted_by: Option<UserId>,
            /// Approval that allowed it.
            approval_id: Option<Id<kind::Approval>>,
            /// Expiry.
            expires_at: Option<Timestamp>,
        },
        unique: [["user_id", "grant_name"]],
        references: [
            ("user_id", "users"),
            ("granted_by", "users"),
            ("approval_id", "approvals"),
        ],
        checks: [],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// An API key. Only a prefix (for lookup) and a SHA-256 of the secret are stored.
    pub struct ApiKey {
        table: "api_keys",
        id: kind::ApiKey,
        fields: {
            /// Owner.
            user_id: UserId,
            /// Label.
            name: String,
            /// Public lookup prefix.
            prefix: String,
            /// SHA-256 of the secret part, hexadecimal.
            key_hash: String,
            /// Scopes.
            scopes: Vec<String>,
            /// Expiry.
            expires_at: Option<Timestamp>,
            /// Last use.
            last_used_at: Option<Timestamp>,
            /// Revocation.
            revoked_at: Option<Timestamp>,
        },
        unique: [["prefix"]],
        references: [("user_id", "users")],
        checks: [],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// An outbound integration. Secrets are sealed by the rsh-core `SecretBox`.
    pub struct Integration {
        table: "integrations",
        id: kind::Integration,
        fields: {
            /// Kind (`syslog`, `webhook`, `jira`…).
            kind: String,
            /// Unique name.
            name: String,
            /// Settings (open shape per kind; no secrets).
            config: serde_json::Value,
            /// Sealed secret.
            secret: Option<Doc<SealedSecret>>,
            /// Whether it is used.
            enabled: bool,
        },
        unique: [["name"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A saved search.
    pub struct SavedSearch {
        table: "saved_searches",
        id: kind::SavedSearch,
        fields: {
            /// Owner.
            owner_id: UserId,
            /// Name.
            name: String,
            /// Query document (`events::SearchQuery` or `AggregateQuery` as JSON).
            query: serde_json::Value,
            /// Visible to everyone.
            shared: bool,
        },
        unique: [["owner_id", "name"]],
        references: [("owner_id", "users")],
        checks: [],
        indexes: [],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// A two-person approval: the decider must differ from the requester.
    pub struct Approval {
        table: "approvals",
        id: kind::Approval,
        fields: {
            /// Action (`exposure.change`, `grant.clear_text`…).
            action: String,
            /// Subject (identifier of the object acted on).
            subject: String,
            /// Why.
            reason: String,
            /// Requester.
            requested_by: UserId,
            /// State.
            status: ApprovalStatus,
            /// Decider.
            decided_by: Option<UserId>,
            /// Decision time.
            decided_at: Option<Timestamp>,
            /// Expiry of the request.
            expires_at: Timestamp,
            /// What will be done when approved (open shape).
            payload: serde_json::Value,
        },
        unique: [],
        references: [("requested_by", "users"), ("decided_by", "users")],
        checks: [Check::Distinct("requested_by", "decided_by")],
        indexes: [["status"]],
        soft_delete: false,
        history: true,
    }
}

entity! {
    /// A stored object known to the state store (for retention and legal hold).
    pub struct ObjectRecord {
        table: "objects",
        id: kind::ObjectRecord,
        fields: {
            /// Bucket kind.
            kind: ObjectKind,
            /// SHA-256, hexadecimal.
            sha256: String,
            /// Size, bytes.
            size: i64,
            /// Session it was captured in.
            session_id: Option<String>,
            /// Highest severity of the activity it records.
            severity: Option<Severity>,
            /// Flagged by an analyst or a rule: kept past the capture retention.
            flagged: bool,
            /// Legal hold.
            legal_hold: bool,
            /// Source address of the session (for erasure).
            source_ip: Option<IpNet>,
        },
        unique: [["kind", "sha256"]],
        references: [],
        checks: [],
        indexes: [["sha256"], ["session_id"], ["source_ip"]],
        later_indexes: [["created_at", "id"]],
        soft_delete: true,
        history: false,
    }
}

entity! {
    /// An erasure request (privacy), with its report.
    pub struct ErasureRequest {
        table: "erasure_requests",
        id: kind::ErasureRequest,
        fields: {
            /// Network whose data is erased.
            subject: IpNet,
            /// Requester.
            requested_by: Option<UserId>,
            /// Why.
            reason: String,
            /// State.
            status: ErasureStatus,
            /// Report of the last run (counts per store).
            report: serde_json::Value,
            /// Completion.
            completed_at: Option<Timestamp>,
        },
        unique: [],
        references: [("requested_by", "users")],
        checks: [],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A setting.
    pub struct Setting {
        table: "settings",
        id: kind::Setting,
        fields: {
            /// Unique key.
            key: String,
            /// Value.
            value: serde_json::Value,
        },
        unique: [["key"]],
        references: [],
        checks: [],
        indexes: [],
        soft_delete: false,
        history: false,
    }
}

/// Every entity table, in an order where referenced tables come first.
pub fn tables() -> Vec<&'static super::table::TableSpec> {
    use super::entity::Entity;
    vec![
        User::TABLE,
        Persona::TABLE,
        ProfileVersion::TABLE,
        VulnPack::TABLE,
        Sensor::TABLE,
        Decoy::TABLE,
        DecoyLink::TABLE,
        DesiredStateDoc::TABLE,
        Actor::TABLE,
        Campaign::TABLE,
        ActorLink::TABLE,
        Honeytoken::TABLE,
        TokenTrip::TABLE,
        Case::TABLE,
        Alert::TABLE,
        CaseItem::TABLE,
        Feed::TABLE,
        Indicator::TABLE,
        SuppressionRule::TABLE,
        RoleGrant::TABLE,
        Approval::TABLE,
        NamedGrant::TABLE,
        ApiKey::TABLE,
        Integration::TABLE,
        SavedSearch::TABLE,
        ObjectRecord::TABLE,
        ErasureRequest::TABLE,
        Setting::TABLE,
    ]
}

/// Every table: the entity tables of migration 0002 ([`tables`]) followed by those added
/// later (the pipeline tables of migration 0003, [`super::pipeline::tables`], and the intake
/// tables of migration 0004, [`super::pipeline::intake_tables`]) and the recording tables of
/// migration 0007 ([`super::recording::tables`]).
pub fn all_tables() -> Vec<&'static super::table::TableSpec> {
    let mut all = tables();
    all.extend(super::pipeline::tables());
    all.extend(super::pipeline::intake_tables());
    all.extend(super::recording::tables());
    all
}

/// The table named `name`.
pub fn table(name: &str) -> Option<&'static super::table::TableSpec> {
    all_tables().into_iter().find(|t| t.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_point_backwards_and_at_known_tables() {
        let all = tables();
        for (i, t) in all.iter().enumerate() {
            for (col, target) in t.references {
                let j = all
                    .iter()
                    .position(|x| x.name == *target)
                    .unwrap_or_else(|| panic!("{}.{col} -> unknown {target}", t.name));
                assert!(
                    j < i || *target == t.name,
                    "{} references {target} declared later",
                    t.name
                );
                assert!(t.column_index(col).is_some(), "{}.{col}", t.name);
            }
            for cols in t.later_indexes {
                for c in *cols {
                    assert!(t.column_type(c).is_some(), "{}.{c}", t.name);
                }
            }
            for u in t.unique.iter().chain(t.indexes.iter()) {
                for c in *u {
                    assert!(t.column_type(c).is_some(), "{}.{c}", t.name);
                }
            }
            assert!(crate::config::is_identifier(t.name));
            for c in t.columns {
                assert!(
                    crate::config::is_identifier(c.name),
                    "{}.{}",
                    t.name,
                    c.name
                );
                assert!(
                    !super::super::table::META_COLUMNS
                        .iter()
                        .any(|(m, _)| *m == c.name),
                    "{}.{} shadows a metadata column",
                    t.name,
                    c.name
                );
            }
        }
        let mut names: Vec<_> = all.iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
    }
}
