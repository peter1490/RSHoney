//! Shapes of the cases module.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use rsh_core::vocab::Severity;
use rsh_core::{CaseId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::ids::{CaseItemId, EvidenceExportId, NoteId};
use crate::modules::admin::settings::AlertSessionCoverage;
use crate::list::FieldSet;
use crate::macros::api_enum;

api_enum! {
    /// State of a case.
    pub enum CaseStatus {
        /// Opened, nobody on it yet.
        Open => "open",
        /// Being worked.
        Investigating => "investigating",
        /// Done.
        Closed => "closed",
    }
}

api_enum! {
    /// What an item attached to a case is.
    pub enum CaseItemKind {
        /// An alert (`alr_…`).
        Alert => "alert",
        /// A session (`ses_…`).
        Session => "session",
        /// An artifact (its SHA-256).
        Artifact => "artifact",
        /// A honeytoken trip (`trp_…`).
        TokenTrip => "token_trip",
        /// A note written in the case.
        Note => "note",
    }
}

/// Most items in a case.
pub const MAX_ITEMS: usize = 2000;
/// Most timeline entries kept (oldest dropped first, flagged by `timeline_truncated`).
pub const MAX_TIMELINE: usize = 5000;

/// An item attached to a case.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseItem {
    /// Identifier.
    pub id: CaseItemId,
    /// Kind.
    pub kind: CaseItemKind,
    /// Referenced object (alerts, sessions, artifacts, token trips).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// Note identifier (notes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_id: Option<NoteId>,
    /// Note text, or a comment on the reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Who attached it.
    pub added_by: String,
    /// When.
    pub added_at: Timestamp,
    /// For an alert that lists only some of its sessions: how many it has, at least.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions_total: Option<u64>,
}

/// One timeline entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseTimelineEntry {
    /// When.
    pub at: Timestamp,
    /// Who (principal, or `system:<case tool>` for synchronised changes).
    pub by: String,
    /// What (`opened`, `status`, `assigned`, `item_added`, `evidence_exported`, `synced`…).
    pub action: String,
    /// Detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The link to the external case tool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExternalLink {
    /// Case tool.
    pub system: String,
    /// Key of the case there.
    pub key: String,
    /// Link to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Last synchronisation.
    pub synced_at: Timestamp,
}

/// A legal hold: the case's evidence is exempt from retention and erasure until two
/// administrators lift it (docs/06 §8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LegalHold {
    /// Who set it.
    pub set_by: String,
    /// When.
    pub set_at: Timestamp,
    /// Why.
    pub reason: String,
}

/// The body of `holdCase`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewLegalHold {
    /// Why the evidence must be kept (1–1000 characters).
    pub reason: String,
}

/// A case.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Identifier.
    pub id: CaseId,
    /// Title.
    pub title: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// State.
    pub status: CaseStatus,
    /// Severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Assignee (`user:<subject>` or `team:<name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// Tags.
    #[serde(default)]
    pub tags: BTreeSet<String>,
    /// Attached alerts, sessions, artifacts, token trips and notes.
    #[serde(default)]
    pub items: Vec<CaseItem>,
    /// What happened, oldest first.
    #[serde(default)]
    pub timeline: Vec<CaseTimelineEntry>,
    /// Whether old timeline entries were dropped.
    #[serde(default)]
    pub timeline_truncated: bool,
    /// Link to the external case tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalLink>,
    /// Resolution (closed cases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    /// Closing time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<Timestamp>,
    /// Evidence of a closed case is kept until this: the closure plus the legal period of the
    /// retention settings (`case_legal_days`) at the time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_until: Option<Timestamp>,
    /// Legal hold, when one is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_hold: Option<LegalHold>,
    /// Creator.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last changer.
    pub updated_by: String,
    /// Last change.
    pub updated_at: Timestamp,
}

impl Case {
    /// Appends a timeline entry, dropping the oldest beyond [`MAX_TIMELINE`].
    pub fn record(&mut self, at: Timestamp, by: &str, action: &str, detail: Option<String>) {
        self.timeline.push(CaseTimelineEntry {
            at,
            by: by.to_owned(),
            action: action.to_owned(),
            detail,
        });
        if self.timeline.len() > MAX_TIMELINE {
            let excess = self.timeline.len().saturating_sub(MAX_TIMELINE);
            self.timeline.drain(..excess);
            self.timeline_truncated = true;
        }
        self.updated_at = at;
        self.updated_by = by.to_owned();
    }
}

/// A new case.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewCase {
    /// Title (1–300 characters).
    pub title: String,
    /// Description (at most 20 000 characters).
    #[serde(default)]
    pub description: Option<String>,
    /// Severity.
    #[serde(default)]
    pub severity: Option<Severity>,
    /// Assignee (`user:<subject>` or `team:<name>`).
    #[serde(default)]
    pub assignee: Option<String>,
    /// Tags (at most 32, `[A-Za-z0-9_.:/=-]`, 64 bytes each).
    #[serde(default)]
    pub tags: BTreeSet<String>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// A change to a case (fields absent are left as they are).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateCase {
    /// Title.
    #[serde(default)]
    pub title: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// State. Closing needs a `resolution`.
    #[serde(default)]
    pub status: Option<CaseStatus>,
    /// Severity.
    #[serde(default)]
    pub severity: Option<Severity>,
    /// Assignee; `null` unassigns.
    #[serde(default, deserialize_with = "present")]
    #[schemars(with = "Option<String>")]
    pub assignee: Option<Option<String>>,
    /// Tags (replaces the set).
    #[serde(default)]
    pub tags: Option<BTreeSet<String>>,
    /// Resolution (1–2000 characters), required when closing.
    #[serde(default)]
    pub resolution: Option<String>,
}

/// An item to attach.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddCaseItem {
    /// Kind.
    pub kind: CaseItemKind,
    /// Referenced object identifier (all kinds but notes).
    #[serde(default)]
    pub ref_id: Option<String>,
    /// Note text (notes, 1–20 000 characters) or a comment on the reference (at most 2000).
    #[serde(default)]
    pub text: Option<String>,
}

/// The answer to `addCaseItem`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CaseItemAdded {
    /// Case.
    pub case_id: CaseId,
    /// The item.
    pub item: CaseItem,
    /// Revision of the case afterwards.
    pub case_revision: u64,
    /// Entity tag of the case afterwards.
    pub case_etag: String,
    /// For an alert that lists only some of its sessions: what the case keeps of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_sessions: Option<AlertSessionCoverage>,
}

/// An evidence export request.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewEvidenceExport {
    /// Why the evidence leaves the platform (custody record, 1–1000 characters).
    pub reason: String,
    /// Scrub decoy addresses, sensor identities and internal host names from the documents
    /// (marked `redacted` in the manifest). Default false: evidence is exported as recorded.
    #[serde(default)]
    pub redact_internals: bool,
}

/// An evidence export.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceExport {
    /// Identifier.
    pub id: EvidenceExportId,
    /// Case.
    pub case_id: CaseId,
    /// Why.
    pub reason: String,
    /// Whether documents were scrubbed.
    pub redact_internals: bool,
    /// Case revision exported.
    pub case_revision: u64,
    /// Packaging job reference.
    pub job: String,
    /// Requester.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
}

/// Filterable fields of a case's evidence exports.
pub fn export_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Export identifier.")
            .keyword("requested_by", "/requested_by", "Requester.")
            .sortable()
            .boolean(
                "redact_internals",
                "/redact_internals",
                "Whether documents were scrubbed.",
            )
            .number("case_revision", "/case_revision", "Case revision exported.")
            .sortable()
            .date("requested_at", "/requested_at", "Request time.")
            .sortable()
            .time()
            .free_text("/reason")
            .build()
    });
    &SET
}

/// Filterable fields of cases.
pub fn case_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Case identifier.")
            .text("title", "/title", "Title.")
            .sortable()
            .enumeration(
                "status",
                "/status",
                "State.",
                crate::enum_values!(CaseStatus),
            )
            .sortable()
            .enumeration(
                "severity",
                "/severity",
                "Severity.",
                crate::enum_values!(Severity),
            )
            .sortable()
            .keyword("assignee", "/assignee", "Assignee.")
            .sortable()
            .keyword("tag", "/tags", "Tag.")
            .enumeration(
                "item.kind",
                "/items/*/kind",
                "Kind of an attached item.",
                crate::enum_values!(CaseItemKind),
            )
            .not_exported()
            .keyword("item", "/items/*/ref_id", "Attached object.")
            .not_exported()
            .keyword(
                "external",
                "/external/key",
                "Key in the external case tool.",
            )
            .keyword("created_by", "/created_by", "Creator.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .date("updated_at", "/updated_at", "Last change.")
            .sortable()
            .free_text("/title")
            .free_text("/description")
            .build()
    });
    &SET
}
