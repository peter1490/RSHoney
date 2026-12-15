//! Shapes of the reports module.

use std::sync::LazyLock;

use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::{ReportId, ReportScheduleId};
use crate::list::FieldSet;
use crate::macros::api_enum;

api_enum! {
    /// Kind of report (docs/05 §2.15).
    pub enum ReportKind {
        /// Weekly SOC digest.
        WeeklySocDigest => "weekly_soc_digest",
        /// Monthly management report.
        MonthlyManagement => "monthly_management",
        /// One vulnerability (subject: its identifier, `CVE-2024-21762`).
        Vulnerability => "vulnerability",
        /// One actor (subject: its identifier, `act_…`).
        Actor => "actor",
    }
}

api_enum! {
    /// Output format: a page or a file.
    pub enum ReportFormat {
        /// A page.
        Html => "html",
        /// Markdown.
        Markdown => "markdown",
        /// A PDF file.
        Pdf => "pdf",
        /// Structured data.
        Json => "json",
    }
}

api_enum! {
    /// How often a schedule runs.
    pub enum Cadence {
        /// Every day.
        Daily => "daily",
        /// Every week (on `weekday`).
        Weekly => "weekly",
        /// Every month (on `day_of_month`).
        Monthly => "monthly",
    }
}

api_enum! {
    /// Day of the week.
    pub enum Weekday {
        /// Monday.
        Monday => "monday",
        /// Tuesday.
        Tuesday => "tuesday",
        /// Wednesday.
        Wednesday => "wednesday",
        /// Thursday.
        Thursday => "thursday",
        /// Friday.
        Friday => "friday",
        /// Saturday.
        Saturday => "saturday",
        /// Sunday.
        Sunday => "sunday",
    }
}

impl Weekday {
    /// Index, Monday = 0.
    pub fn index(self) -> u8 {
        match self {
            Weekday::Monday => 0,
            Weekday::Tuesday => 1,
            Weekday::Wednesday => 2,
            Weekday::Thursday => 3,
            Weekday::Friday => 4,
            Weekday::Saturday => 5,
            Weekday::Sunday => 6,
        }
    }
}

/// A period `[from, to)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportPeriod {
    /// Start (inclusive).
    pub from: Timestamp,
    /// End (exclusive).
    pub to: Timestamp,
}

fn html() -> ReportFormat {
    ReportFormat::Html
}

/// A report requested on demand.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewReport {
    /// Kind.
    pub kind: ReportKind,
    /// Title (1–300 characters; a default per kind when absent).
    #[serde(default)]
    pub title: Option<String>,
    /// Start of the period (default: by kind, 7, 30 or 90 days before `to`).
    #[serde(default)]
    pub from: Option<Timestamp>,
    /// End of the period (default: now).
    #[serde(default)]
    pub to: Option<Timestamp>,
    /// Subject: a vulnerability identifier or an actor identifier (required by those kinds,
    /// refused by the others).
    #[serde(default)]
    pub subject: Option<String>,
    /// Output format (default `html`).
    #[serde(default = "html")]
    pub format: ReportFormat,
    /// Keep decoy addresses, sensor identities and internal host names. Needs
    /// `deception.manage`.
    #[serde(default)]
    pub include_internals: bool,
}

/// A report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Identifier.
    pub id: ReportId,
    /// Kind.
    pub kind: ReportKind,
    /// Title (scrubbed unless internals were kept).
    pub title: String,
    /// Period covered.
    pub period: ReportPeriod,
    /// Subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Format.
    pub format: ReportFormat,
    /// Whether internals were kept (explicit request by an allowed role).
    pub include_internals: bool,
    /// Redactions applied to the request's own text.
    pub redactions: u32,
    /// Schedule that produced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<ReportScheduleId>,
    /// Rendering job reference.
    pub job: String,
    /// Requester.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
}

fn yes() -> bool {
    true
}

/// A new schedule.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewReportSchedule {
    /// Name (1–200 characters).
    pub name: String,
    /// Kind.
    pub kind: ReportKind,
    /// Cadence.
    pub cadence: Cadence,
    /// Day of a weekly schedule.
    #[serde(default)]
    pub weekday: Option<Weekday>,
    /// Day (1–28) of a monthly schedule.
    #[serde(default)]
    pub day_of_month: Option<u8>,
    /// Hour of the run, UTC (0–23).
    pub hour_utc: u8,
    /// Output format (default `html`).
    #[serde(default = "html")]
    pub format: ReportFormat,
    /// Subject of per-vulnerability and per-actor schedules.
    #[serde(default)]
    pub subject: Option<String>,
    /// Who receives it: principals of the organisation (`user:<subject>` or `group:<name>`,
    /// at most 50). Addresses outside the organisation are refused.
    #[serde(default)]
    pub recipients: Vec<String>,
    /// Enabled (default true).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Keep internals in every run. Needs `deception.manage`.
    #[serde(default)]
    pub include_internals: bool,
}

/// A schedule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportSchedule {
    /// Identifier.
    pub id: ReportScheduleId,
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: ReportKind,
    /// Cadence.
    pub cadence: Cadence,
    /// Day of a weekly schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekday: Option<Weekday>,
    /// Day of a monthly schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day_of_month: Option<u8>,
    /// Hour, UTC.
    pub hour_utc: u8,
    /// Format.
    pub format: ReportFormat,
    /// Subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Recipients (principals of the organisation).
    pub recipients: Vec<String>,
    /// Enabled.
    pub enabled: bool,
    /// Whether runs keep internals.
    pub include_internals: bool,
    /// Next run (computed when created).
    pub next_run_at: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
}

/// Filterable fields of reports.
pub fn report_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Report identifier.")
            .enumeration("kind", "/kind", "Kind.", crate::enum_values!(ReportKind))
            .sortable()
            .text("title", "/title", "Title.")
            .sortable()
            .keyword("subject", "/subject", "Subject.")
            .enumeration(
                "format",
                "/format",
                "Format.",
                crate::enum_values!(ReportFormat),
            )
            .keyword("schedule", "/schedule_id", "Schedule.")
            .boolean("include_internals", "/include_internals", "Internals kept.")
            .keyword("requested_by", "/requested_by", "Requester.")
            .sortable()
            .date("requested_at", "/requested_at", "Request time.")
            .sortable()
            .time()
            .date("period.from", "/period/from", "Start of the period.")
            .sortable()
            .date("period.to", "/period/to", "End of the period.")
            .sortable()
            .free_text("/title")
            .free_text("/subject")
            .build()
    });
    &SET
}

/// Filterable fields of schedules.
pub fn schedule_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Schedule identifier.")
            .text("name", "/name", "Name.")
            .sortable()
            .enumeration("kind", "/kind", "Kind.", crate::enum_values!(ReportKind))
            .sortable()
            .enumeration(
                "cadence",
                "/cadence",
                "Cadence.",
                crate::enum_values!(Cadence),
            )
            .sortable()
            .boolean("enabled", "/enabled", "Enabled.")
            .keyword("recipient", "/recipients", "Recipient.")
            .date("next_run_at", "/next_run_at", "Next run.")
            .sortable()
            .keyword("created_by", "/created_by", "Creator.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .free_text("/name")
            .build()
    });
    &SET
}
