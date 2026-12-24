//! Retention (docs/06 §8) and single sign-on settings, both singletons.
//!
//! * **Retention** mirrors `rsh_store::RetentionPolicy` field for field and its validation.
//!   Lowering a period below the documented floor (docs/06 §8: events 90 days hot and one year
//!   in all, captures 30 days, attempted credentials 90 days) destroys evidence, so it takes two
//!   people: the direct write answers `approval_required` and the change goes through
//!   `requestAdminChange` (kind `retention`). The audit log is never kept less than 13 months
//!   (refused outright, as `rsh-store` refuses it).
//! * **Single sign-on** decides who is an administrator: it only changes through the two-person
//!   flow (kind `sso_settings`). There is no client secret (public clients with PKCE).
//!
//! Applied settings go to the [`RetentionApplier`] and [`SsoApplier`] ports. What the stores do
//! whether or not retention is applied (keeping what cases refer to, counting what settings
//! would delete) is the [`RetentionGuard`] port. The rule every deletion follows is in
//! `rsh_store::jobs`.

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_store::RetentionPolicy;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiQuery, Ctx, tagged};
use crate::audit::AuditEvent;
use crate::authz::Role;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::etag::{IfMatch, etag};
use crate::ids::ApprovalId;
use crate::macros::api_enum;
use crate::store::{Repository, Versioned};

/// Storage key of a singleton.
pub const CURRENT: &str = "current";
/// Kind of the retention settings (audit objects, entity tags).
pub const RETENTION_KIND: &str = "retention";
/// Kind of the single sign-on settings.
pub const SSO_KIND: &str = "sso_settings";
/// Shortest audit retention, days (13 months; `rsh_store` refuses less).
pub const AUDIT_MIN_DAYS: u32 = 395;

// ---------------------------------------------------------------------------------------------
// Retention

/// Moving objects to another storage class after some days.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObjectTransition {
    /// Days after which objects move.
    pub days: u32,
    /// Target storage class (`A-Z` and `_`, as the object store names it).
    pub storage_class: String,
}

/// Retention settings (the fields of `rsh_store::RetentionPolicy`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionSettings {
    /// Events kept on the hot tier, days.
    pub events_hot_days: u32,
    /// Events kept in all, days.
    pub events_total_days: u32,
    /// Volume of the cold tier (when tiered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_cold_volume: Option<String>,
    /// Events of internal decoys, days (default: as events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_events_days: Option<u32>,
    /// Attempted credentials, days.
    pub credentials_days: u32,
    /// Aggregates, days (absent: kept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregates_days: Option<u32>,
    /// Per-source roll-ups, days.
    pub source_rollup_days: u32,
    /// Session recordings, days: those of sessions that no case refers to, that nothing
    /// follows or flags and that no alert above low severity names. Each stored file goes when
    /// no other recording, record or case names it.
    pub captures_days: u32,
    /// The legal period: evidence of a closed case is kept this long after the closure, days.
    /// A case records its date when it is closed.
    #[serde(default = "legal_days")]
    pub case_legal_days: u32,
    /// Audit log, days (at least 395).
    pub audit_min_days: u32,
    /// Ingest staging, days.
    pub staging_days: u32,
    /// Object storage-class transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objects_transition: Option<ObjectTransition>,
    /// Lag before downsampling, hours.
    pub downsample_lag_hours: u32,
}

fn legal_days() -> u32 {
    RetentionPolicy::default().case_legal_days
}

impl Default for RetentionSettings {
    /// The defaults of docs/06 §8 (and of `rsh_store::RetentionPolicy`).
    fn default() -> Self {
        Self {
            events_hot_days: 90,
            events_total_days: 365,
            events_cold_volume: None,
            internal_events_days: None,
            credentials_days: 90,
            aggregates_days: Some(1825),
            source_rollup_days: 365,
            captures_days: 30,
            case_legal_days: legal_days(),
            audit_min_days: AUDIT_MIN_DAYS,
            staging_days: 1,
            objects_transition: None,
            downsample_lag_hours: 48,
        }
    }
}

/// Floors below which a retention change takes two people.
///
/// From docs/06 §8: events 90 days hot and one year in all, events of internal decoys "as
/// events" (one year), attempted credentials 90 days, packet captures 30 days. The plan gives
/// no period for the per-source roll-ups, the aggregates, the staging objects and the legal
/// period of closed cases: their floor is the default in force when nothing is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionFloors {
    /// Events, hot tier, days.
    pub events_hot_days: u32,
    /// Events in all, days.
    pub events_total_days: u32,
    /// Attempted credentials, days.
    pub credentials_days: u32,
    /// Packet captures, days.
    pub captures_days: u32,
    /// Events of internal decoys, days.
    pub internal_events_days: u32,
    /// Per-source roll-ups, days.
    pub source_rollup_days: u32,
    /// Aggregates, days.
    pub aggregates_days: u32,
    /// Staging objects, days.
    pub staging_days: u32,
    /// The legal period of closed cases, days.
    pub case_legal_days: u32,
}

impl Default for RetentionFloors {
    fn default() -> Self {
        Self {
            events_hot_days: 90,
            events_total_days: 365,
            credentials_days: 90,
            captures_days: 30,
            internal_events_days: 365,
            source_rollup_days: 365,
            aggregates_days: 1825,
            staging_days: 1,
            case_legal_days: 365,
        }
    }
}

fn bad(field: &str, msg: &str) -> FieldProblem {
    FieldProblem::new(Location::Body, field, msg)
}

/// Problems of `s` (the checks of `RetentionPolicy::validate`).
pub fn retention_problems(s: &RetentionSettings) -> Vec<FieldProblem> {
    let mut p = Vec::new();
    for (name, v) in [
        ("events_hot_days", s.events_hot_days),
        ("events_total_days", s.events_total_days),
        ("credentials_days", s.credentials_days),
        ("source_rollup_days", s.source_rollup_days),
        ("captures_days", s.captures_days),
        ("case_legal_days", s.case_legal_days),
        ("staging_days", s.staging_days),
        ("downsample_lag_hours", s.downsample_lag_hours),
    ] {
        if v == 0 || v > 36_500 {
            p.push(bad(name, "between 1 and 36500"));
        }
    }
    if s.events_hot_days > s.events_total_days {
        p.push(bad("events_hot_days", "at most events_total_days"));
    }
    if s.credentials_days > s.events_total_days {
        p.push(bad("credentials_days", "at most events_total_days"));
    }
    if let Some(i) = s.internal_events_days
        && (i == 0 || i > s.events_total_days)
    {
        p.push(bad(
            "internal_events_days",
            "between 1 and events_total_days",
        ));
    }
    if s.aggregates_days.is_some_and(|a| a == 0 || a > 36_500) {
        p.push(bad(
            "aggregates_days",
            "between 1 and 36500, or absent to keep",
        ));
    }
    if s.audit_min_days < AUDIT_MIN_DAYS || s.audit_min_days > 36_500 {
        p.push(bad(
            "audit_min_days",
            "the audit log is kept at least 395 days (13 months)",
        ));
    }
    if let Some(v) = &s.events_cold_volume
        && !RetentionPolicy::is_volume_name(v)
    {
        p.push(bad(
            "events_cold_volume",
            "1 to 63 of `a-z0-9_`, not starting with a digit",
        ));
    }
    if let Some(t) = &s.objects_transition {
        if t.days == 0 || t.days > 36_500 {
            p.push(bad("objects_transition.days", "between 1 and 36500"));
        }
        if t.storage_class.is_empty()
            || t.storage_class.len() > 64
            || !t
                .storage_class
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_')
        {
            p.push(bad("objects_transition.storage_class", "1 to 64 of `A-Z_`"));
        }
    }
    p
}

/// Fields of `s` below their floor.
pub fn below_floor(s: &RetentionSettings, f: &RetentionFloors) -> Vec<&'static str> {
    let mut out = Vec::new();
    if s.events_hot_days < f.events_hot_days {
        out.push("events_hot_days");
    }
    if s.events_total_days < f.events_total_days {
        out.push("events_total_days");
    }
    if s.credentials_days < f.credentials_days {
        out.push("credentials_days");
    }
    if s.captures_days < f.captures_days {
        out.push("captures_days");
    }
    // Absent: as events, which have their own floor.
    if s.internal_events_days
        .is_some_and(|d| d < f.internal_events_days)
    {
        out.push("internal_events_days");
    }
    if s.source_rollup_days < f.source_rollup_days {
        out.push("source_rollup_days");
    }
    // Absent: kept for good.
    if s.aggregates_days.is_some_and(|d| d < f.aggregates_days) {
        out.push("aggregates_days");
    }
    if s.staging_days < f.staging_days {
        out.push("staging_days");
    }
    if s.case_legal_days < f.case_legal_days {
        out.push("case_legal_days");
    }
    out
}

/// Validates `s` (422 with every problem).
pub fn validate_retention(s: &RetentionSettings) -> Result<(), ApiError> {
    let p = retention_problems(s);
    if p.is_empty() {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::ValidationFailed).fields(p))
    }
}

/// Stored retention settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RetentionRecord {
    /// Settings.
    pub settings: RetentionSettings,
    /// Last change.
    pub updated_at: Timestamp,
    /// By.
    pub updated_by: String,
    /// Approval of the change, when it took two people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalId>,
}

api_enum! {
    /// What kind of reason keeps retention from being carried out.
    pub enum NotEnforcedReason {
        /// This server does not apply retention.
        NotApplied => "not_applied",
        /// Retention has not started: the stores are not yet brought to the deletion rule.
        NotStarted => "not_started",
        /// The stores could not be read back.
        StoresUnreadable => "stores_unreadable",
        /// A rule of a store does not match these settings.
        StoreRules => "store_rules",
        /// No expiry pass has run yet.
        NoPass => "no_pass",
        /// The last expiry pass only counted: deletion starts one interval later.
        CountedOnly => "counted_only",
        /// No expiry pass has run with these settings yet.
        SettingsNotPassed => "settings_not_passed",
        /// The expiry passes have stopped: the last one is older than two intervals.
        PassOverdue => "pass_overdue",
        /// The last expiry pass left work for the next.
        WorkLeft => "work_left",
        /// The last expiry pass reported a problem.
        PassProblem => "pass_problem",
    }
}

/// One reason retention is not enforced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotEnforced {
    /// Which kind of reason.
    pub reason: NotEnforcedReason,
    /// What was found, in words.
    pub detail: String,
}

/// Most reasons one answer carries, and the longest detail of one.
const MAX_REASONS: usize = 24;
const MAX_DETAIL: usize = 300;

impl NotEnforced {
    /// A reason with `detail` cut to a bounded length and stripped of the credentials a URL in
    /// a store's error may carry.
    pub fn new(reason: NotEnforcedReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: crate::error::clip(&without_userinfo(&detail.into()), MAX_DETAIL),
        }
    }
}

/// `text` without the `user:password@` of any URL in it.
fn without_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("://") {
        out.push_str(before);
        out.push_str("://");
        // The authority ends at the first of these; userinfo ends at the last `@` within it.
        let end = after
            .find(['/', '?', '#', ' ', '"', '\'', '<', '>'])
            .unwrap_or(after.len());
        let (authority, tail) = after.split_at(end);
        out.push_str(
            authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host),
        );
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// Retention settings as served.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RetentionView {
    /// Settings recorded here (the defaults until first changed).
    pub settings: RetentionSettings,
    /// Whether these settings are being carried out: no store has a rule that deletes by
    /// itself, the rules that move data and clear leftovers read back as these settings, and
    /// the last expiry pass deleted under them (it did not only count), recently, with nothing
    /// left over and no problem. Also `false` on a server that does not apply retention, where
    /// changes answer `not_configured`. When `false`, `not_enforced` says why.
    pub enforced: bool,
    /// Why retention is not enforced, one entry per reason found. Absent when it is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_enforced: Vec<NotEnforced>,
    /// Floors below which a change takes two people.
    pub floors: RetentionFloors,
    /// Last change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    /// By.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Approval of the last change, when it took two people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalId>,
    /// Revision (0 until first changed).
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
    /// The last expiry pass of the stores, when one ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_pass: Option<RetentionPassView>,
    /// What the periods, legal holds and erasure do not reach. Absent when they reach all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_covered: Vec<NotCovered>,
}

/// Data that retention does not act on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotCovered {
    /// The kind of data.
    pub what: String,
    /// Why, and what that means.
    pub reason: String,
}

/// What no period, hold or erasure reaches in this build: nothing by kind. The recordings no
/// pass can remove are counted in the last pass.
fn not_covered() -> Vec<NotCovered> {
    Vec::new()
}

/// What expiry deletes, or would delete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionCounts {
    /// Events.
    pub events: u64,
    /// Attempted-credential rows.
    pub credential_records: u64,
    /// Packet captures.
    pub captures: u64,
    /// The counts may not be all of it. True when a per-run limit stopped before all of them
    /// (captures, and credential rows when deleting); and, for a pass that deletes, when some
    /// captures could not be deleted, nothing was deleted because the event store cannot
    /// delete safely, a delete was refused, did not finish in time, got no answer or could not
    /// be confirmed stopped, or the pass was cut short (the settings changed while it ran,
    /// another process took it over, the server stopped, it failed, or it never recorded its
    /// end). A pass's `problems` says which, except for a limit or a change of settings.
    #[serde(default)]
    pub more: bool,
}

/// One expiry pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionPassView {
    /// When it finished.
    pub finished_at: Timestamp,
    /// Nothing was deleted: the counts are what would be. The first pass of a deployment, and
    /// the first one after a period got shorter, only count; deletion starts one interval
    /// later.
    pub counted_only: bool,
    /// What it deleted, or counted.
    pub counts: RetentionCounts,
    /// Whether events that cases refer to were spared.
    pub held: bool,
    /// What it could not do.
    pub problems: Vec<String>,
    /// What the passes know of the session recordings in the captures bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recordings: Option<RecordingsView>,
}

/// What no period removes in the captures bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordingsView {
    /// Recordings whose manifest cannot be read: what they name is kept.
    pub unreadable: u64,
    /// Stored objects that no recording or record names, at the last whole count (counted at
    /// most daily): recordings from before they were registered or whose last event was lost,
    /// and files the platform built. They are never deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnamed: Option<UnnamedObjects>,
}

/// A count of the objects that nothing names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnnamedObjects {
    /// Objects.
    pub objects: u64,
    /// Their size in bytes.
    pub bytes: u64,
    /// When the count ended.
    pub counted_at: Timestamp,
}

/// What settings would delete.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionPreview {
    /// The settings counted: those in force, with the periods of the request.
    pub settings: RetentionSettings,
    /// What a pass under them would delete now.
    pub would_delete: RetentionCounts,
    /// What the periods do not reach: none of it is in `would_delete`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_covered: Vec<NotCovered>,
}

/// Periods to count instead of those in force.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionPreviewParams {
    /// Events kept in all, days.
    #[serde(default)]
    pub events_total_days: Option<u32>,
    /// Events of internal decoys, days.
    #[serde(default)]
    pub internal_events_days: Option<u32>,
    /// Attempted credentials, days.
    #[serde(default)]
    pub credentials_days: Option<u32>,
    /// Packet captures, days.
    #[serde(default)]
    pub captures_days: Option<u32>,
    /// The legal period of closed cases, days.
    #[serde(default)]
    pub case_legal_days: Option<u32>,
}

/// How much of an alert's sessions a case keeps as evidence, said when the alert lists only
/// some of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AlertSessionCoverage {
    /// Sessions the alert has, at least.
    pub sessions_total: u64,
    /// Sessions kept as evidence of the case.
    pub sessions_kept: u64,
    /// Whether every session of the alert is among them. When not, the alert's grouping does
    /// not say which events are its own: attach the missing sessions as items.
    pub complete: bool,
}

/// Held while data that a case is to refer to is being recorded ([`RetentionGuard::shield`]).
/// Dropping it lets the expiry passes look again.
pub struct Shield(#[allow(dead_code, reason = "held for its drop")] Box<dyn std::any::Any + Send>);

impl Shield {
    /// A shield that lasts as long as `held`.
    pub fn new(held: impl std::any::Any + Send) -> Self {
        Self(Box::new(held))
    }
}

/// Which store [`RetentionGuard::cover`] could not use, and what it said.
#[derive(Debug, thiserror::Error)]
#[error("{store}: {error}")]
pub struct Uncovered {
    /// The store, as the answer to the caller names it.
    pub store: &'static str,
    /// The store's own words, for the log.
    pub error: String,
    /// What is not covered, when the answer to the caller can name it.
    pub detail: Option<String>,
}

/// What the stores can do whether or not retention is applied: keep what cases refer to, and
/// count what settings would delete. Installed whenever there are stores that could delete.
pub trait RetentionGuard: Send + Sync + 'static {
    /// The periods of the deployment's configuration, in force until some are set here.
    fn baseline(&self) -> RetentionSettings;

    /// Call before a change that makes data case evidence is stored, and keep the result until
    /// [`cover`](Self::cover) has run: no store deletes by a rule of its own, no delete of
    /// events is under way and none starts meanwhile. On an error, nothing must be stored.
    fn shield(&self) -> BoxFuture<'_, Result<Shield, String>>;

    /// Call once such a change of `case` is stored: what it refers to is spared by every delete
    /// from then on, and its stored objects carry the case's hold.
    fn cover(&self, case: rsh_core::CaseId) -> BoxFuture<'_, Result<(), Uncovered>>;

    /// Call before a lifted hold of `case` is stored: takes off the object holds that this case
    /// alone put. The case still reads as held, so nothing is deleted by it.
    fn unmark(&self, case: rsh_core::CaseId) -> BoxFuture<'_, Result<(), String>>;

    /// What a pass under `s` would delete now.
    fn preview<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<RetentionCounts, String>>;

    /// The last expiry pass, `None` before the first.
    fn last_pass(&self) -> BoxFuture<'_, Result<Option<RetentionPassView>, String>>;

    /// What a case that refers to `alert` keeps of its sessions (`None`: nothing to say).
    fn alert_sessions(
        &self,
        alert: rsh_core::AlertId,
    ) -> BoxFuture<'_, Result<Option<AlertSessionCoverage>, String>>;
}

/// In-memory [`RetentionGuard`]: no store, so nothing to keep, to count or to delete.
#[derive(Default)]
pub struct MemoryRetentionGuard;

impl RetentionGuard for MemoryRetentionGuard {
    fn baseline(&self) -> RetentionSettings {
        RetentionSettings::default()
    }

    fn shield(&self) -> BoxFuture<'_, Result<Shield, String>> {
        Box::pin(async { Ok(Shield::new(())) })
    }

    fn cover(&self, _: rsh_core::CaseId) -> BoxFuture<'_, Result<(), Uncovered>> {
        Box::pin(async { Ok(()) })
    }

    fn unmark(&self, _: rsh_core::CaseId) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn preview<'a>(
        &'a self,
        _: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<RetentionCounts, String>> {
        Box::pin(async { Ok(RetentionCounts::default()) })
    }

    fn last_pass(&self) -> BoxFuture<'_, Result<Option<RetentionPassView>, String>> {
        Box::pin(async { Ok(None) })
    }

    fn alert_sessions(
        &self,
        _: rsh_core::AlertId,
    ) -> BoxFuture<'_, Result<Option<AlertSessionCoverage>, String>> {
        Box::pin(async { Ok(None) })
    }
}

/// Applies retention settings (production: `rsh-store`, which turns them into table TTLs and
/// object lifecycle rules, and runs the expiry jobs).
pub trait RetentionApplier: Send + Sync + 'static {
    /// Applies `s`. No expiry pass decides or deletes while the result is held: the caller
    /// keeps it until the settings are stored.
    fn apply<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<Shield, String>>;

    /// Reads the stores back: the reasons `s` is not in force, empty when it is. An error means
    /// that the stores could not be read, and is reported as such.
    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<Vec<NotEnforced>, String>>;

    /// The periods the deployment's configuration gives the stores, in force until one is set
    /// here (`None`: the documented defaults).
    fn baseline(&self) -> Option<RetentionSettings> {
        None
    }

    /// New settings are stored: look again now.
    fn changed(&self) {}
}

/// In-memory [`RetentionApplier`]: keeps what it applied.
#[derive(Default)]
pub struct MemoryRetentionApplier {
    /// Applied settings, last last (bounded).
    pub applied: Mutex<Vec<RetentionSettings>>,
}

impl RetentionApplier for MemoryRetentionApplier {
    fn apply<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<Shield, String>> {
        Box::pin(async move {
            let mut a = self.applied.lock();
            if a.len() >= 1000 {
                a.remove(0);
            }
            a.push(s.clone());
            Ok(Shield::new(()))
        })
    }

    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<Vec<NotEnforced>, String>> {
        Box::pin(async move {
            Ok(if self.applied.lock().last() == Some(s) {
                Vec::new()
            } else {
                vec![NotEnforced::new(
                    NotEnforcedReason::StoreRules,
                    "these settings were not applied",
                )]
            })
        })
    }
}

fn retention_repo(ctx: &Ctx) -> Result<Arc<dyn Repository<RetentionRecord>>, ApiError> {
    ctx.port::<dyn Repository<RetentionRecord>>()
}

/// The stored retention record, if any.
pub async fn current_retention(ctx: &Ctx) -> Result<Option<Versioned<RetentionRecord>>, ApiError> {
    Ok(retention_repo(ctx)?.get(CURRENT).await?)
}

/// The settings in force: the stored ones, else those of the deployment's configuration.
fn in_force(ctx: &Ctx, v: Option<&Versioned<RetentionRecord>>) -> RetentionSettings {
    v.map(|v| v.value.settings.clone()).unwrap_or_else(|| {
        ctx.state
            .port::<dyn RetentionApplier>()
            .and_then(|a| a.baseline())
            .or_else(|| ctx.state.port::<dyn RetentionGuard>().map(|g| g.baseline()))
            .unwrap_or_default()
    })
}

/// The settings in force now (see [`current_retention`]).
pub async fn settings_in_force(ctx: &Ctx) -> Result<RetentionSettings, ApiError> {
    Ok(in_force(ctx, current_retention(ctx).await?.as_ref()))
}

/// Of each period, the longer of `old` and `new`: what neither would delete. What is not a
/// period is `new`'s.
fn longest(old: &RetentionSettings, new: &RetentionSettings) -> RetentionSettings {
    // Absent is the longest: aggregates kept for good, internal decoys as every event.
    let longer = |a: Option<u32>, b: Option<u32>| a.zip(b).map(|(a, b)| a.max(b));
    RetentionSettings {
        events_total_days: old.events_total_days.max(new.events_total_days),
        internal_events_days: longer(old.internal_events_days, new.internal_events_days),
        credentials_days: old.credentials_days.max(new.credentials_days),
        aggregates_days: longer(old.aggregates_days, new.aggregates_days),
        source_rollup_days: old.source_rollup_days.max(new.source_rollup_days),
        captures_days: old.captures_days.max(new.captures_days),
        case_legal_days: old.case_legal_days.max(new.case_legal_days),
        audit_min_days: old.audit_min_days.max(new.audit_min_days),
        staging_days: old.staging_days.max(new.staging_days),
        downsample_lag_hours: old.downsample_lag_hours.max(new.downsample_lag_hours),
        ..new.clone()
    }
}

async fn retention_view(ctx: &Ctx, v: Option<Versioned<RetentionRecord>>) -> RetentionView {
    let settings = in_force(ctx, v.as_ref());
    let mut not_enforced = match ctx.state.port::<dyn RetentionApplier>() {
        None => vec![NotEnforced::new(
            NotEnforcedReason::NotApplied,
            "this server does not apply retention",
        )],
        Some(applier) => applier.drift(&settings).await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "retention cannot be read back from the stores");
            vec![NotEnforced::new(
                NotEnforcedReason::StoresUnreadable,
                format!("the stores could not be read back: {e}"),
            )]
        }),
    };
    not_enforced.truncate(MAX_REASONS);
    let last_pass = match ctx.state.port::<dyn RetentionGuard>() {
        None => None,
        Some(guard) => guard.last_pass().await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "the last retention pass cannot be read");
            None
        }),
    };
    let revision = v.as_ref().map_or(0, |v| v.revision);
    let (updated_at, updated_by, approval) = match v {
        Some(v) => (
            Some(v.value.updated_at),
            Some(v.value.updated_by),
            v.value.approval,
        ),
        None => (None, None, None),
    };
    RetentionView {
        settings,
        enforced: not_enforced.is_empty(),
        not_enforced,
        floors: RetentionFloors::default(),
        updated_at,
        updated_by,
        approval,
        revision,
        etag: etag(RETENTION_KIND, CURRENT, revision),
        last_pass,
        not_covered: not_covered(),
    }
}

/// Stores retention settings at `base` revision (0: none yet); the caller has validated and
/// audited. What a change lengthens reaches the stores before it is stored; what it shortens
/// reaches them only once it is stored, with the pass it wakes. A change that answers an error
/// therefore never deletes anything. `approval_stale` when the revision moved.
pub async fn write_retention(
    ctx: &Ctx,
    base: u64,
    settings: RetentionSettings,
    approval: Option<ApprovalId>,
) -> Result<Versioned<RetentionRecord>, ApiError> {
    let repo = retention_repo(ctx)?;
    let applier = ctx.port::<dyn RetentionApplier>()?;
    let current = repo.get(CURRENT).await?;
    if current.as_ref().map_or(0, |v| v.revision) != base {
        return Err(ApiError::new(ErrorCode::PreconditionFailed)
            .detail("the object changed; read it again and retry with the new ETag"));
    }
    let longer = longest(&in_force(ctx, current.as_ref()), &settings);
    let applied = match applier.apply(&longer).await {
        Ok(applied) => applied,
        Err(e) => {
            tracing::error!(error = %e, "retention settings not applied: nothing is stored");
            applier.changed();
            return Err(ApiError::unavailable()
                .detail("the stores did not take these settings: nothing was changed"));
        }
    };
    let rec = RetentionRecord {
        settings,
        updated_at: ctx.now(),
        updated_by: ctx.principal().id.clone(),
        approval,
    };
    let stored = if base == 0 {
        repo.insert(CURRENT, rec).await
    } else {
        repo.update(CURRENT, base, rec).await
    };
    // Stored or not, the pass brings the stores to what is stored.
    drop(applied);
    applier.changed();
    Ok(stored?)
}

pub(super) async fn preview_retention(
    ctx: Ctx,
    ApiQuery(params): ApiQuery<RetentionPreviewParams>,
) -> Result<Response, ApiError> {
    let guard = ctx.port::<dyn RetentionGuard>()?;
    let mut settings = settings_in_force(&ctx).await?;
    if let Some(v) = params.events_total_days {
        settings.events_total_days = v;
        // A shorter total takes the periods that may not exceed it with it.
        settings.events_hot_days = settings.events_hot_days.min(v);
        settings.credentials_days = settings.credentials_days.min(v);
        settings.internal_events_days = settings.internal_events_days.map(|d| d.min(v));
    }
    settings.internal_events_days = params
        .internal_events_days
        .or(settings.internal_events_days);
    settings.credentials_days = params.credentials_days.unwrap_or(settings.credentials_days);
    settings.captures_days = params.captures_days.unwrap_or(settings.captures_days);
    settings.case_legal_days = params.case_legal_days.unwrap_or(settings.case_legal_days);
    validate_retention(&settings)?;
    let would_delete = guard.preview(&settings).await.map_err(|e| {
        tracing::warn!(error = %e, "expiry could not be counted");
        ApiError::unavailable().detail("the stores could not be counted")
    })?;
    Ok(axum::Json(RetentionPreview {
        settings,
        would_delete,
        not_covered: not_covered(),
    })
    .into_response())
}

pub(super) async fn get_retention(ctx: Ctx) -> Result<Response, ApiError> {
    let view = retention_view(&ctx, current_retention(&ctx).await?).await;
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

pub(super) async fn replace_retention(
    ctx: Ctx,
    if_match: IfMatch,
    ApiJson(settings): ApiJson<RetentionSettings>,
) -> Result<Response, ApiError> {
    let cur = current_retention(&ctx).await?;
    let base = cur.as_ref().map_or(0, |v| v.revision);
    if_match.check(&etag(RETENTION_KIND, CURRENT, base))?;
    validate_retention(&settings)?;
    let low = below_floor(&settings, &RetentionFloors::default());
    if !low.is_empty() {
        return Err(ApiError::new(ErrorCode::ApprovalRequired).detail(format!(
            "{} below the documented floor: request the change with `requestAdminChange` \
             (kind `retention`); a second administrator approves it",
            low.join(", ")
        )));
    }
    ctx.port::<dyn RetentionApplier>()?;
    let before = in_force(&ctx, cur.as_ref());
    ctx.audit_write(
        AuditEvent::object(RETENTION_KIND, CURRENT)
            .before(&before)
            .after(&settings)
            .detail(json!({ "settings": settings })),
    )
    .await?;
    let v = write_retention(&ctx, base, settings, None).await?;
    let view = retention_view(&ctx, Some(v)).await;
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

// ---------------------------------------------------------------------------------------------
// Single sign-on

/// One group-to-role mapping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleMapping {
    /// Group name as the identity provider sends it (1–255 characters).
    pub group: String,
    /// Role it gives.
    pub role: Role,
}

/// Single sign-on settings (the fields of the OIDC verifier configuration that are policy;
/// key material comes from the issuer's JWKS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SsoSettings {
    /// Issuer: `https://…` (`http://` only on a loopback address).
    pub issuer: String,
    /// Accepted audiences (1–8).
    pub audiences: Vec<String>,
    /// Claim that carries the groups.
    #[serde(default = "groups_claim")]
    pub groups_claim: String,
    /// Group-to-role mappings (1–64, at least one to `admin`).
    pub role_map: Vec<RoleMapping>,
    /// JWKS location (default: from discovery), `https://`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Client of the console (public, PKCE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_client_id: Option<String>,
    /// Client of the command line (public, device flow).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_client_id: Option<String>,
    /// Scopes asked (must include `openid`).
    #[serde(default = "scopes")]
    pub scopes: Vec<String>,
    /// Tolerated clock skew, seconds (at most 300).
    #[serde(default = "skew")]
    pub clock_skew_seconds: u64,
}

fn groups_claim() -> String {
    "groups".into()
}
fn scopes() -> Vec<String> {
    vec![
        "openid".into(),
        "profile".into(),
        "email".into(),
        "groups".into(),
    ]
}
fn skew() -> u64 {
    60
}

fn url_ok(u: &str, allow_loopback_http: bool) -> bool {
    if u.len() > 2048
        || !u.bytes().all(|b| b.is_ascii_graphic())
        || u.contains(['@', '?', '#', '\\'])
    {
        return false;
    }
    let rest = if let Some(r) = u.strip_prefix("https://") {
        r
    } else if let Some(r) = u.strip_prefix("http://").filter(|_| allow_loopback_http) {
        let host = r.split(['/', ':']).next().unwrap_or("");
        if !(host == "localhost" || host == "127.0.0.1" || r.starts_with("[::1]")) {
            return false;
        }
        r
    } else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty() && !host.starts_with(':')
}

fn token_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Problems of `s`.
pub fn sso_problems(s: &SsoSettings) -> Vec<FieldProblem> {
    let mut p = Vec::new();
    if !url_ok(&s.issuer, true) {
        p.push(bad(
            "issuer",
            "`https://` URL without credentials, query or fragment",
        ));
    }
    if s.audiences.is_empty()
        || s.audiences.len() > 8
        || !s.audiences.iter().all(|a| token_ok(a, 255))
    {
        p.push(bad(
            "audiences",
            "1 to 8 audiences of 1–255 visible characters",
        ));
    }
    if !token_ok(&s.groups_claim, 64) {
        p.push(bad("groups_claim", "1 to 64 visible characters"));
    }
    if s.role_map.is_empty() || s.role_map.len() > 64 {
        p.push(bad("role_map", "1 to 64 mappings"));
    }
    if s.role_map.iter().any(|m| {
        m.group.is_empty() || m.group.chars().count() > 255 || m.group.chars().any(char::is_control)
    }) {
        p.push(bad(
            "role_map",
            "group names of 1–255 characters, no control characters",
        ));
    }
    if !s.role_map.iter().any(|m| m.role == Role::Admin) {
        p.push(bad(
            "role_map",
            "at least one group must map to `admin`, or nobody could administer",
        ));
    }
    if s.jwks_uri.as_deref().is_some_and(|u| !url_ok(u, false)) {
        p.push(bad(
            "jwks_uri",
            "`https://` URL without credentials, query or fragment",
        ));
    }
    for (f, v) in [
        ("console_client_id", &s.console_client_id),
        ("cli_client_id", &s.cli_client_id),
    ] {
        if v.as_deref().is_some_and(|c| !token_ok(c, 255)) {
            p.push(bad(f, "1 to 255 visible characters"));
        }
    }
    if s.scopes.len() > 16
        || !s.scopes.iter().all(|x| token_ok(x, 64))
        || !s.scopes.iter().any(|x| x == "openid")
    {
        p.push(bad("scopes", "1 to 16 scopes including `openid`"));
    }
    if s.clock_skew_seconds > 300 {
        p.push(bad("clock_skew_seconds", "at most 300"));
    }
    p
}

/// Validates `s` (422 with every problem).
pub fn validate_sso(s: &SsoSettings) -> Result<(), ApiError> {
    let p = sso_problems(s);
    if p.is_empty() {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::ValidationFailed).fields(p))
    }
}

/// Stored single sign-on settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SsoRecord {
    /// Settings.
    pub settings: SsoSettings,
    /// Last change.
    pub updated_at: Timestamp,
    /// By (the person who executed the approved change).
    pub updated_by: String,
    /// The approval.
    pub approval: ApprovalId,
}

/// Single sign-on settings as served.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SsoView {
    /// Whether settings were stored through this API (otherwise the deployment configuration
    /// applies).
    pub configured: bool,
    /// Settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<SsoSettings>,
    /// Last change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Timestamp>,
    /// By.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Approval of the last change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalId>,
    /// Revision (0: never changed).
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

/// Applies single sign-on settings (production: the OIDC verifier of `rsh-api` and the
/// identity broker configuration).
pub trait SsoApplier: Send + Sync + 'static {
    /// Applies `s`.
    fn apply<'a>(&'a self, s: &'a SsoSettings) -> BoxFuture<'a, Result<(), String>>;
}

/// In-memory [`SsoApplier`]: keeps what it applied.
#[derive(Default)]
pub struct MemorySsoApplier {
    /// Applied settings (bounded).
    pub applied: Mutex<Vec<SsoSettings>>,
}

impl SsoApplier for MemorySsoApplier {
    fn apply<'a>(&'a self, s: &'a SsoSettings) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut a = self.applied.lock();
            if a.len() >= 1000 {
                a.remove(0);
            }
            a.push(s.clone());
            Ok(())
        })
    }
}

fn sso_repo(ctx: &Ctx) -> Result<Arc<dyn Repository<SsoRecord>>, ApiError> {
    ctx.port::<dyn Repository<SsoRecord>>()
}

/// The stored single sign-on record, if any.
pub async fn current_sso(ctx: &Ctx) -> Result<Option<Versioned<SsoRecord>>, ApiError> {
    Ok(sso_repo(ctx)?.get(CURRENT).await?)
}

/// Writes and applies approved single sign-on settings at `base` revision.
pub async fn write_sso(
    ctx: &Ctx,
    base: u64,
    settings: SsoSettings,
    approval: ApprovalId,
) -> Result<Versioned<SsoRecord>, ApiError> {
    let rec = SsoRecord {
        settings,
        updated_at: ctx.now(),
        updated_by: ctx.principal().id.clone(),
        approval,
    };
    let repo = sso_repo(ctx)?;
    let applier = ctx.port::<dyn SsoApplier>()?;
    let v = if base == 0 {
        repo.insert(CURRENT, rec).await?
    } else {
        repo.update(CURRENT, base, rec).await?
    };
    applier.apply(&v.value.settings).await.map_err(|e| {
        tracing::error!(error = %e, "single sign-on settings stored but not applied");
        ApiError::unavailable()
    })?;
    Ok(v)
}

pub(super) async fn get_sso(ctx: Ctx) -> Result<Response, ApiError> {
    let view = match current_sso(&ctx).await? {
        Some(v) => SsoView {
            configured: true,
            etag: etag(SSO_KIND, CURRENT, v.revision),
            revision: v.revision,
            settings: Some(v.value.settings),
            updated_at: Some(v.value.updated_at),
            updated_by: Some(v.value.updated_by),
            approval: Some(v.value.approval),
        },
        None => SsoView {
            configured: false,
            settings: None,
            updated_at: None,
            updated_by: None,
            approval: None,
            revision: 0,
            etag: etag(SSO_KIND, CURRENT, 0),
        },
    };
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_rules() {
        let d = RetentionSettings::default();
        assert!(retention_problems(&d).is_empty());
        assert!(below_floor(&d, &RetentionFloors::default()).is_empty());
        let mut s = d.clone();
        s.audit_min_days = 30;
        assert_eq!(retention_problems(&s).len(), 1);
        let mut s = d.clone();
        s.events_hot_days = 30;
        assert!(retention_problems(&s).is_empty());
        assert_eq!(
            below_floor(&s, &RetentionFloors::default()),
            vec!["events_hot_days"]
        );
        let mut s = d.clone();
        s.events_hot_days = 500;
        assert!(!retention_problems(&s).is_empty());
        // What is accepted here is what the store's policy accepts: a name it refused would
        // stop every retention pass.
        for (name, ok) in [
            ("cold", true),
            ("_cold_2", true),
            ("Cold", false),
            ("cold-1", false),
            ("2cold", false),
            ("", false),
            (&"c".repeat(63), true),
            (&"c".repeat(64), false),
        ] {
            let mut s = d.clone();
            s.events_cold_volume = Some(name.to_owned());
            assert_eq!(retention_problems(&s).is_empty(), ok, "{name}");
            let policy = rsh_store::RetentionPolicy {
                events_cold_volume: Some(name.to_owned()),
                ..Default::default()
            };
            assert_eq!(policy.validate().is_ok(), ok, "{name}");
        }
    }

    #[test]
    fn sso_rules() {
        let ok = SsoSettings {
            issuer: "https://login.example.org/realms/soc".into(),
            audiences: vec!["rshoney".into()],
            groups_claim: groups_claim(),
            role_map: vec![RoleMapping {
                group: "soc-admins".into(),
                role: Role::Admin,
            }],
            jwks_uri: None,
            console_client_id: Some("rshoney-console".into()),
            cli_client_id: None,
            scopes: scopes(),
            clock_skew_seconds: 60,
        };
        assert!(sso_problems(&ok).is_empty());
        let mut s = ok.clone();
        s.issuer = "http://login.example.org".into();
        assert!(!sso_problems(&s).is_empty());
        s.issuer = "http://127.0.0.1:5556/dex".into();
        assert!(sso_problems(&s).is_empty());
        let mut s = ok.clone();
        s.role_map[0].role = Role::Viewer;
        assert!(!sso_problems(&s).is_empty());
        let mut s = ok;
        s.issuer = "https://user:pw@idp.example.org".into();
        assert!(!sso_problems(&s).is_empty());
    }

    #[test]
    fn a_reason_carries_no_credentials_of_a_url() {
        let of = |t: &str| NotEnforced::new(NotEnforcedReason::StoresUnreadable, t).detail;
        assert_eq!(
            of("GET http://reader:hunter2@db.internal:8123/?q=1 failed"),
            "GET http://db.internal:8123/?q=1 failed"
        );
        assert_eq!(
            of("s3://k@bucket and https://u:p%40q@h/x, then a@b.example"),
            "s3://bucket and https://h/x, then a@b.example"
        );
        assert_eq!(of("no address here"), "no address here");
        assert_eq!(of(&"x".repeat(1000)).chars().count(), MAX_DETAIL + 1);
    }

    proptest::proptest! {
        #[test]
        fn a_detail_is_bounded_whatever_it_is(text in "\\PC{0,600}", url in "[a-z]{1,8}://[a-z:%@]{0,24}") {
            let found = NotEnforced::new(NotEnforcedReason::PassProblem, format!("{text}{url}{text}"));
            proptest::prop_assert!(found.detail.chars().count() <= MAX_DETAIL + 1);
            proptest::prop_assert!(!found.detail.chars().any(char::is_control));
        }
    }
}
