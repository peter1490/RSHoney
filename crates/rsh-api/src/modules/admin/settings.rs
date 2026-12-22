//! Retention (docs/06 §8) and single sign-on settings, both singletons.
//!
//! * **Retention** mirrors `rsh_store::RetentionPolicy` field for field and its validation.
//!   Lowering a period below the documented floor (docs/06 §8: events 90 days hot and 13 months
//!   in all, captures 30 days, attempted credentials 90 days) destroys evidence, so it takes two
//!   people: the direct write answers `approval_required` and the change goes through
//!   `requestAdminChange` (kind `retention`). The audit log is never kept less than 13 months
//!   (refused outright, as `rsh-store` refuses it).
//! * **Single sign-on** decides who is an administrator: it only changes through the two-person
//!   flow (kind `sso_settings`). There is no client secret (public clients with PKCE).
//!
//! Applied settings go to the [`RetentionApplier`] and [`SsoApplier`] ports.

use std::sync::Arc;

use axum::response::Response;
use http::StatusCode;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_store::RetentionPolicy;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, Ctx, tagged};
use crate::audit::AuditEvent;
use crate::authz::Role;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::etag::{IfMatch, etag};
use crate::ids::ApprovalId;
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
    /// Packet captures of unflagged sessions, days.
    pub captures_days: u32,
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

impl Default for RetentionSettings {
    /// The defaults of docs/06 §8 (and of `rsh_store::RetentionPolicy`).
    fn default() -> Self {
        Self {
            events_hot_days: 90,
            events_total_days: 395,
            events_cold_volume: None,
            internal_events_days: None,
            credentials_days: 90,
            aggregates_days: Some(1825),
            source_rollup_days: 395,
            captures_days: 30,
            audit_min_days: AUDIT_MIN_DAYS,
            staging_days: 1,
            objects_transition: None,
            downsample_lag_hours: 48,
        }
    }
}

/// Floors below which a retention change takes two people.
///
/// From docs/06 §8: events 90 days hot and 13 months in all, events of internal decoys "as
/// events" (13 months), attempted credentials 90 days, packet captures 30 days. The plan gives
/// no period for the per-source roll-ups, the aggregates and the staging objects: their floor is
/// the default in force when nothing is set.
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
}

impl Default for RetentionFloors {
    fn default() -> Self {
        Self {
            events_hot_days: 90,
            events_total_days: 395,
            credentials_days: 90,
            captures_days: 30,
            internal_events_days: 395,
            source_rollup_days: 395,
            aggregates_days: 1825,
            staging_days: 1,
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

/// Retention settings as served.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RetentionView {
    /// Settings recorded here (the defaults until first changed).
    pub settings: RetentionSettings,
    /// Whether this server applies them to the stores. When it does not, the stores keep what
    /// their own configuration says, and changes answer `not_configured`.
    // `true` only when the rules read back from the stores as these settings and an expiry
    // pass has run with them; the reasons for `false` are logged.
    pub enforced: bool,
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
}

/// Applies retention settings (production: `rsh-store`, which turns them into table TTLs and
/// object lifecycle rules, and runs the expiry jobs).
pub trait RetentionApplier: Send + Sync + 'static {
    /// Applies `s`.
    fn apply<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<(), String>>;

    /// Reads the stores back: the reasons `s` is not in force, empty when it is.
    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<Vec<String>, String>>;

    /// The periods the deployment's configuration gives the stores, in force until one is set
    /// here (`None`: the documented defaults).
    fn baseline(&self) -> Option<RetentionSettings> {
        None
    }

    /// Something retention reads changed (new settings, the evidence of a case): look again now.
    fn changed(&self) {}

    /// The legal hold of `case` was set or lifted: put or take the holds on the stored objects
    /// it refers to. The expiry jobs spare a held case's evidence with or without them.
    fn case_hold<'a>(
        &'a self,
        _case: rsh_core::CaseId,
        _held: bool,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// In-memory [`RetentionApplier`]: keeps what it applied.
#[derive(Default)]
pub struct MemoryRetentionApplier {
    /// Applied settings, last last (bounded).
    pub applied: Mutex<Vec<RetentionSettings>>,
}

impl RetentionApplier for MemoryRetentionApplier {
    fn apply<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut a = self.applied.lock();
            if a.len() >= 1000 {
                a.remove(0);
            }
            a.push(s.clone());
            Ok(())
        })
    }

    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            Ok(if self.applied.lock().last() == Some(s) {
                Vec::new()
            } else {
                vec!["these settings were not applied".to_owned()]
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
            .unwrap_or_default()
    })
}

async fn retention_view(ctx: &Ctx, v: Option<Versioned<RetentionRecord>>) -> RetentionView {
    let settings = in_force(ctx, v.as_ref());
    let enforced = match ctx.state.port::<dyn RetentionApplier>() {
        None => false,
        Some(applier) => match applier.drift(&settings).await {
            Ok(drift) if drift.is_empty() => true,
            Ok(drift) => {
                tracing::info!(reasons = %drift.join("; "), "retention is not enforced");
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "retention cannot be read back from the stores");
                false
            }
        },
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
        enforced,
        floors: RetentionFloors::default(),
        updated_at,
        updated_by,
        approval,
        revision,
        etag: etag(RETENTION_KIND, CURRENT, revision),
    }
}

/// Applies retention settings and then stores them at `base` revision (0: none yet); the caller
/// has validated and audited. The settings are stored only once the stores hold them, so a change
/// that answers an error leaves both the record and, as far as the stores answer, the data rules
/// as they were. `approval_stale` when the revision moved.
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
    if let Err(e) = applier.apply(&settings).await {
        tracing::error!(error = %e, "retention settings not applied: nothing is stored");
        put_back(ctx, repo.as_ref(), applier.as_ref()).await;
        return Err(ApiError::unavailable()
            .detail("the stores did not take these settings: nothing was changed"));
    }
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
    match stored {
        Ok(v) => {
            applier.changed();
            Ok(v)
        }
        Err(e) => {
            put_back(ctx, repo.as_ref(), applier.as_ref()).await;
            Err(e.into())
        }
    }
}

/// Applies what is stored again, after a change that was not. Read again, not remembered:
/// another change may have been stored meanwhile. Best effort: the next retention pass applies
/// the stored settings too.
async fn put_back(
    ctx: &Ctx,
    repo: &dyn Repository<RetentionRecord>,
    applier: &dyn RetentionApplier,
) {
    match repo.get(CURRENT).await {
        Ok(current) => {
            if let Err(e) = applier.apply(&in_force(ctx, current.as_ref())).await {
                tracing::error!(error = %e, "the retention settings in force could not be put back");
            }
        }
        Err(e) => tracing::error!(error = %e, "retention settings cannot be read back"),
    }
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
    applier
        .apply(&v.value.settings)
        .await
        .map_err(|e| {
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
}
