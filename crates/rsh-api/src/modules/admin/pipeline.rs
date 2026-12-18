//! Maintenance of what the pipeline wrote: rebuilding the events store's roll-ups over whole
//! days (the materialised views count a re-delivered event twice until a rebuild, and a
//! roll-up added later only sees new events), and the quarantined events by reason code.
//!
//! The rebuild is an audited administrative operation (`admin.manage`): the audit record (who,
//! why, which days) is written before the store is asked, and the range is bounded
//! ([`MAX_REBUILD_DAYS`]). The quarantine view lists the pipeline's `quarantines` rows: the
//! reason code, the stage, the bus position and the payload's digest and length (the payload
//! itself stays in the dead-letter stream and is never served).

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiQuery, Ctx};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::store::StoreError;

/// Widest rebuild, days.
pub const MAX_REBUILD_DAYS: u32 = 31;
/// Most quarantined events listed.
pub const MAX_QUARANTINES: usize = 500;
/// Most reason codes counted.
const MAX_CODES: u32 = 50;
const DAY: i64 = 86_400;

/// A quarantined event, as listed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct QuarantineView {
    /// When the pipeline quarantined it.
    pub quarantined_at: Timestamp,
    /// Stage that quarantined it.
    pub stage: String,
    /// Reason code (`oversize`, `malformed_json`, `schema_mismatch`…).
    pub code: String,
    /// Detail, as the pipeline sanitised it.
    pub detail: String,
    /// Bus subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    /// Sequence in the stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_sequence: Option<u64>,
    /// Producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    /// SHA-256 of the payload, hexadecimal.
    pub payload_sha256: String,
    /// Payload size, bytes.
    pub payload_len: u64,
}

/// Quarantined events per reason code.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct QuarantineCode {
    /// Reason code.
    pub code: String,
    /// Events quarantined with it.
    pub count: u64,
}

/// What the quarantine view answers.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct QuarantineReport {
    /// Most frequent reason codes first.
    pub codes: Vec<QuarantineCode>,
    /// The newest quarantined events (of `code` when given).
    pub items: Vec<QuarantineView>,
}

/// Query of `listQuarantines`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuarantineParams {
    /// Only this reason code.
    #[serde(default)]
    pub code: Option<String>,
    /// Most events (1–500, default 100).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// A roll-up rebuild.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RebuildRollups {
    /// First day (any time of the day; whole UTC days are rebuilt).
    pub from: Timestamp,
    /// Last day, exclusive (a time inside a day includes that day).
    pub to: Timestamp,
    /// Why (3–1000 characters).
    pub reason: String,
}

/// The rebuilt days.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RollupRebuild {
    /// Start of the first day rebuilt.
    pub from: Timestamp,
    /// End of the last day rebuilt (exclusive).
    pub to: Timestamp,
    /// Days rebuilt.
    pub days: u32,
    /// Who asked.
    pub requested_by: String,
    /// When it finished.
    pub completed_at: Timestamp,
}

/// What the maintenance routes need from the stores.
pub trait PipelineMaintenance: Send + Sync + 'static {
    /// Recomputes every roll-up over `[from, to)` (whole UTC days).
    fn rebuild_rollups<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    /// The newest quarantined events (of `code` when given), at most `max`.
    fn quarantines<'a>(
        &'a self,
        code: Option<&'a str>,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<QuarantineView>, StoreError>>;
    /// Quarantined events per reason code, most frequent first, at most `limit` codes.
    fn quarantine_codes<'a>(
        &'a self,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<QuarantineCode>, StoreError>>;
}

/// Without stores: nothing to rebuild, nothing quarantined.
pub struct NoPipelineStores;

impl PipelineMaintenance for NoPipelineStores {
    fn rebuild_rollups<'a>(
        &'a self,
        _from: Timestamp,
        _to: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async {
            Err(StoreError::Unavailable(
                "no events store is attached to this API".into(),
            ))
        })
    }
    fn quarantines<'a>(
        &'a self,
        _code: Option<&'a str>,
        _max: usize,
    ) -> BoxFuture<'a, Result<Vec<QuarantineView>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn quarantine_codes<'a>(
        &'a self,
        _limit: u32,
    ) -> BoxFuture<'a, Result<Vec<QuarantineCode>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

fn port(ctx: &Ctx) -> Result<Arc<dyn PipelineMaintenance>, ApiError> {
    ctx.port::<dyn PipelineMaintenance>()
}

/// Start of the UTC day holding `t`.
fn day_floor(t: Timestamp) -> Option<Timestamp> {
    let s = t.unix_seconds();
    Timestamp::from_unix_seconds(s.div_euclid(DAY).checked_mul(DAY)?)
}

/// End of the UTC day holding `t` (exclusive), or `t` itself when it is midnight.
fn day_ceil(t: Timestamp) -> Option<Timestamp> {
    let floor = day_floor(t)?;
    if floor == t {
        Some(t)
    } else {
        floor.checked_add(Duration::from_secs(DAY as u64))
    }
}

/// `POST /api/v1/admin/rollups/rebuild`.
pub async fn rebuild(
    ctx: Ctx,
    ApiJson(body): ApiJson<RebuildRollups>,
) -> Result<Json<RollupRebuild>, ApiError> {
    super::text_ok("reason", body.reason.trim(), 3, super::MAX_TEXT)?;
    let bad = |m: &str| {
        ApiError::new(ErrorCode::InvalidTimeRange).field(crate::error::FieldProblem::new(
            crate::error::Location::Body,
            "to",
            m,
        ))
    };
    let (Some(from), Some(to)) = (day_floor(body.from), day_ceil(body.to)) else {
        return Err(bad("dates out of range"));
    };
    if to <= from {
        return Err(bad("`to` must be after `from`"));
    }
    let now = ctx.now();
    if from > now {
        return Err(bad("`from` is in the future"));
    }
    let days = u32::try_from(to.unix_seconds().saturating_sub(from.unix_seconds()) / DAY)
        .unwrap_or(u32::MAX);
    if days > MAX_REBUILD_DAYS {
        return Err(bad("at most 31 days per rebuild"));
    }
    // The store is outside the state store's transaction: the record is written first.
    ctx.audit(
        AuditEvent::object("rollups", "events")
            .action("rollups.rebuild")
            .detail(json!({
                "from": from,
                "to": to,
                "days": days,
                "reason": crate::error::clip(body.reason.trim(), super::MAX_TEXT),
            })),
    )
    .await?;
    port(&ctx)?.rebuild_rollups(from, to).await?;
    Ok(Json(RollupRebuild {
        from,
        to,
        days,
        requested_by: ctx.principal().id.clone(),
        completed_at: ctx.now(),
    }))
}

/// `GET /api/v1/admin/quarantines`.
pub async fn quarantines(
    ctx: Ctx,
    ApiQuery(q): ApiQuery<QuarantineParams>,
) -> Result<Json<QuarantineReport>, ApiError> {
    let limit = q.limit.unwrap_or(100);
    if limit == 0 || limit > MAX_QUARANTINES {
        return Err(ApiError::new(ErrorCode::InvalidParameter).field(
            crate::error::FieldProblem::new(crate::error::Location::Query, "limit", "1 to 500"),
        ));
    }
    let code = q.code.as_deref().map(str::trim).filter(|c| !c.is_empty());
    if code.is_some_and(|c| c.len() > 128 || c.chars().any(char::is_control)) {
        return Err(ApiError::new(ErrorCode::InvalidParameter).field(
            crate::error::FieldProblem::new(
                crate::error::Location::Query,
                "code",
                "at most 128 characters, no control characters",
            ),
        ));
    }
    let p = port(&ctx)?;
    Ok(Json(QuarantineReport {
        codes: p.quarantine_codes(MAX_CODES).await?,
        items: p.quarantines(code, limit).await?,
    }))
}
