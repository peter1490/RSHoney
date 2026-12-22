//! The organisation's own public ranges that count as internal.
//!
//! A decoy on an address outside the private and special ranges is internet-facing whatever
//! its class says ([`rsh_core::fleet::is_internal_address`]). An organisation that routes
//! public addresses internally lists them here. The list widens what one person may do, so it
//! is changed only by two: a `decoy.exposure` request on the object `internal_ranges`.

use axum::Json;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{Value, json};

use super::exposure;
use super::model::InternalRanges;
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::authz::approvals::{ApprovalRequest, Prepared};
use crate::error::{ApiError, ErrorCode};
use crate::store::{Repository, StoreError, Versioned};

/// The object identifier of the list in a two-person request.
pub const OBJECT: &str = "internal_ranges";
/// Most ranges listed.
const MAX_RANGES: usize = 256;

async fn record(ctx: &Ctx) -> Result<Option<Versioned<InternalRanges>>, ApiError> {
    Ok(ctx
        .port::<dyn Repository<InternalRanges>>()?
        .get(OBJECT)
        .await?)
}

/// The listed ranges. An entry that does not parse counts for nothing.
pub async fn internal_ranges(ctx: &Ctx) -> Result<Vec<IpNet>, ApiError> {
    Ok(record(ctx)
        .await?
        .map(|r| {
            r.value
                .ranges
                .iter()
                .filter_map(|t| t.parse().ok())
                .collect()
        })
        .unwrap_or_default())
}

/// `GET /api/v1/fleet/internal-ranges`.
pub async fn get(ctx: Ctx) -> Result<Json<InternalRanges>, ApiError> {
    let listed = record(&ctx).await?.map(|r| r.value);
    Ok(Json(listed.unwrap_or_default()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangesChange {
    ranges: Vec<String>,
}

fn invalid(message: String) -> ApiError {
    ApiError::invalid_field("change.ranges", message)
}

fn parse(change: &Value) -> Result<Vec<IpNet>, ApiError> {
    let c = RangesChange::deserialize(change)
        .map_err(|_| invalid("expected {\"ranges\": [\"address/prefix\", …]}".into()))?;
    if c.ranges.len() > MAX_RANGES {
        return Err(invalid(format!("at most {MAX_RANGES} ranges")));
    }
    let mut out = Vec::with_capacity(c.ranges.len());
    for text in &c.ranges {
        let shown = crate::error::clip(text, 64);
        let net: IpNet = text
            .trim()
            .parse()
            .map_err(|_| invalid(format!("`{shown}` is not address/prefix")))?;
        let shortest = if net.addr().is_ipv4() { 8 } else { 16 };
        if net.prefix_len() < shortest {
            return Err(invalid(format!(
                "`{shown}` covers more than one organisation owns (a /{shortest} at least)"
            )));
        }
        let net = net.trunc();
        if !out.contains(&net) {
            out.push(net);
        }
    }
    out.sort();
    Ok(out)
}

fn listed(ranges: &[String]) -> String {
    if ranges.is_empty() {
        "none".into()
    } else {
        crate::error::clip(&ranges.join(", "), 1000)
    }
}

/// Checks a requested change of the list.
pub(super) async fn prepare(ctx: &Ctx, change: &Value) -> Result<Prepared, ApiError> {
    let ranges: Vec<String> = parse(change)?.iter().map(IpNet::to_string).collect();
    let current = record(ctx).await?;
    let was = current
        .as_ref()
        .map(|c| c.value.ranges.clone())
        .unwrap_or_default();
    if ranges == was {
        return Err(
            ApiError::new(ErrorCode::PolicyViolation).detail("the internal ranges are unchanged")
        );
    }
    Ok(Prepared {
        object_revision: current.map_or(0, |c| c.revision),
        summary: format!(
            "count as internal, so that one person may put a decoy there: {} (was: {})",
            listed(&ranges),
            listed(&was)
        ),
        change: json!({"ranges": ranges}),
    })
}

/// Writes an approved change and publishes: decoys that now count as internet-facing and have
/// no approval are left out.
pub(super) async fn execute(ctx: &Ctx, req: &ApprovalRequest) -> Result<Value, ApiError> {
    let repo = ctx.port::<dyn Repository<InternalRanges>>()?;
    let current = record(ctx).await?;
    if current.as_ref().map_or(0, |c| c.revision) != req.object_revision {
        return Err(ApiError::new(ErrorCode::ApprovalStale)
            .detail("the list changed after the request; file a new request"));
    }
    let next = InternalRanges {
        ranges: parse(&req.change)?.iter().map(IpNet::to_string).collect(),
        requested_by: Some(req.requested_by.clone()),
        approved_by: req.decided_by.clone(),
        changed_at: Some(ctx.now()),
    };
    let mut event = AuditEvent::object("internal_ranges", OBJECT)
        .after(&next)
        .approval(req.id)
        .action("fleet.internal_ranges");
    if let Some(c) = &current {
        event = event.before(&c.value);
    }
    ctx.audit(event).await?;
    let written = match current {
        Some(c) => repo.update(OBJECT, c.revision, next.clone()).await,
        None => repo.insert(OBJECT, next.clone()).await,
    };
    written.map_err(|e| match e {
        StoreError::Conflict { .. } | StoreError::AlreadyExists => {
            ApiError::new(ErrorCode::ApprovalStale)
        }
        e => e.into(),
    })?;
    let (publication, publication_error) = exposure::publish(ctx).await;
    Ok(json!({
        "ranges": next.ranges,
        "generation": publication.map(|p| p.generation),
        "publication_error": publication_error,
    }))
}
