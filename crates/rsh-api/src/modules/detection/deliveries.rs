//! The outbound queue as operators see it: what waits, what was given up (dead letters), and
//! the two ways out of a dead letter — send it again, or drop it.

use std::sync::{Arc, LazyLock};

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_core::Timestamp;
use rsh_publish::delivery::DeadLetterReason;
use rsh_publish::delivery::outbox::OutboxEntry;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use super::webhooks::WebhookSender;
use crate::app::{ApiPath, Ctx, ListReq};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::ids::DeliveryId;
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::shared::repo_source;
use crate::outbound::Outbound;
use crate::store::{Repository, Versioned};

api_enum! {
    /// Why a delivery was given up.
    pub enum DeadReason {
        /// The receiver refused it, or it may not be sent there.
        Permanent => "permanent",
        /// Every attempt failed.
        RetriesExhausted => "retries_exhausted",
        /// The queue was full.
        QueueFull => "queue_full",
        /// The server stopped before it went out.
        Shutdown => "shutdown",
    }
}

impl From<DeadLetterReason> for DeadReason {
    fn from(r: DeadLetterReason) -> Self {
        match r {
            DeadLetterReason::Permanent => Self::Permanent,
            DeadLetterReason::RetriesExhausted => Self::RetriesExhausted,
            DeadLetterReason::QueueFull => Self::QueueFull,
            DeadLetterReason::Shutdown => Self::Shutdown,
        }
    }
}

/// A queued delivery (its body is not served).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeliveryView {
    /// Identifier, sent as `RSH-Delivery-Id`.
    pub id: String,
    /// The webhook, or `notifications`.
    pub destination: String,
    /// The event.
    pub event: String,
    /// When it was queued.
    pub created_at: Timestamp,
    /// Attempts started.
    pub attempts: u32,
    /// Not sent before this.
    pub next_at: Timestamp,
    /// Set on a dead letter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dead: Option<DeadReason>,
    /// What went wrong last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// The last HTTP status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u16>,
    /// When the last attempt ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<Timestamp>,
}

fn time(t: rsh_publish::Timestamp) -> Timestamp {
    Timestamp::from_unix_millis(t.unix_millis()).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn view(e: &OutboxEntry) -> DeliveryView {
    DeliveryView {
        id: e.id.clone(),
        destination: e.destination.clone(),
        event: e.event.clone(),
        created_at: time(e.created_at),
        attempts: e.attempts,
        next_at: time(e.next_at),
        dead: e.dead.map(DeadReason::from),
        last_error: e.last_error.clone(),
        last_status: e.last_status,
        last_attempt_at: e.last_attempt_at.map(time),
    }
}

/// Filterable fields of queued deliveries.
pub fn delivery_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("destination", "/destination", "Webhook or `notifications`.")
            .keyword("event", "/event", "Event.")
            .enumeration(
                "dead",
                "/dead",
                "Why it was given up (dead letters only).",
                crate::enum_values!(DeadReason),
            )
            .number("attempts", "/attempts", "Attempts started.")
            .sortable()
            .date("created_at", "/created_at", "When it was queued.")
            .sortable()
            .time()
            .free_text("/destination")
            .build()
    });
    &SET
}

fn entries(ctx: &Ctx) -> Result<Arc<dyn Repository<OutboxEntry>>, ApiError> {
    ctx.port::<dyn Repository<OutboxEntry>>()
}

pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let source = repo_source(entries(&ctx)?, |_, v| view(&v.value));
    ctx.list(req, source).await
}

/// The dead letter `id`.
async fn dead(ctx: &Ctx, id: DeliveryId) -> Result<Versioned<OutboxEntry>, ApiError> {
    let v = entries(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("delivery"))?;
    if v.value.dead.is_none() {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("the delivery is still queued: it is not a dead letter"));
    }
    Ok(v)
}

fn event(id: DeliveryId, e: &OutboxEntry, action: &str) -> AuditEvent {
    AuditEvent::object("delivery", id)
        .action(action)
        .detail(json!({"destination": e.destination, "event": e.event}))
}

pub(super) async fn retry(
    ctx: Ctx,
    ApiPath(id): ApiPath<DeliveryId>,
) -> Result<Response, ApiError> {
    // Without a configured queue nothing would send it.
    ctx.port::<dyn WebhookSender>()?;
    let v = dead(&ctx, id).await?;
    let outbound = ctx.port::<Outbound>()?;
    ctx.audit(event(id, &v.value, "detection.delivery.retry"))
        .await?;
    let queued = outbound
        .outbox()
        .retry(&id.to_string())
        .await
        .map_err(|_| ApiError::unavailable().detail("the delivery queue is unavailable"))?;
    if !queued {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the delivery changed meanwhile"));
    }
    // Gone when it was sent already: then as it was queued.
    let now = entries(&ctx)?.get(&id.to_string()).await?;
    let now = now.map_or_else(
        || OutboxEntry {
            dead: None,
            attempts: 0,
            ..v.value
        },
        |n| n.value,
    );
    Ok((StatusCode::ACCEPTED, axum::Json(view(&now))).into_response())
}

pub(super) async fn discard(
    ctx: Ctx,
    ApiPath(id): ApiPath<DeliveryId>,
) -> Result<Response, ApiError> {
    let v = dead(&ctx, id).await?;
    ctx.audit_write(event(id, &v.value, "detection.delivery.discard"))
        .await?;
    entries(&ctx)?.delete(&id.to_string(), v.revision).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
