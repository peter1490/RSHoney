//! Webhook subscriptions with signed deliveries.
//!
//! Each subscription has a secret (shown once, stored sealed through the `SecretBox` port).
//! Every delivery carries `RSH-Signature: v1=<hex HMAC-SHA256(secret, "{timestamp}.{body}")>`
//! with `RSH-Timestamp`, `RSH-Webhook-Id`, `RSH-Delivery-Id` and `RSH-Event`; receivers verify
//! the signature and reject old timestamps. A request only queues: sending is done through the
//! [`WebhookSender`] port by the outbound queue ([`crate::outbound`]), which signs again at
//! the time of each attempt.

use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, KeyInit, Mac};
use http::StatusCode;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::event::SealedSecret;
use rsh_core::ports::SecretBox;
use rsh_core::vocab::Severity;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::auth::secret::new_secret;
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::{DeliveryId, WebhookId};
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::store::{Repository, StoreError, Versioned};

/// Sealing context of webhook secrets.
const WEBHOOK_SECRET_CONTEXT: &str = "rshoney.webhook.secret";

/// The context the signing secret of `id` is sealed under: it opens for that subscription only.
pub fn webhook_secret_context(id: WebhookId) -> String {
    format!("{WEBHOOK_SECRET_CONTEXT}/{id}")
}

api_enum! {
    /// Events a subscription receives.
    pub enum WebhookEvent {
        /// An alert was raised.
        AlertRaised => "alert.raised",
        /// An alert changed state.
        AlertUpdated => "alert.updated",
        /// A honeytoken tripped.
        TokenTripped => "honeytoken.tripped",
        /// A new artifact was captured.
        ArtifactCaptured => "artifact.captured",
        /// A fidelity event (miss surge, drift).
        Fidelity => "fidelity.event",
        /// A scheduled report is ready.
        ReportReady => "report.ready",
        /// Test delivery.
        Ping => "ping",
    }
}

/// A subscription (secret never included).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    /// Identifier.
    pub id: WebhookId,
    /// Name.
    pub name: String,
    /// Receiver URL (https).
    pub url: String,
    /// Events.
    pub events: Vec<WebhookEvent>,
    /// Lowest alert severity sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<Severity>,
    /// Enabled.
    pub enabled: bool,
    /// Creation time.
    pub created_at: Timestamp,
    /// Creator.
    pub created_by: String,
}

/// Stored subscription: the served part plus the sealed secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WebhookRecord {
    /// Served part.
    #[serde(flatten)]
    pub hook: Webhook,
    /// Sealed signing secret.
    pub secret: SealedSecret,
}

/// A subscription as served.
#[derive(Serialize, JsonSchema)]
pub struct WebhookView {
    /// Subscription.
    #[serde(flatten)]
    pub hook: Webhook,
    /// Entity tag.
    pub etag: String,
}

/// A subscription with its secret (creation and rotation only).
#[derive(Serialize, JsonSchema)]
pub struct WebhookWithSecret {
    /// Subscription.
    #[serde(flatten)]
    pub hook: Webhook,
    /// Signing secret. Shown once.
    pub secret: String,
    /// Entity tag.
    pub etag: String,
}

/// Creation or replacement.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookSpec {
    /// Name.
    pub name: String,
    /// Receiver URL (https, no credentials).
    pub url: String,
    /// Events (at least one).
    pub events: Vec<WebhookEvent>,
    /// Lowest alert severity sent.
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Enabled (default true).
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// A signed delivery, as handed to the sender.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Delivery {
    /// Delivery identifier.
    pub id: DeliveryId,
    /// Subscription.
    pub webhook: WebhookId,
    /// Receiver URL.
    pub url: String,
    /// Event.
    pub event: WebhookEvent,
    /// Headers to send.
    pub headers: Vec<(String, String)>,
    /// Body to send, exactly.
    pub body: String,
    /// About something critical: sent before the others, given up after them.
    #[serde(skip)]
    pub critical: bool,
}

/// Sends deliveries (the outbound worker, with retries and its own egress policy).
pub trait WebhookSender: Send + Sync + 'static {
    /// Queues a delivery.
    fn enqueue(&self, delivery: Delivery) -> BoxFuture<'_, Result<(), String>>;

    /// Whether `url` names outright an address this sender never sends to, so that a
    /// subscription to it could only fail for ever. A sender that reaches no network refuses
    /// none.
    fn refuses_destination(&self, _url: &reqwest::Url) -> bool {
        false
    }
}

/// [`WebhookSender`] that records deliveries (tests, development).
#[derive(Default)]
pub struct MemorySender {
    /// Queued deliveries.
    pub queued: Mutex<Vec<Delivery>>,
}

impl WebhookSender for MemorySender {
    fn enqueue(&self, delivery: Delivery) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut q = self.queued.lock();
            if q.len() >= 10_000 {
                return Err("queue full".into());
            }
            q.push(delivery);
            Ok(())
        })
    }
}

/// `v1=` and the hex HMAC-SHA256 of `"{timestamp}.{body}"`.
pub fn signature(secret: &[u8], timestamp: i64, body: &str) -> String {
    let mut mac = match <Hmac<Sha256> as KeyInit>::new_from_slice(secret) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body.as_bytes());
    format!("v1={}", hex::encode(mac.finalize().into_bytes()))
}

/// The headers of one delivery, signed at `at`.
pub fn signed_headers(
    id: &str,
    webhook: Option<WebhookId>,
    event: &str,
    at: Timestamp,
    secret: &[u8],
    body: &str,
) -> Vec<(String, String)> {
    let ts = at.unix_seconds();
    let mut h = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    if let Some(w) = webhook {
        h.push(("RSH-Webhook-Id".to_owned(), w.to_string()));
    }
    h.extend([
        ("RSH-Delivery-Id".to_owned(), id.to_owned()),
        ("RSH-Event".to_owned(), event.to_owned()),
        ("RSH-Timestamp".to_owned(), ts.to_string()),
        ("RSH-Signature".to_owned(), signature(secret, ts, body)),
    ]);
    h
}

/// Builds a signed delivery.
pub fn sign_delivery(
    id: DeliveryId,
    hook: &Webhook,
    secret: &[u8],
    event: WebhookEvent,
    at: Timestamp,
    payload: &Value,
) -> Delivery {
    let body = serde_json::to_string(payload).unwrap_or_default();
    Delivery {
        id,
        webhook: hook.id,
        url: hook.url.clone(),
        event,
        headers: signed_headers(
            &id.to_string(),
            Some(hook.id),
            event.as_str(),
            at,
            secret,
            &body,
        ),
        body,
        critical: false,
    }
}

/// The delivery identifier of an event announced at most once: derived from the event, the
/// object and the subscription.
fn once_id(event: WebhookEvent, object: &str, hook: WebhookId) -> Option<DeliveryId> {
    derived_id(&[event.as_str(), object, &hook.to_string()])
}

/// A delivery identifier that is the same for the same `parts`.
pub(crate) fn derived_id(parts: &[&str]) -> Option<DeliveryId> {
    let mut h = Sha256::new();
    for part in parts {
        h.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        h.update(part.as_bytes());
    }
    let digest = h.finalize();
    let mut b = [0u8; 16];
    for (dst, src) in b.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    // The version and variant bits of a UUIDv7, which the identifier type requires.
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    DeliveryId::from_uuid(uuid::Uuid::from_bytes(b)).ok()
}

/// Filterable fields of subscriptions.
pub fn webhook_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .text("name", "/name", "Name.")
            .sortable()
            .keyword("url", "/url", "Receiver URL.")
            .enumeration(
                "event",
                "/events",
                "Event.",
                crate::enum_values!(WebhookEvent),
            )
            .boolean("enabled", "/enabled", "Enabled.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .free_text("/name")
            .build()
    });
    &SET
}

fn check_spec(spec: &WebhookSpec) -> Result<(), ApiError> {
    if spec.name.trim().is_empty() || spec.name.chars().count() > 200 {
        return Err(ApiError::invalid_field("name", "1 to 200 characters"));
    }
    let url =
        reqwest::Url::parse(&spec.url).map_err(|_| ApiError::invalid_field("url", "not a URL"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || spec.url.len() > 2048
    {
        return Err(ApiError::invalid_field(
            "url",
            "an https URL without credentials, at most 2048 bytes",
        ));
    }
    if spec.events.is_empty() || spec.events.len() > 16 {
        return Err(ApiError::invalid_field("events", "1 to 16 events"));
    }
    Ok(())
}

/// Refuses a receiver deliveries are never sent to ([`check_spec`] has parsed the URL).
fn check_destination(sender: &dyn WebhookSender, url: &str) -> Result<(), ApiError> {
    match reqwest::Url::parse(url) {
        Ok(url) if sender.refuses_destination(&url) => Err(ApiError::invalid_field(
            "url",
            "deliveries are not sent to this address: it is loopback, private, link-local, \
             otherwise not public, or denied, and `[delivery] allow_networks` does not open it",
        )),
        _ => Ok(()),
    }
}

fn repo(ctx: &Ctx) -> Result<Arc<dyn Repository<WebhookRecord>>, ApiError> {
    ctx.port::<dyn Repository<WebhookRecord>>()
}

fn view(v: &Versioned<WebhookRecord>) -> WebhookView {
    WebhookView {
        etag: etag("webhook", &v.value.hook.id.to_string(), v.revision),
        hook: v.value.hook.clone(),
    }
}

async fn seal(ctx: &Ctx, id: WebhookId, secret: &str) -> Result<SealedSecret, ApiError> {
    ctx.port::<dyn SecretBox>()?
        .seal(&webhook_secret_context(id), secret.as_bytes())
        .await
        .map_err(|_| ApiError::unavailable().detail("the secret service is unavailable"))
}

pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let source = crate::modules::shared::repo_source(repo(&ctx)?, |_, v| view(&v));
    ctx.list(req, source).await
}

pub(super) async fn create(
    ctx: Ctx,
    ApiJson(spec): ApiJson<WebhookSpec>,
) -> Result<Response, ApiError> {
    check_spec(&spec)?;
    check_destination(ctx.port::<dyn WebhookSender>()?.as_ref(), &spec.url)?;
    let id = WebhookId::generate(ctx.env());
    let secret = new_secret(ctx.env());
    let hook = Webhook {
        id,
        name: spec.name,
        url: spec.url,
        events: spec.events,
        min_severity: spec.min_severity,
        enabled: spec.enabled.unwrap_or(true),
        created_at: ctx.now(),
        created_by: ctx.principal().id.clone(),
    };
    let record = WebhookRecord {
        secret: seal(&ctx, id, &secret).await?,
        hook: hook.clone(),
    };
    ctx.audit_write(AuditEvent::object("webhook", id).after(&hook))
        .await?;
    let v = repo(&ctx)?.insert(&id.to_string(), record).await?;
    let out = WebhookWithSecret {
        etag: etag("webhook", &id.to_string(), v.revision),
        hook,
        secret,
    };
    Ok(tagged(StatusCode::CREATED, &out.etag.clone(), &out))
}

async fn load(ctx: &Ctx, id: WebhookId) -> Result<Versioned<WebhookRecord>, ApiError> {
    repo(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("webhook"))
}

pub(super) async fn get(ctx: Ctx, ApiPath(id): ApiPath<WebhookId>) -> Result<Response, ApiError> {
    let v = view(&load(&ctx, id).await?);
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

pub(super) async fn replace(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<WebhookId>,
    ApiJson(spec): ApiJson<WebhookSpec>,
) -> Result<Response, ApiError> {
    check_spec(&spec)?;
    let sender = ctx.port::<dyn WebhookSender>()?;
    let cur = load(&ctx, id).await?;
    if_match.check(&etag("webhook", &id.to_string(), cur.revision))?;
    let mut next = cur.value.clone();
    next.hook.name = spec.name;
    next.hook.url = spec.url;
    next.hook.events = spec.events;
    next.hook.min_severity = spec.min_severity;
    next.hook.enabled = spec.enabled.unwrap_or(cur.value.hook.enabled);
    // A subscription stored before its address was refused can still be switched off.
    if next.hook.enabled || next.hook.url != cur.value.hook.url {
        check_destination(sender.as_ref(), &next.hook.url)?;
    }
    ctx.audit_write(
        AuditEvent::object("webhook", id)
            .before(&cur.value.hook)
            .after(&next.hook),
    )
    .await?;
    let v = repo(&ctx)?
        .update(&id.to_string(), cur.revision, next)
        .await?;
    let out = view(&v);
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

pub(super) async fn delete(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<WebhookId>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, id).await?;
    if_match.check(&etag("webhook", &id.to_string(), cur.revision))?;
    ctx.audit_write(AuditEvent::object("webhook", id).before(&cur.value.hook))
        .await?;
    repo(&ctx)?.delete(&id.to_string(), cur.revision).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(super) async fn rotate(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<WebhookId>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, id).await?;
    if_match.check(&etag("webhook", &id.to_string(), cur.revision))?;
    let secret = new_secret(ctx.env());
    let mut next = cur.value.clone();
    next.secret = seal(&ctx, id, &secret).await?;
    ctx.audit_write(AuditEvent::object("webhook", id).action("detection.webhook.rotate_secret"))
        .await?;
    let v = repo(&ctx)?
        .update(&id.to_string(), cur.revision, next)
        .await?;
    let out = WebhookWithSecret {
        etag: etag("webhook", &id.to_string(), v.revision),
        hook: v.value.hook,
        secret,
    };
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

/// Result of a test delivery.
#[derive(Serialize, JsonSchema)]
pub struct Queued {
    /// The delivery queued.
    pub delivery: Delivery,
}

pub(super) async fn test(ctx: Ctx, ApiPath(id): ApiPath<WebhookId>) -> Result<Response, ApiError> {
    let cur = load(&ctx, id).await?;
    // The queue drops what is for a subscription that is switched off.
    if !cur.value.hook.enabled {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the subscription is disabled"));
    }
    let secret = ctx
        .port::<dyn SecretBox>()?
        .open(&webhook_secret_context(id), &cur.value.secret)
        .await
        .map_err(|e| crate::secrets::open_problem(&e))?;
    let now = ctx.now();
    let delivery = sign_delivery(
        DeliveryId::generate(ctx.env()),
        &cur.value.hook,
        &secret,
        WebhookEvent::Ping,
        now,
        &json!({"event": "ping", "webhook": id, "at": now}),
    );
    let sender = ctx.port::<dyn WebhookSender>()?;
    ctx.audit(
        AuditEvent::object("webhook", id)
            .action("detection.webhook.test")
            .detail(json!({"delivery": delivery.id})),
    )
    .await?;
    sender
        .enqueue(delivery.clone())
        .await
        .map_err(|_| ApiError::unavailable().detail("the delivery queue is unavailable"))?;
    Ok((StatusCode::ACCEPTED, Json(Queued { delivery })).into_response())
}

/// Payload of alert webhooks.
#[derive(Serialize, JsonSchema)]
pub struct AlertEventPayload {
    /// Event name.
    pub event: WebhookEvent,
    /// Time.
    pub at: Timestamp,
    /// The alert.
    pub alert: super::alerts::Alert,
}

/// Most webhooks notified for one event.
const MAX_HOOKS: usize = 1000;

/// What [`notify`] did.
#[derive(Debug, Default)]
pub struct Notified {
    /// Deliveries queued.
    pub queued: usize,
    /// The subscriptions they are for.
    pub to: Vec<WebhookId>,
    /// Set when some subscription's delivery could not be queued.
    pub failed: Option<StoreError>,
}

/// Queues `payload` as `event` for every enabled subscription that asks for it (and, when the
/// record has a severity, whose threshold it reaches), except those in `done`. With `once`, the
/// deliveries' identifiers are derived from it, so that two processes announcing the same
/// object queue it once; a delivery already sent is no longer in the queue, so a caller that
/// tries again passes what [`Notified::to`] said. An error when the subscriptions could not be
/// read.
pub async fn notify(
    state: &crate::app::AppState,
    event: WebhookEvent,
    severity: Option<Severity>,
    payload: &Value,
    once: Option<&str>,
    done: &[WebhookId],
) -> Result<Notified, StoreError> {
    let (Some(repo), Some(secrets), Some(sender)) = (
        state.port::<dyn Repository<WebhookRecord>>(),
        state.port::<dyn SecretBox>(),
        state.port::<dyn WebhookSender>(),
    ) else {
        return Ok(Notified::default());
    };
    let query = crate::list::ListQuery::all(webhook_fields(), MAX_HOOKS);
    let hooks = repo.list(&query).await?.items;
    let now = state.now();
    let mut out = Notified::default();
    for (_, v) in hooks {
        let hook = &v.value.hook;
        if !hook.enabled || !hook.events.contains(&event) || done.contains(&hook.id) {
            continue;
        }
        if let (Some(min), Some(severity)) = (hook.min_severity, severity)
            && severity < min
        {
            continue;
        }
        // The queue signs when it sends. A secret that cannot be opened now is its business:
        // the delivery waits, then becomes a dead letter somebody sees.
        let context = webhook_secret_context(hook.id);
        let secret = secrets.open(&context, &v.value.secret).await;
        let id = match once {
            Some(object) => once_id(event, object, hook.id),
            None => None,
        }
        .unwrap_or_else(|| DeliveryId::generate(state.env().as_ref()));
        let mut d = sign_delivery(
            id,
            hook,
            secret.as_deref().unwrap_or_default(),
            event,
            now,
            payload,
        );
        d.critical = severity == Some(Severity::Critical);
        if let Err(e) = &secret {
            tracing::warn!(error = %e, webhook = %hook.id, "webhook secret cannot be opened");
            d.headers.clear();
        }
        match sender.enqueue(d).await {
            Ok(()) => {
                out.queued = out.queued.saturating_add(1);
                out.to.push(hook.id);
            }
            Err(e) => {
                tracing::warn!(error = %e, webhook = %hook.id, "webhook delivery not queued");
                out.failed = Some(StoreError::Unavailable("the delivery queue".into()));
            }
        }
    }
    Ok(out)
}

/// Queues `event` about `alert` for every enabled webhook subscribed to it, above its severity
/// threshold. Best effort: the change it reports is already committed and audited, so a
/// failure is logged rather than failing the request. Returns the number of deliveries queued.
pub async fn notify_alert(
    state: &crate::app::AppState,
    event: WebhookEvent,
    alert: &super::alerts::Alert,
) -> usize {
    let Ok(payload) = serde_json::to_value(AlertEventPayload {
        event,
        at: state.now(),
        alert: alert.clone(),
    }) else {
        return 0;
    };
    notify(state, event, Some(alert.severity), &payload, None, &[])
        .await
        .map(|n| n.queued)
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "alert notification not queued");
            0
        })
}
