//! Live feed (docs/05 §2.2): sessions as they happen, as server-sent events.
//!
//! The ingest side calls [`LiveHub::publish`]. Each subscriber has a bounded buffer
//! (`stream.buffer`); a slow consumer never blocks the publisher or other subscribers: when its
//! buffer is full, events for it are dropped and counted, and it receives a `lagged` event with
//! the count before the next event. Subscribers are capped in total and per principal, and a
//! stream ends when the caller's credential expires.
//!
//! Pins ([`pins`]) let a person ask to be told when a session or an actor shows activity again.

pub mod pins;

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::Stream;
use parking_lot::Mutex;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::app::{ApiQuery, Ctx, Registrar};
use crate::authz::{Access, Permission};
use crate::config::StreamLimits;
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::list::Filter;
use crate::list::eval::matches;
use crate::modules::sessions::model::{SessionSummary, session_fields};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "live",
    title: "Live feed",
    description: "Sessions as they happen, as server-sent events, filtered with the session \
                  filter grammar; pins for notification.",
    status: ModuleStatus::Complete,
};

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LiveKind {
    /// A session started.
    SessionStarted,
    /// A session progressed (new transactions, stage, attribution).
    SessionUpdated,
    /// A session ended.
    SessionEnded,
}

/// One live event (`event: session` in the stream).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LiveEvent {
    /// Kind.
    pub kind: LiveKind,
    /// Time.
    pub at: Timestamp,
    /// The session as it stands.
    pub session: SessionSummary,
}

/// `event: expired` — the last event of a stream: the caller's credential expired.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct StreamExpired {
    /// Why the stream ended: `credential_expired`.
    pub reason: &'static str,
}

/// `event: lagged` — events dropped because this subscriber read too slowly.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Lagged {
    /// Events dropped since the previous `lagged` event.
    pub dropped: u64,
}

struct Sub {
    id: u64,
    principal: String,
    tx: mpsc::Sender<Arc<LiveEvent>>,
    dropped: Arc<AtomicU64>,
    filter: Option<Filter>,
}

/// Fan-out of live events to subscribers.
pub struct LiveHub {
    subs: Mutex<Vec<Sub>>,
    next: AtomicU64,
    limits: StreamLimits,
}

/// Delivery counts of one publication.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Published {
    /// Subscribers that received it.
    pub delivered: usize,
    /// Subscribers whose buffer was full.
    pub dropped: usize,
}

/// A subscription; dropping it unsubscribes.
pub struct Subscription {
    hub: Arc<LiveHub>,
    id: u64,
    rx: mpsc::Receiver<Arc<LiveEvent>>,
    dropped: Arc<AtomicU64>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.hub.subs.lock().retain(|s| s.id != self.id);
    }
}

impl LiveHub {
    /// A hub with `limits`.
    pub fn new(limits: StreamLimits) -> Self {
        Self {
            subs: Mutex::new(Vec::new()),
            next: AtomicU64::new(1),
            limits,
        }
    }

    /// Subscribers now.
    pub fn subscribers(&self) -> usize {
        self.subs.lock().len()
    }

    /// Sends `event` to every subscriber whose filter matches. Never waits.
    pub fn publish(&self, event: LiveEvent) -> Published {
        let json = serde_json::to_value(&event.session).unwrap_or(Value::Null);
        let event = Arc::new(event);
        let mut out = Published::default();
        let mut subs = self.subs.lock();
        subs.retain(|s| !s.tx.is_closed());
        for s in subs.iter() {
            if s.filter
                .as_ref()
                .is_some_and(|f| !matches(f, session_fields(), &json))
            {
                continue;
            }
            match s.tx.try_send(event.clone()) {
                Ok(()) => out.delivered += 1,
                Err(_) => {
                    s.dropped.fetch_add(1, Ordering::Relaxed);
                    out.dropped += 1;
                }
            }
        }
        out
    }

    /// Subscribes `principal`.
    pub fn subscribe(
        self: &Arc<Self>,
        principal: &str,
        filter: Option<Filter>,
    ) -> Result<Subscription, ApiError> {
        let mut subs = self.subs.lock();
        subs.retain(|s| !s.tx.is_closed());
        let mine = subs.iter().filter(|s| s.principal == principal).count();
        if subs.len() >= self.limits.max_subscribers || mine >= self.limits.max_per_principal {
            return Err(ApiError::new(ErrorCode::TooManyStreams).retry_after(5));
        }
        let (tx, rx) = mpsc::channel(self.limits.buffer.max(1));
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let dropped = Arc::new(AtomicU64::new(0));
        subs.push(Sub {
            id,
            principal: principal.to_owned(),
            tx,
            dropped: dropped.clone(),
            filter,
        });
        Ok(Subscription {
            hub: self.clone(),
            id,
            rx,
            dropped,
        })
    }
}

/// Live-feed parameters.
#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct LiveParams {
    /// Filter over the session fields (see `GET /api/v1/fields/searchSessions`; `event.*`
    /// fields do not apply to the live feed).
    #[serde(default)]
    pub q: Option<String>,
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let limits = r.config().stream;
    r.port(|| Arc::new(LiveHub::new(limits)));
    r.add(
        Op::get(
            "/api/v1/live/sessions",
            "streamSessions",
            Access::Permission(Permission::Read),
        )
        .summary("Live sessions (server-sent events)")
        .describe(
            "`text/event-stream`. Events: `session` (a `LiveEvent`), `lagged` (a `Lagged`: \
                 events dropped because the client read too slowly), and `expired` (a \
                 `StreamExpired`), the last event, when the credential expires. Comments keep \
                 the connection alive. `x-rsh-stream-events` gives each event's data schema.",
        )
        .query::<LiveParams>()
        .ok_media(
            200,
            "text/event-stream",
            Some(crate::contract::schema_of::<LiveEvent>),
            "The stream.",
        )
        .error(ErrorCode::InvalidFilter)
        .event::<LiveEvent>("session")
        .event::<Lagged>("lagged")
        .event::<StreamExpired>("expired")
        .stream(),
        stream,
    );
    r.resource_repository::<pins::Pin>(100_000);
    r.port(|| Arc::new(pins::MemoryPinNotifier::default()) as Arc<dyn pins::PinNotifier>);
    crate::modules::shared::crud::<pins::Pin, pins::Pin>(
        r,
        "/api/v1/live/pins",
        "/api/v1/live/pins/{id}",
        [
            "listPins",
            "pinForNotification",
            "getPin",
            "replacePin",
            "deletePin",
        ],
        [
            "List my pins",
            "Pin a session or an actor for notification",
            "Get one of my pins",
            "Replace one of my pins",
            "Delete one of my pins",
        ],
        Permission::Read,
        Permission::Read,
        "-created_at",
    );
    for id in ["pinForNotification", "replacePin"] {
        r.also_answers(id, crate::error::ErrorCode::NotConfigured);
    }
}

fn events(
    mut sub: Subscription,
    ends_in: Option<std::time::Duration>,
) -> impl Stream<Item = Result<SseEvent, Infallible>> {
    async_stream(move |yielder| async move {
        let deadline = ends_in.map(|d| tokio::time::Instant::now() + d);
        loop {
            let lost = sub.dropped.swap(0, Ordering::Relaxed);
            if lost > 0 {
                let data = serde_json::to_string(&Lagged { dropped: lost }).unwrap_or_default();
                if !yielder
                    .send(SseEvent::default().event("lagged").data(data))
                    .await
                {
                    return;
                }
            }
            // Wait for an event, the credential's expiry, or the client going away (a
            // disconnected client must free its subscriber slot even when nothing matches).
            let expiry = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let next = tokio::select! {
                v = sub.rx.recv() => v,
                () = expiry => {
                    let data = serde_json::to_string(&StreamExpired {
                        reason: "credential_expired",
                    })
                    .unwrap_or_default();
                    let _ = yielder.send(SseEvent::default().event("expired").data(data)).await;
                    return;
                }
                () = yielder.0.closed() => return,
            };
            let Some(ev) = next else { return };
            let data = serde_json::to_string(&*ev).unwrap_or_default();
            if !yielder
                .send(SseEvent::default().event("session").data(data))
                .await
            {
                return;
            }
        }
    })
}

/// A minimal generator: the producer runs as a task writing into a one-slot channel, so the
/// HTTP body pulls at the client's pace.
fn async_stream<F, Fut>(f: F) -> impl Stream<Item = Result<SseEvent, Infallible>>
where
    F: FnOnce(Yielder) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<SseEvent>(1);
    tokio::spawn(f(Yielder(tx)));
    futures::stream::unfold(
        rx,
        |mut rx| async move { rx.recv().await.map(|e| (Ok(e), rx)) },
    )
}

struct Yielder(mpsc::Sender<SseEvent>);

impl Yielder {
    async fn send(&self, e: SseEvent) -> bool {
        self.0.send(e).await.is_ok()
    }
}

async fn stream(ctx: Ctx, ApiQuery(params): ApiQuery<LiveParams>) -> Result<Response, ApiError> {
    let filter = match params.q.as_deref() {
        Some(q) => crate::list::filter::parse(q, session_fields(), ctx.config().list.filter)
            .map_err(crate::list::filter::problems_to_error)?,
        None => None,
    };
    let hub = ctx.port::<LiveHub>()?;
    let sub = hub.subscribe(&ctx.principal().id, filter)?;
    let ends_in = ctx
        .principal()
        .expires_at
        .and_then(|e| e.duration_since(ctx.now()));
    let keepalive = ctx.config().stream.keepalive;
    Ok(Sse::new(events(sub, ends_in))
        .keep_alive(KeepAlive::new().interval(keepalive))
        .into_response())
}
