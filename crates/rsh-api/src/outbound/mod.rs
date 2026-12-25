//! Outbound delivery: webhooks, live-pin notifications and kill-switch notifications, over
//! `rsh-publish`'s durable queue and its guarded HTTPS client.
//!
//! * The queue is a repository ([`OutboxEntry`]), so it survives a restart and several API
//!   processes share it: an entry is claimed by revision before it is sent.
//! * Receivers are reached over HTTPS only, never at an internal address unless the operator
//!   opened it (`[delivery] allow_networks`), and no redirect is followed.
//! * Every delivery is signed **when it is sent**, with the subscription's secret of that
//!   moment, so a retry an hour later still passes the receiver's replay window.
//! * What cannot be delivered becomes a dead letter (`/api/v1/deliveries`).
//! * [`watch`] turns what the workers write (alerts, token trips, artifacts, misses) into
//!   webhook events.

pub mod feed;
mod outcome;
pub mod watch;

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::ports::SecretBox;
use rsh_publish::delivery::outbox::{
    Attempt, Outbox, OutboxEntry, OutboxPolicy, OutboxStore, Transport,
};
use rsh_publish::egress::GuardedHttps;
use rsh_publish::sink::{DeliveryError, ResponseClass};
use serde::Serialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::app::{AppState, PortMap};
use crate::ids::{DeliveryId, WebhookId};
use crate::modules::detection::alerts::Alert;
use crate::modules::detection::webhooks::{
    Delivery, WebhookRecord, WebhookSender, derived_id, signed_headers, webhook_secret_context,
};
use crate::modules::fleet::model::{KillSwitch, KillSwitchNotifier};
use crate::modules::live::pins::{PinNotification, PinNotifier};
use crate::modules::reports::schedule::{ReportEventPayload, ReportNotifier};
use crate::store::{Repository, StoreError};

pub use outcome::DEAD_LETTER_RULE;
use outcome::Outcomes;
pub use watch::{EventWatcher, WatchCursor, WatchReport};

/// The destination of pin and kill-switch notifications.
pub const NOTIFICATIONS: &str = "notifications";
/// The event name of a pin notification.
pub const PIN_EVENT: &str = "pin.matched";
/// The event name of a kill-switch notification.
pub const KILL_SWITCH_EVENT: &str = "kill_switch.changed";
/// The event name of a report notification.
pub const REPORT_EVENT: &str = "report.ready";
/// Most entries the queue holds, dead letters included.
pub const MAX_QUEUED: usize = 10_000;

/// Where pin and kill-switch notifications go.
pub struct NotificationTarget {
    /// HTTPS receiver.
    pub url: String,
    /// Its signing secret.
    pub secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for NotificationTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NotificationTarget(..)")
    }
}

/// What delivery needs from the deployment (see [`crate::app::ApiBuilder::with_delivery`]).
pub struct DeliveryConfig {
    /// The client receivers are reached with.
    pub client: Arc<GuardedHttps>,
    /// Where notifications go; without it pins and kill switches notify nobody.
    pub notifications: Option<NotificationTarget>,
    /// Retry, breaker and bounds.
    pub policy: OutboxPolicy,
    /// New unanswered request shapes within an hour that make a `miss_surge` event.
    pub miss_surge: u64,
}

/// [`OutboxStore`] over the API's repository port; an entry given up is reported.
struct RepoOutbox(Arc<dyn Repository<OutboxEntry>>, Arc<Outcomes>);

fn text(e: StoreError) -> String {
    e.to_string()
}

impl OutboxStore for RepoOutbox {
    fn capacity(&self) -> Option<usize> {
        Some(MAX_QUEUED)
    }

    fn insert<'a>(&'a self, entry: &'a OutboxEntry) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            match self.0.insert(&entry.id, entry.clone()).await {
                Ok(_) => Ok(true),
                Err(StoreError::AlreadyExists) => Ok(false),
                Err(e) => Err(text(e)),
            }
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<(OutboxEntry, u64)>, String>> {
        Box::pin(async move {
            Ok(self
                .0
                .get(id)
                .await
                .map_err(text)?
                .map(|v| (v.value, v.revision)))
        })
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<(OutboxEntry, u64)>, String>> {
        Box::pin(async move {
            Ok(self
                .0
                .scan_readable(MAX_QUEUED)
                .await
                .map_err(text)?
                .into_iter()
                .map(|(_, v)| (v.value, v.revision))
                .collect())
        })
    }

    fn update<'a>(
        &'a self,
        entry: &'a OutboxEntry,
        revision: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move {
            match self.0.update(&entry.id, revision, entry.clone()).await {
                Ok(v) => {
                    // Every path to a dead letter is an update, and a dead letter is not
                    // updated again (queuing it again clears the mark).
                    if entry.dead.is_some() {
                        self.1.given_up(entry).await;
                    }
                    Ok(Some(v.revision))
                }
                Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(None),
                Err(e) => Err(text(e)),
            }
        })
    }

    fn remove<'a>(&'a self, id: &'a str, revision: u64) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            match self.0.delete(id, revision).await {
                Ok(()) => Ok(true),
                Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(false),
                Err(e) => Err(text(e)),
            }
        })
    }
}

/// Signs and posts one queued entry.
struct ApiTransport {
    client: Arc<GuardedHttps>,
    hooks: Arc<dyn Repository<WebhookRecord>>,
    secrets: Arc<dyn SecretBox>,
    notifications: Option<NotificationTarget>,
    env: Arc<dyn Env>,
    outcomes: Arc<Outcomes>,
}

fn later(why: &str) -> Attempt {
    Attempt::Failed(DeliveryError::transient(
        ResponseClass::Local,
        why.to_owned(),
    ))
}

impl ApiTransport {
    async fn attempt(&self, entry: &OutboxEntry) -> Attempt {
        let now = Timestamp::now(self.env.as_ref());
        let (url, webhook, secret) = if entry.destination == NOTIFICATIONS {
            let Some(t) = &self.notifications else {
                // A kill-switch notification is kept (it ends up a dead letter operators can
                // see and retry), whatever else is dropped.
                return if entry.event == KILL_SWITCH_EVENT {
                    later("no notification receiver is configured")
                } else {
                    Attempt::Discard("no notification receiver is configured any more")
                };
            };
            (t.url.clone(), None, t.secret.clone())
        } else {
            let Ok(id) = entry.destination.parse::<WebhookId>() else {
                return Attempt::Discard("the queued destination is not a subscription");
            };
            let record = match self.hooks.get(&entry.destination).await {
                Ok(Some(r)) if r.value.hook.enabled => r.value,
                Ok(_) => return Attempt::Discard("the subscription is gone or disabled"),
                Err(_) => return later("the subscriptions cannot be read"),
            };
            let secret = match self
                .secrets
                .open(&webhook_secret_context(id), &record.secret)
                .await
            {
                Ok(s) => Zeroizing::new(s.to_vec()),
                Err(e) => {
                    tracing::warn!(error = %e, webhook = %id, "webhook secret cannot be opened");
                    return later("the webhook secret cannot be opened");
                }
            };
            (record.hook.url, Some(id), secret)
        };
        let headers = signed_headers(&entry.id, webhook, &entry.event, now, &secret, &entry.body);
        match self
            .client
            .post(&url, &headers, entry.body.clone().into_bytes())
            .await
        {
            Ok(status) => {
                self.outcomes.delivered(entry).await;
                Attempt::Sent { status }
            }
            Err(e) => Attempt::Failed(e),
        }
    }
}

impl Transport for ApiTransport {
    fn send<'a>(&'a self, entry: &'a OutboxEntry) -> BoxFuture<'a, Attempt> {
        Box::pin(self.attempt(entry))
    }
}

/// The queue as the sending side of the API's ports.
struct Queue {
    outbox: Arc<Outbox>,
    client: Arc<GuardedHttps>,
    env: Arc<dyn Env>,
}

impl Queue {
    async fn put(
        &self,
        id: String,
        destination: String,
        event: &str,
        body: String,
        urgent: bool,
    ) -> Result<(), String> {
        let now = rsh_publish::Timestamp::now(self.env.as_ref());
        let entry = OutboxEntry::new(id, destination, event.to_owned(), body, now);
        self.outbox.enqueue(entry.urgent(urgent)).await.map(|_| ())
    }

    async fn notify_operators<T: Serialize>(&self, event: &str, payload: T) -> Result<(), String> {
        let body = serde_json::to_string(&json!({
            "event": event,
            "at": Timestamp::now(self.env.as_ref()),
            "data": payload,
        }))
        .map_err(|e| e.to_string())?;
        let id = DeliveryId::generate(self.env.as_ref()).to_string();
        self.put(id, NOTIFICATIONS.to_owned(), event, body, false)
            .await
    }
}

impl WebhookSender for Queue {
    fn refuses_destination(&self, url: &reqwest::Url) -> bool {
        self.client.refuses_literal(url)
    }

    fn enqueue(&self, d: Delivery) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.put(
                d.id.to_string(),
                d.webhook.to_string(),
                d.event.as_str(),
                d.body,
                d.critical,
            )
            .await
        })
    }
}

impl ReportNotifier for Queue {
    fn report_ready(&self, payload: ReportEventPayload) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let id = derived_id(&[REPORT_EVENT, &payload.report_id.to_string()])
                .unwrap_or_else(|| DeliveryId::generate(self.env.as_ref()))
                .to_string();
            let body = serde_json::to_string(&json!({
                "event": REPORT_EVENT,
                "at": Timestamp::now(self.env.as_ref()),
                "data": payload,
            }))
            .map_err(|e| e.to_string())?;
            self.put(id, NOTIFICATIONS.to_owned(), REPORT_EVENT, body, false)
                .await
        })
    }
}

impl PinNotifier for Queue {
    fn notify(&self, n: PinNotification) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { self.notify_operators(PIN_EVENT, n).await })
    }
}

impl KillSwitchNotifier for Queue {
    fn notify<'a>(&'a self, switch: &'a KillSwitch) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.notify_operators(KILL_SWITCH_EVENT, switch).await })
    }
}

/// The running half of delivery, kept as a port of the application.
pub struct Outbound {
    outbox: Arc<Outbox>,
    miss_surge: u64,
}

impl Outbound {
    /// The queue.
    pub fn outbox(&self) -> &Arc<Outbox> {
        &self.outbox
    }

    /// The watcher of what the workers write, over `state`; `None` when the application has no
    /// cursor repository (it always has one once built).
    pub fn watcher(&self, state: AppState) -> Option<EventWatcher> {
        EventWatcher::new(state, self.miss_surge)
    }

    /// Looks for new events and sends what is queued, every `every`, until `stop` resolves.
    pub async fn run(
        self: Arc<Self>,
        state: AppState,
        every: Duration,
        stop: impl std::future::Future<Output = ()> + Send,
    ) {
        let watcher = self.watcher(state);
        let watching = async {
            let Some(watcher) = watcher else {
                return std::future::pending::<()>().await;
            };
            loop {
                let report = watcher.poll_once().await;
                if report.queued > 0 {
                    self.outbox.wake();
                }
                tokio::time::sleep(every).await;
            }
        };
        let sending = self.outbox.clone().run(every, std::future::pending());
        tokio::select! {
            () = stop => {}
            () = watching => {}
            () = sending => {}
        }
    }
}

/// Puts the queue behind the delivery ports of `ports`.
pub(crate) fn install(
    ports: &mut PortMap,
    config: DeliveryConfig,
    env: Arc<dyn Env>,
) -> Result<(), String> {
    let (Some(entries), Some(hooks), Some(secrets)) = (
        ports.get::<dyn Repository<OutboxEntry>>(),
        ports.get::<dyn Repository<WebhookRecord>>(),
        ports.get::<dyn SecretBox>(),
    ) else {
        return Err("delivery needs the outbox, webhook and secret ports".into());
    };
    let notifies = config.notifications.is_some();
    let outcomes = Arc::new(Outcomes {
        alerts: ports.get::<dyn Repository<Alert>>(),
        switches: ports.get::<dyn Repository<KillSwitch>>(),
        env: env.clone(),
    });
    let client = config.client.clone();
    let transport = Arc::new(ApiTransport {
        client: config.client,
        hooks,
        secrets,
        notifications: config.notifications,
        env: env.clone(),
        outcomes: outcomes.clone(),
    });
    let mut policy = config.policy;
    policy.urgent_events.push(KILL_SWITCH_EVENT.to_owned());
    let outbox = Outbox::new(
        Arc::new(RepoOutbox(entries, outcomes)),
        transport,
        env.clone(),
        policy,
    );
    let queue = Arc::new(Queue {
        outbox: outbox.clone(),
        client,
        env,
    });
    ports.insert::<dyn WebhookSender>(queue.clone());
    if notifies {
        ports.insert::<dyn PinNotifier>(queue.clone());
        ports.insert::<dyn ReportNotifier>(queue.clone());
        ports.insert::<dyn KillSwitchNotifier>(queue);
    }
    ports.insert::<Outbound>(Arc::new(Outbound {
        outbox,
        miss_surge: config.miss_surge,
    }));
    Ok(())
}
