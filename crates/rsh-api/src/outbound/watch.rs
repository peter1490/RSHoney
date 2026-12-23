//! What the workers write to the stores, turned into webhook events: new alerts, token trips,
//! captured artifacts and surges of unanswered requests.
//!
//! The API does not see these happen, so it looks, through a [`ChangeFeed`]: records are read
//! and ordered by **the time their row was written**, not by the time of the event in them, so
//! that what a sensor delivers days late (or dates ahead) is announced like everything else.
//! The body carries the record with its own times.
//!
//! Per event a [`WatchCursor`] remembers how far it has read. A row's write time is its
//! writer's clock and rows commit out of order, so each look goes back [`LOOKBACK`] before the
//! newest write time seen and skips what was announced. What that does not cover: a row that
//! becomes visible more than [`LOOKBACK`] after a row written later than it (a transaction
//! held that long, or writers whose clocks disagree by that much) is not announced. Each
//! delivery's identifier is derived from the event, the object and the subscription, so two
//! processes looking at once queue it once.
//!
//! Looking starts when somebody subscribes: what is written by then is history and is not sent.
//!
//! Drift from a reference system is not announced: nothing the API can read records it.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use rsh_core::vocab::Severity;

use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::app::AppState;
use crate::ids::WebhookId;
use crate::list::ListQuery;
use crate::modules::artifacts::model::Artifact;
use crate::modules::detection::webhooks::{
    AlertEventPayload, WebhookEvent, WebhookRecord, notify, webhook_fields,
};
use crate::modules::honeytokens::model::TokenTrip;
use crate::store::{Repository, StoreError};

use super::feed::{ChangeFeed, Feed, Position, Record, Written};

/// How far before the newest write time seen each look goes back.
pub const LOOKBACK: Duration = Duration::from_secs(600);
/// Most new records announced per event and look; the rest follow at the next.
pub const BATCH: usize = 500;
/// Most announced records remembered per event; beyond, the floor moves up past the oldest.
const MAX_SEEN: usize = 5_000;
/// Most of them dated ahead: further records dated ahead wait for their time, so that a writer
/// whose clock is far ahead cannot take the room of the others.
const MAX_AHEAD: usize = 2_500;
/// The window a surge of misses is counted over.
const SURGE_WINDOW: Duration = Duration::from_secs(3_600);
/// Most misses counted.
const MAX_MISSES: usize = 10_000;
/// What a surge is remembered as while the queue refused some subscription.
const SURGE: &str = "miss_surge";
/// Most subscriptions looked at.
const MAX_HOOKS: usize = 1_000;

/// How far one event has been read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WatchCursor {
    /// Write time of the newest record announced.
    pub since: Timestamp,
    /// Nothing written before this is announced, nor at this time up to `floor_key`.
    pub floor: Timestamp,
    /// The feed key of the last record the floor passed.
    #[serde(default)]
    pub floor_key: String,
    /// Announced records (feed key and write time) within reach of the next look.
    #[serde(default)]
    pub seen: Vec<(String, Timestamp)>,
    /// A record announced to these subscriptions only: the queue refused the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<(String, Vec<WebhookId>)>,
}

impl WatchCursor {
    fn at(now: Timestamp) -> Self {
        Self {
            since: now,
            floor: now,
            floor_key: String::new(),
            seen: Vec::new(),
            partial: None,
        }
    }

    /// The subscriptions `id` was announced to already.
    fn told(&self, id: &str) -> Vec<WebhookId> {
        match &self.partial {
            Some((p, to)) if p == id => to.clone(),
            _ => Vec::new(),
        }
    }

    /// Where the next look starts.
    fn start(&self) -> Position {
        let reach = Position::from(before(self.since, LOOKBACK));
        reach.max(Position {
            at: self.floor,
            key: self.floor_key.clone(),
        })
    }

    /// How many of the remembered records are dated after `now`.
    fn ahead(&self, now: Timestamp) -> usize {
        self.seen.iter().filter(|(_, at)| *at > now).count()
    }

    /// Forgets what the next look cannot meet again, and keeps the memory bounded.
    fn forget(&mut self) {
        let reach = before(self.since, LOOKBACK);
        self.seen.retain(|(_, at)| *at >= reach);
        if self.seen.len() > MAX_SEEN {
            self.seen.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
            let excess = self.seen.len() - MAX_SEEN;
            if let Some((key, at)) = self.seen.drain(..excess).next_back() {
                self.floor = at;
                self.floor_key = key;
            }
        }
    }
}

/// Body of `honeytoken.tripped`.
#[derive(Serialize, JsonSchema)]
pub struct TripEventPayload {
    /// Event name.
    pub event: WebhookEvent,
    /// When it was queued.
    pub at: Timestamp,
    /// The trip.
    pub trip: TokenTrip,
}

/// Body of `artifact.captured`.
#[derive(Serialize, JsonSchema)]
pub struct ArtifactEventPayload {
    /// Event name.
    pub event: WebhookEvent,
    /// When it was queued.
    pub at: Timestamp,
    /// The artifact's metadata (never its bytes).
    pub artifact: Artifact,
}

/// Body of `fidelity.event`.
#[derive(Serialize, JsonSchema)]
pub struct FidelityEventPayload {
    /// Event name.
    pub event: WebhookEvent,
    /// When it was queued.
    pub at: Timestamp,
    /// `miss_surge`: many new request shapes had no exact answer.
    pub kind: String,
    /// New request shapes since `since`.
    pub new_misses: u64,
    /// Start of the count.
    pub since: Timestamp,
    /// Profile versions concerned (at most 32).
    pub profiles: Vec<String>,
}

/// What one look did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WatchReport {
    /// Deliveries queued.
    pub queued: usize,
    /// Events whose records or queue could not be reached (tried again next time).
    pub failed: usize,
}

fn before(t: Timestamp, d: Duration) -> Timestamp {
    t.checked_sub(d).unwrap_or(t)
}

/// The severity and body of the event about `record`.
fn body(
    event: WebhookEvent,
    record: Record,
    at: Timestamp,
) -> Result<(Option<Severity>, Value), StoreError> {
    let (severity, body) = match record {
        Record::Alert(alert) => (
            Some(alert.severity),
            serde_json::to_value(AlertEventPayload {
                event,
                at,
                alert: *alert,
            }),
        ),
        Record::Trip(trip) => (
            None,
            serde_json::to_value(TripEventPayload {
                event,
                at,
                trip: *trip,
            }),
        ),
        Record::Artifact(artifact) => (
            None,
            serde_json::to_value(ArtifactEventPayload {
                event,
                at,
                artifact: *artifact,
            }),
        ),
        Record::Miss(miss) => (None, serde_json::to_value(miss)),
    };
    body.map(|b| (severity, b))
        .map_err(|e| StoreError::Unavailable(format!("serialisation: {e}")))
}

/// The feed an event is made from; surges are counted apart.
fn feed_of(event: WebhookEvent) -> Option<Feed> {
    match event {
        WebhookEvent::AlertRaised => Some(Feed::Alerts),
        WebhookEvent::TokenTripped => Some(Feed::Trips),
        WebhookEvent::ArtifactCaptured => Some(Feed::Artifacts),
        _ => None,
    }
}

/// Looks for new records and queues their events.
pub struct EventWatcher {
    state: AppState,
    cursors: Arc<dyn Repository<WatchCursor>>,
    miss_surge: u64,
}

impl EventWatcher {
    /// A watcher over `state`; `None` without a cursor repository.
    pub fn new(state: AppState, miss_surge: u64) -> Option<Self> {
        let cursors = state.port::<dyn Repository<WatchCursor>>()?;
        Some(Self {
            state,
            cursors,
            miss_surge: miss_surge.max(1),
        })
    }

    async fn subscribed(&self) -> Result<BTreeSet<&'static str>, StoreError> {
        let Some(hooks) = self.state.port::<dyn Repository<WebhookRecord>>() else {
            return Ok(BTreeSet::new());
        };
        let page = hooks
            .list(&ListQuery::all(webhook_fields(), MAX_HOOKS))
            .await?;
        Ok(page
            .items
            .iter()
            .filter(|(_, v)| v.value.hook.enabled)
            .flat_map(|(_, v)| v.value.hook.events.iter().map(|e| e.as_str()))
            .collect())
    }

    /// One look at every event somebody subscribes to.
    pub async fn poll_once(&self) -> WatchReport {
        let mut report = WatchReport::default();
        let subscribed = match self.subscribed().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "webhooks unavailable; events wait");
                report.failed = 1;
                return report;
            }
        };
        for event in [
            WebhookEvent::AlertRaised,
            WebhookEvent::TokenTripped,
            WebhookEvent::ArtifactCaptured,
            WebhookEvent::Fidelity,
        ] {
            let done = if subscribed.contains(event.as_str()) {
                self.look(event).await
            } else {
                self.rest(event).await.map(|()| 0)
            };
            match done {
                Ok(n) => report.queued = report.queued.saturating_add(n),
                Err(e) => {
                    tracing::warn!(error = %e, event = event.as_str(), "event not announced yet");
                    report.failed = report.failed.saturating_add(1);
                }
            }
        }
        report
    }

    /// Nobody subscribes: a cursor that has not moved for a while is dropped, so that a later
    /// subscriber starts from then and gets no history.
    async fn rest(&self, event: WebhookEvent) -> Result<(), StoreError> {
        let now = self.state.now();
        let Some(cur) = self.cursors.get(event.as_str()).await? else {
            return Ok(());
        };
        if cur.value.since >= before(now, LOOKBACK) {
            return Ok(());
        }
        match self.cursors.delete(event.as_str(), cur.revision).await {
            Ok(()) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn read(
        &self,
        feed: Feed,
        after: &Position,
        limit: usize,
    ) -> Result<Vec<Written>, StoreError> {
        self.state
            .port::<dyn ChangeFeed>()
            .ok_or_else(|| StoreError::Unavailable("no change feed".into()))?
            .written(&self.state, feed, after, limit)
            .await
    }

    /// The cursor of a new subscription: what is written already counts as announced, so that
    /// only what commits from now on is sent, however early it is dated.
    async fn prime(&self, event: WebhookEvent) -> Result<WatchCursor, StoreError> {
        let now = self.state.now();
        let mut cursor = WatchCursor::at(now);
        let Some(feed) = feed_of(event) else {
            return Ok(cursor);
        };
        let mut after = Position::from(before(now, LOOKBACK));
        cursor.floor = after.at;
        loop {
            let rows = self.read(feed, &after, BATCH).await?;
            let more = rows.len() >= BATCH;
            for w in rows {
                after = w.position;
                cursor.seen.push((after.key.clone(), after.at));
            }
            cursor.forget();
            // Everything further on is dated later still.
            if !more || cursor.ahead(now) >= MAX_AHEAD {
                return Ok(cursor);
            }
        }
    }

    async fn look(&self, event: WebhookEvent) -> Result<usize, StoreError> {
        let key = event.as_str();
        let now = self.state.now();
        let Some(cur) = self.cursors.get(key).await? else {
            let primed = self.prime(event).await?;
            return match self.cursors.insert(key, primed).await {
                Ok(_) | Err(StoreError::AlreadyExists) => Ok(0),
                Err(e) => Err(e),
            };
        };
        let mut next = cur.value.clone();
        let (queued, failed) = if event == WebhookEvent::Fidelity {
            self.surge(&mut next, now).await?
        } else {
            self.records(event, &mut next, now).await?
        };
        if next != cur.value {
            match self.cursors.update(key, cur.revision, next).await {
                // Another process moved it: what both queued has one identifier.
                Ok(_) | Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(queued),
        }
    }

    async fn records(
        &self,
        event: WebhookEvent,
        cursor: &mut WatchCursor,
        now: Timestamp,
    ) -> Result<(usize, Option<StoreError>), StoreError> {
        let Some(feed) = feed_of(event) else {
            return Ok((0, None));
        };
        // Room for everything remembered and a batch more, so that new records are reached.
        let limit = cursor.seen.len().saturating_add(BATCH);
        let rows = self.read(feed, &cursor.start(), limit).await?;
        let seen: BTreeSet<&str> = cursor.seen.iter().map(|(k, _)| k.as_str()).collect();
        let remembered = cursor.ahead(now);
        let mut ahead = remembered;
        let fresh: Vec<Written> = rows
            .into_iter()
            .filter(|w| !seen.contains(w.position.key.as_str()))
            .filter(|w| {
                ahead = ahead.saturating_add(usize::from(w.position.at > now));
                w.position.at <= now || ahead <= MAX_AHEAD
            })
            .take(BATCH)
            .collect();
        drop(seen);
        if remembered < MAX_AHEAD && ahead > MAX_AHEAD {
            tracing::error!(
                event = event.as_str(),
                "a writer's clock is far ahead: what else it wrote is announced when its time comes"
            );
        }
        let mut queued = 0usize;
        let mut failed = None;
        for w in fresh {
            if let Some(record) = w.record {
                let (severity, payload) = body(event, record, now)?;
                let told = cursor.told(&w.id);
                match notify(&self.state, event, severity, &payload, Some(&w.id), &told).await {
                    Ok(n) => {
                        queued = queued.saturating_add(n.queued);
                        if let Some(e) = n.failed {
                            cursor.partial = Some((w.id, [told, n.to].concat()));
                            failed = Some(e);
                            break;
                        }
                        cursor.partial = None;
                    }
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            // A writer whose clock is ahead does not hide what the others write.
            let at = w.position.at.min(now);
            cursor.since = cursor.since.max(at);
            cursor.seen.push((w.position.key, w.position.at));
        }
        cursor.forget();
        Ok((queued, failed))
    }

    /// One `miss_surge` when enough new request shapes appeared within the window.
    async fn surge(
        &self,
        cursor: &mut WatchCursor,
        now: Timestamp,
    ) -> Result<(usize, Option<StoreError>), StoreError> {
        let from = cursor.since.max(before(now, SURGE_WINDOW));
        let misses: Vec<_> = self
            .read(Feed::Misses, &Position::from(from), MAX_MISSES)
            .await?
            .into_iter()
            .filter(|w| w.position.at > from)
            .filter_map(|w| match w.record {
                Some(Record::Miss(m)) => Some(m),
                _ => None,
            })
            .collect();
        let count = u64::try_from(misses.len()).unwrap_or(u64::MAX);
        if count < self.miss_surge {
            // Keep the window from reaching back further than it counts.
            if cursor.since < before(now, SURGE_WINDOW) {
                cursor.since = from;
            }
            return Ok((0, None));
        }
        let profiles: BTreeSet<String> = misses.iter().map(|m| m.profile.to_string()).collect();
        let payload = serde_json::to_value(FidelityEventPayload {
            event: WebhookEvent::Fidelity,
            at: now,
            kind: "miss_surge".to_owned(),
            new_misses: count,
            since: from,
            profiles: profiles.into_iter().take(32).collect(),
        })
        .map_err(|e| StoreError::Unavailable(format!("serialisation: {e}")))?;
        let once = format!("miss_surge@{from}");
        let told = cursor.told(SURGE);
        match notify(
            &self.state,
            WebhookEvent::Fidelity,
            None,
            &payload,
            Some(&once),
            &told,
        )
        .await
        {
            Ok(n) => match n.failed {
                Some(e) => {
                    cursor.partial = Some((SURGE.to_owned(), [told, n.to].concat()));
                    Ok((n.queued, Some(e)))
                }
                None => {
                    cursor.partial = None;
                    cursor.since = now;
                    Ok((n.queued, None))
                }
            },
            Err(e) => Ok((0, Some(e))),
        }
    }
}
