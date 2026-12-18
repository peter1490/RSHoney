//! The live feed on the stores: [`LiveTail`] follows the events store's `tail` (rows in write
//! order after a cursor), and for every session the new rows touch, publishes the session as
//! it now stands to the API's [`LiveHub`] and to the live pins ([`notify_pins`]).
//!
//! Bounded: one poll reads at most [`TailLimits::batch`] rows (only the session column), looks
//! up at most [`TailLimits::max_sessions`] sessions (the rest are counted, not published), and
//! only rows whose activity time is within [`TailLimits::window_seconds`] of the store's clock.
//! The caller (the server) runs [`LiveTail::run`] next to the HTTP server; tests call
//! [`LiveTail::poll_once`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_core::event::FlatValue;
use rsh_core::{SessionId, Timestamp};
use rsh_store::events::{EventStore, Filter, TailCursor, TailQuery};

use super::store_error;
use crate::app::AppState;
use crate::modules::live::pins::notify_pins;
use crate::modules::live::{LiveEvent, LiveHub, LiveKind};
use crate::modules::sessions::model::SessionStore;
use crate::store::StoreError;

/// The events-store column holding the session identifier.
const SESSION_COLUMN: &str = "rshoney_session_id";

/// Bounds of one poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailLimits {
    /// Most rows read per poll.
    pub batch: u32,
    /// Most sessions looked up and published per poll.
    pub max_sessions: usize,
    /// Only rows whose activity time is within this many seconds of the store's clock.
    pub window_seconds: u64,
}

impl Default for TailLimits {
    fn default() -> Self {
        Self {
            batch: 1_000,
            max_sessions: 200,
            window_seconds: 3_600,
        }
    }
}

/// What one poll did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TailReport {
    /// New rows read.
    pub rows: usize,
    /// Sessions published.
    pub sessions: usize,
    /// Sessions touched but not published (over [`TailLimits::max_sessions`], or gone).
    pub skipped: usize,
    /// Deliveries to subscribers.
    pub delivered: usize,
    /// Deliveries dropped (slow subscribers).
    pub dropped: usize,
    /// Pin notifications sent.
    pub notified: usize,
}

/// Follows the events store and feeds the live hub and the pins.
pub struct LiveTail {
    state: AppState,
    events: Arc<dyn EventStore>,
    sessions: Arc<dyn SessionStore>,
    limits: TailLimits,
    cursor: Mutex<Option<TailCursor>>,
}

impl LiveTail {
    /// A follower publishing through `state`'s [`LiveHub`] and pins, reading `events` and the
    /// sessions as `sessions` serves them. It starts at the latest rows.
    pub fn new(
        state: AppState,
        events: Arc<dyn EventStore>,
        sessions: Arc<dyn SessionStore>,
        limits: TailLimits,
    ) -> Self {
        Self {
            state,
            events,
            sessions,
            limits,
            cursor: Mutex::new(None),
        }
    }

    /// Reads the rows written since the previous poll and publishes the sessions they touch.
    pub async fn poll_once(&self) -> Result<TailReport, StoreError> {
        let q = TailQuery {
            filter: Filter::All,
            after: self.cursor.lock().clone(),
            limit: self.limits.batch.max(1),
            window_seconds: self.limits.window_seconds,
            columns: Some(vec![SESSION_COLUMN.to_owned()]),
        };
        let page = self.events.tail(&q).await.map_err(store_error)?;
        let mut report = TailReport {
            rows: page.rows.len(),
            ..TailReport::default()
        };
        // Per session, in first-seen order: the earliest and latest activity of the new rows.
        let mut touched: BTreeMap<SessionId, (usize, Timestamp, Timestamp)> = BTreeMap::new();
        for (i, row) in page.rows.iter().enumerate() {
            let Some(FlatValue::String(s)) = row.row.get(SESSION_COLUMN) else {
                continue;
            };
            let Ok(id) = s.parse::<SessionId>() else {
                continue;
            };
            let e = touched
                .entry(id)
                .or_insert((i, row.timestamp, row.timestamp));
            e.1 = e.1.min(row.timestamp);
            e.2 = e.2.max(row.timestamp);
        }
        let mut order: Vec<(SessionId, (usize, Timestamp, Timestamp))> =
            touched.into_iter().collect();
        order.sort_by_key(|(_, (i, _, _))| *i);
        let hub = self.state.port::<LiveHub>();
        for (n, (id, (_, first, last))) in order.into_iter().enumerate() {
            if n >= self.limits.max_sessions {
                report.skipped = report.skipped.saturating_add(1);
                continue;
            }
            let Some((record, _)) = self.sessions.get(id, 1).await? else {
                report.skipped = report.skipped.saturating_add(1);
                continue;
            };
            let session = record.summary;
            let kind = if session.ended_at.is_some() {
                LiveKind::SessionEnded
            } else if first <= session.started_at {
                LiveKind::SessionStarted
            } else {
                LiveKind::SessionUpdated
            };
            let event = LiveEvent {
                kind,
                at: last,
                session,
            };
            if let Some(h) = &hub {
                let p = h.publish(event.clone());
                report.delivered = report.delivered.saturating_add(p.delivered);
                report.dropped = report.dropped.saturating_add(p.dropped);
            }
            report.notified = report
                .notified
                .saturating_add(notify_pins(&self.state, &event).await);
            report.sessions = report.sessions.saturating_add(1);
        }
        if page.cursor.is_some() {
            *self.cursor.lock() = page.cursor;
        }
        Ok(report)
    }

    /// Polls every `every` until `stop` resolves; errors are logged and retried.
    pub async fn run(
        self: Arc<Self>,
        every: Duration,
        stop: impl std::future::Future<Output = ()>,
    ) {
        tokio::pin!(stop);
        loop {
            match self.poll_once().await {
                Ok(r) if r.skipped > 0 => {
                    tracing::warn!(skipped = r.skipped, "live tail: sessions not published");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "live tail: poll failed"),
            }
            tokio::select! {
                () = &mut stop => return,
                () = tokio::time::sleep(every) => {}
            }
        }
    }
}
