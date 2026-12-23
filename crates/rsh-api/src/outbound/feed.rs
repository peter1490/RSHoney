//! What was written since a point, in the order it was written: where the event watcher looks.
//!
//! A record's own time (`raised_at`, a sensor's clock) says nothing about when it reached the
//! store: a sensor that was cut off for days delivers its events late, and a wrong clock dates
//! them ahead. So the watcher reads by the time the row was written.

use std::collections::HashMap;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;

use crate::app::AppState;
use crate::list::ListQuery;
use crate::modules::artifacts::model::{Artifact, ArtifactCatalog, artifact_fields};
use crate::modules::detection::alerts::Alert;
use crate::modules::honeytokens::model::{TokenTrip, TripStore, trip_fields};
use crate::modules::profiles::model::Miss;
use crate::store::{Repository, StoreError};

/// Which records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Feed {
    /// Alerts.
    Alerts,
    /// Honeytoken trips.
    Trips,
    /// Captured artifacts.
    Artifacts,
    /// Unanswered request shapes.
    Misses,
}

/// A place in a feed: by the time of writing, then by a key that is stable and unique among
/// the records of the feed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    /// When the row was written (the writer's clock; rows commit out of order).
    pub at: Timestamp,
    /// The record's key; empty sorts before every record written at `at`.
    pub key: String,
}

impl Position {
    /// Before everything written at `at`.
    pub fn from(at: Timestamp) -> Self {
        Self {
            at,
            key: String::new(),
        }
    }
}

/// A record of a feed.
#[derive(Clone, Debug)]
pub enum Record {
    /// An alert.
    Alert(Box<Alert>),
    /// A trip.
    Trip(Box<TokenTrip>),
    /// An artifact.
    Artifact(Box<Artifact>),
    /// A miss.
    Miss(Box<Miss>),
}

/// One row of a feed.
#[derive(Clone, Debug)]
pub struct Written {
    /// Where it is in the feed.
    pub position: Position,
    /// The record's identifier.
    pub id: String,
    /// The record; `None` for a row that cannot be presented (it is passed over).
    pub record: Option<Record>,
}

/// Records in the order they were written.
pub trait ChangeFeed: Send + Sync + 'static {
    /// Up to `limit` records of `feed` after `after`, ascending by position.
    fn written<'a>(
        &'a self,
        state: &'a AppState,
        feed: Feed,
        after: &'a Position,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Written>, StoreError>>;
}

/// Most records of a feed [`MemoryChangeFeed`] looks at.
const MEMORY_SCAN: usize = 10_000;

/// [`ChangeFeed`] for in-memory repositories, which keep no write time: a record counts as
/// written when this feed first saw it. For tests and development only (the binary reads the
/// rows' own write times).
#[derive(Default)]
pub struct MemoryChangeFeed {
    noticed: Mutex<HashMap<(Feed, String), Timestamp>>,
}

impl MemoryChangeFeed {
    async fn records(state: &AppState, feed: Feed) -> Result<Vec<(String, Record)>, StoreError> {
        let gone = || StoreError::Unavailable(format!("no records to read for {feed:?}"));
        Ok(match feed {
            Feed::Alerts => state
                .port::<dyn Repository<Alert>>()
                .ok_or_else(gone)?
                .scan(MEMORY_SCAN)
                .await?
                .into_iter()
                .map(|(id, v)| (id, Record::Alert(Box::new(v.value))))
                .collect(),
            Feed::Misses => state
                .port::<dyn Repository<Miss>>()
                .ok_or_else(gone)?
                .scan(MEMORY_SCAN)
                .await?
                .into_iter()
                .map(|(id, v)| (id, Record::Miss(Box::new(v.value))))
                .collect(),
            Feed::Trips => state
                .port::<dyn TripStore>()
                .ok_or_else(gone)?
                .search(&ListQuery::all(trip_fields(), MEMORY_SCAN))
                .await?
                .items
                .into_iter()
                .map(|t| (t.id.to_string(), Record::Trip(Box::new(t))))
                .collect(),
            Feed::Artifacts => state
                .port::<dyn ArtifactCatalog>()
                .ok_or_else(gone)?
                .search(&ListQuery::all(artifact_fields(), MEMORY_SCAN))
                .await?
                .items
                .into_iter()
                .map(|a| (a.sha256.to_hex(), Record::Artifact(Box::new(a))))
                .collect(),
        })
    }
}

impl ChangeFeed for MemoryChangeFeed {
    fn written<'a>(
        &'a self,
        state: &'a AppState,
        feed: Feed,
        after: &'a Position,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Written>, StoreError>> {
        Box::pin(async move {
            let records = Self::records(state, feed).await?;
            let now = state.now();
            let mut noticed = self.noticed.lock();
            let mut out: Vec<Written> = records
                .into_iter()
                .filter_map(|(id, record)| {
                    let at = *noticed.entry((feed, id.clone())).or_insert(now);
                    let position = Position {
                        at,
                        key: id.clone(),
                    };
                    (position > *after).then_some(Written {
                        position,
                        id,
                        record: Some(record),
                    })
                })
                .collect();
            out.sort_by(|a, b| a.position.cmp(&b.position));
            out.truncate(limit);
            Ok(out)
        })
    }
}
