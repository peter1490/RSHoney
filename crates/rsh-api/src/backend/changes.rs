//! [`ChangeFeed`] over the stores: every record by the time its row was written
//! (`created_at`), then by the row's id.

use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::{Sha256Digest, Timestamp};
use rsh_store::state::model::{ObjectKind, ObjectRecord, TokenTrip as TripRow};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    AlertDetails, Cond, Entity, RowCursor, RowFilter, RowQuery, RowSort, StateStore, StoredRow,
    TableSpec,
};
use uuid::Uuid;

use super::alerts::AlertRepository;
use super::docs::DocRepository;
use super::{StateShared, store_error, trips};
use crate::app::AppState;
use crate::modules::artifacts::model::ArtifactCatalog;
use crate::modules::profiles::model::Miss;
use crate::outbound::feed::{ChangeFeed, Feed, Position, Record, Written};
use crate::store::StoreError;

/// Up to `limit` rows of `table` satisfying `conds`, written at or after `at` (strictly after
/// `row` among those written at `at`), oldest first.
pub(crate) async fn rows_after(
    state: &dyn StateStore,
    table: &'static TableSpec,
    conds: Vec<Cond>,
    at: Timestamp,
    row: Option<Uuid>,
    limit: usize,
) -> Result<Vec<StoredRow>, StoreError> {
    let page = usize::try_from(state.limits().max_list_rows.max(1)).unwrap_or(usize::MAX);
    let mut filter = vec![RowFilter::Cond(Cond::Ge(
        "created_at".into(),
        SqlValue::Timestamp(at),
    ))];
    filter.extend(conds.into_iter().map(RowFilter::Cond));
    let filter = RowFilter::and(filter);
    let mut after = row.map(|id| RowCursor {
        values: vec![SqlValue::Timestamp(at)],
        id,
    });
    let mut out = Vec::new();
    while out.len() < limit {
        let mut q = RowQuery::new(u32::try_from(page.min(limit - out.len())).unwrap_or(1));
        q.filter = filter.clone();
        q.sort = vec![RowSort::new("created_at", false)];
        q.after = after;
        let got = state.query_rows(table, &q).await.map_err(store_error)?;
        let empty = got.rows.is_empty();
        out.extend(got.rows);
        match got.next {
            Some(next) if !empty => after = Some(next),
            _ => break,
        }
    }
    out.truncate(limit);
    Ok(out)
}

/// `record` read from row `id`, or `None` for a row that cannot be read: it is passed over, so
/// that it does not hold back what was written after it, and logged each time it is met.
fn readable<T>(table: &str, id: Uuid, record: Result<T, StoreError>) -> Option<T> {
    record
        .inspect_err(|e| {
            tracing::error!(error = %e, table, %id, "row cannot be read: nothing is announced of it");
        })
        .ok()
}

/// The store-backed [`ChangeFeed`].
pub struct StoreChangeFeed {
    state: Arc<dyn StateStore>,
    misses: DocRepository<Miss>,
}

impl StoreChangeFeed {
    /// A feed over `shared`'s tables.
    pub fn new(shared: Arc<StateShared>) -> Self {
        Self {
            state: shared.state.clone(),
            misses: DocRepository::new(shared, "miss", usize::MAX),
        }
    }

    async fn rows(
        &self,
        table: &'static TableSpec,
        conds: Vec<Cond>,
        after: &Position,
        limit: usize,
    ) -> Result<Vec<StoredRow>, StoreError> {
        rows_after(
            self.state.as_ref(),
            table,
            conds,
            after.at,
            after.key.parse().ok(),
            limit,
        )
        .await
    }

    async fn read(
        &self,
        app: &AppState,
        feed: Feed,
        after: &Position,
        limit: usize,
    ) -> Result<Vec<Written>, StoreError> {
        let at = |row: &StoredRow| Position {
            at: row.meta.created_at,
            key: row.id.to_string(),
        };
        Ok(match feed {
            Feed::Alerts => self
                .rows(AlertDetails::TABLE, Vec::new(), after, limit)
                .await?
                .iter()
                .map(|row| {
                    let alert = readable("alerts", row.id, AlertRepository::decode(row));
                    Written {
                        position: at(row),
                        id: alert
                            .as_ref()
                            .map_or_else(|| row.id.to_string(), |a| a.value.id.to_string()),
                        record: alert.map(|a| Record::Alert(Box::new(a.value))),
                    }
                })
                .collect(),
            Feed::Trips => self
                .rows(TripRow::TABLE, Vec::new(), after, limit)
                .await?
                .iter()
                .map(|row| {
                    let trip = readable("trips", row.id, trips::decode(row))
                        .and_then(|t| trips::trip_of(&t));
                    Written {
                        position: at(row),
                        id: trip
                            .as_ref()
                            .map_or_else(|| row.id.to_string(), |t| t.id.to_string()),
                        record: trip.map(|t| Record::Trip(Box::new(t))),
                    }
                })
                .collect(),
            Feed::Artifacts => {
                let catalog = app
                    .port::<dyn ArtifactCatalog>()
                    .ok_or_else(|| StoreError::Unavailable("no artifact catalogue".into()))?;
                let kind = Cond::Eq(
                    "kind".into(),
                    SqlValue::Text(ObjectKind::Artifact.as_str().to_owned()),
                );
                let mut out = Vec::new();
                for row in self
                    .rows(ObjectRecord::TABLE, vec![kind], after, limit)
                    .await?
                {
                    let id = rsh_core::ids::Id::from_uuid(row.id)
                        .map_err(|e| StoreError::Unavailable(format!("object id: {e}")))?;
                    let object = ObjectRecord::from_row(id, row.values.clone())
                        .map_err(|e| StoreError::Unavailable(format!("object row: {e}")));
                    let Some(object) = readable("objects", row.id, object) else {
                        out.push(Written {
                            position: at(&row),
                            id: row.id.to_string(),
                            record: None,
                        });
                        continue;
                    };
                    let record = match object.sha256.parse::<Sha256Digest>() {
                        Ok(digest) => catalog
                            .get(&digest)
                            .await?
                            .map(|a| Record::Artifact(Box::new(a.value.artifact))),
                        Err(_) => None,
                    };
                    out.push(Written {
                        position: at(&row),
                        id: object.sha256,
                        record,
                    });
                }
                out
            }
            Feed::Misses => self
                .misses
                .written_after(after.at, after.key.parse().ok(), limit)
                .await?
                .into_iter()
                .map(|(written, row, id, miss)| Written {
                    position: Position {
                        at: written,
                        key: row.to_string(),
                    },
                    id,
                    record: readable("misses", row, miss).map(|m| Record::Miss(Box::new(m))),
                })
                .collect(),
        })
    }
}

impl ChangeFeed for StoreChangeFeed {
    fn written<'a>(
        &'a self,
        state: &'a AppState,
        feed: Feed,
        after: &'a Position,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Written>, StoreError>> {
        Box::pin(self.read(state, feed, after, limit))
    }
}
