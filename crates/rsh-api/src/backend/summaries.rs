//! Session search on the summaries the workers pipeline writes (the `sessions` table, rsh-store
//! migration 0003), in front of [`EventSessionStore`].
//!
//! A search whose filter, sort and cursor map onto the table's columns runs there, pushed down
//! ([`super::rows`]): that is where the pipeline's verdicts live (severity, attack stage,
//! actor, source class). A search on event fields or free text over commands goes to the
//! events store, which can answer anything. Until the pipeline has written a first summary,
//! every search goes to the events store. A session's detail always comes from its events,
//! with the pipeline's summary laid over it when there is one, so a list row and its detail
//! agree.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rsh_base::BoxFuture;
use rsh_core::ids::kind as core;
use rsh_core::{SessionId, Sha256Digest};
use rsh_store::state::{
    Entity, RowFilter, RowQuery, SessionRow, StateStore, StateStoreExt, StoredRow,
};

use super::rows::{Col, RowMap, id_codec, page};
use super::sessions::EventSessionStore;
use super::store_error;
use crate::list::{ListQuery, PageOut};
use crate::modules::sessions::model::{SessionRecord, SessionStore, SessionSummary};
use crate::store::StoreError;

fn map() -> RowMap {
    RowMap {
        table: SessionRow::TABLE,
        columns: vec![
            Col::new("id", "id"),
            Col::new("started_at", "started_at"),
            Col::new("ended_at", "last_seen"),
            Col::new("decoy", "decoy_id"),
            Col::new("sensor", "sensor_id"),
            Col::new("source.ip", "source_ip"),
            Col::new("destination.port", "destination_port"),
            Col::new("protocol", "protocol"),
            Col::new("profile", "profile"),
            Col::new("transactions", "transaction_count"),
            Col::new("response_source", "response_sources"),
            Col::new("stage", "stage"),
            Col::new("vuln", "vulns"),
            Col::new("source_class", "source_class"),
            Col {
                field: "actor",
                column: "actor_id",
                id: Some(id_codec::<core::Actor>()),
            },
            Col::new("severity", "severity"),
            Col::new("credentials", "credential_count"),
        ],
        // Commands are not on the summary: free text goes to the events store.
        free_text: Vec::new(),
        id: id_codec::<core::Session>(),
    }
}

/// The API's summary of a pipeline row.
pub(crate) fn summary_of(r: &SessionRow) -> SessionSummary {
    SessionSummary {
        id: r.id,
        started_at: r.started_at,
        ended_at: Some(r.last_seen),
        decoy_id: r.decoy_id.clone(),
        sensor_id: r.sensor_id.clone(),
        source_ip: r.source_ip,
        destination_port: r.destination_port.and_then(|p| u16::try_from(p).ok()),
        protocol: r.protocol.clone(),
        profile: r.profile.clone(),
        transaction_count: u64::try_from(r.transaction_count).unwrap_or(0),
        response_sources: r
            .response_sources
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
        max_stage: r.stage.as_deref().and_then(|s| s.parse().ok()),
        vulns: r.vulns.clone(),
        source_class: r.source_class.as_deref().and_then(|s| s.parse().ok()),
        actor_id: r.actor_id,
        severity: r.severity,
        credential_count: u64::try_from(r.credential_count).unwrap_or(0),
        capture_sha256: r
            .capture_sha256
            .as_deref()
            .and_then(|s| s.parse::<Sha256Digest>().ok()),
    }
}

fn decode(row: &StoredRow) -> Result<SessionRow, StoreError> {
    let id = SessionId::from_uuid(row.id)
        .map_err(|e| StoreError::Unavailable(format!("session row id: {e}")))?;
    SessionRow::from_row(id, row.values.clone())
        .map_err(|e| StoreError::Unavailable(format!("session row: {e}")))
}

/// [`SessionStore`] on the pipeline's summaries, the events store behind it.
pub struct SummarySessionStore {
    state: Arc<dyn StateStore>,
    events: Arc<EventSessionStore>,
    map: RowMap,
    seen: AtomicBool,
}

impl SummarySessionStore {
    /// Over the state store's `sessions` table and the events store.
    pub fn new(state: Arc<dyn StateStore>, events: Arc<EventSessionStore>) -> Self {
        Self {
            state,
            events,
            map: map(),
            seen: AtomicBool::new(false),
        }
    }

    /// Whether the pipeline has written a summary (remembered once true).
    async fn pipeline_writes(&self) -> Result<bool, StoreError> {
        if self.seen.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let any = self
            .state
            .query_rows(SessionRow::TABLE, &RowQuery::new(1))
            .await
            .map_err(store_error)?;
        let seen = !any.rows.is_empty();
        if seen {
            self.seen.store(true, Ordering::Relaxed);
        }
        Ok(seen)
    }
}

impl SessionStore for SummarySessionStore {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        Box::pin(async move {
            if self.pipeline_writes().await?
                && let Some((rows, next)) =
                    page(self.state.as_ref(), &self.map, query, RowFilter::All).await?
            {
                let items = rows
                    .iter()
                    .map(|r| decode(r).map(|s| summary_of(&s)))
                    .collect::<Result<Vec<_>, _>>()?;
                return Ok(PageOut {
                    items,
                    next,
                    total: None,
                });
            }
            self.events.search(query).await
        })
    }

    fn get<'a>(
        &'a self,
        id: SessionId,
        max_transactions: usize,
    ) -> BoxFuture<'a, Result<Option<(SessionRecord, bool)>, StoreError>> {
        Box::pin(async move {
            let row = self
                .state
                .get::<SessionRow>(id)
                .await
                .map_err(store_error)?;
            let from_events = self.events.get(id, max_transactions).await?;
            Ok(match (from_events, row) {
                (Some((mut rec, more)), Some(r)) => {
                    rec.summary = summary_of(&r.record);
                    Some((rec, more))
                }
                (Some(x), None) => Some(x),
                (None, Some(r)) => Some((
                    SessionRecord {
                        summary: summary_of(&r.record),
                        transactions: Vec::new(),
                    },
                    false,
                )),
                (None, None) => None,
            })
        })
    }
}
