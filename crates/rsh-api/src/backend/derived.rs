//! Typed reads of what the workers pipeline writes: the pipeline tables (`sessions`, `visits`,
//! `findings`, `source_links`, `alert_details`, migration 0003) and the intake tables
//! (`credential_records`, `enrichment_updates`, `quarantines`, migration 0004).
//!
//! [`DerivedRows`] is the read side of `rsh-workers`' `DerivedReader` (`query`, `aggregate`,
//! `session_row`, `credentials_of_session`, `enrichment_of_session`, `quarantines_by_code`)
//! on rsh-store's own query API over the same state store, with the same semantics: filters,
//! sort and keyset paging run in the store, every read is bounded. The API does not depend on
//! the workers' crate at run time (the workers' README names rsh-store's query API as the
//! equivalent read path); only the documents the workers keep for themselves are left out.

use std::sync::Arc;

use rsh_core::SessionId;
use rsh_store::state::{
    AggregateValue, Cond, CredentialRow, EnrichmentRow, Entity, QuarantineRow, RowAggregate,
    RowFilter, RowQuery, RowSort, SessionRow, SortedRecords, SqlValue, StateStore, StateStoreExt,
};

use super::store_error;
use crate::store::StoreError;

/// Longest identifier or code accepted as a filter value, bytes (longer ones match nothing).
const MAX_KEY_BYTES: usize = 256;

/// Typed, bounded reads of the pipeline's tables.
#[derive(Clone)]
pub struct DerivedRows {
    state: Arc<dyn StateStore>,
}

impl std::fmt::Debug for DerivedRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedRows").finish_non_exhaustive()
    }
}

impl DerivedRows {
    /// Over the state store the workers write.
    pub fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }

    /// The state store.
    pub fn state(&self) -> &Arc<dyn StateStore> {
        &self.state
    }

    fn page_size(&self) -> u32 {
        self.state.limits().max_list_rows.clamp(1, 500)
    }

    /// One sorted, filtered page of a typed table (filters, sort and keyset paging in the store).
    pub async fn query<E: Entity>(&self, query: &RowQuery) -> Result<SortedRecords<E>, StoreError> {
        self.state
            .query_records::<E>(query)
            .await
            .map_err(store_error)
    }

    /// An aggregate (count, distinct, min, max, top values) over the live rows of a typed
    /// table that match `filter`.
    pub async fn aggregate<E: Entity>(
        &self,
        filter: &RowFilter,
        aggregate: &RowAggregate,
    ) -> Result<AggregateValue, StoreError> {
        self.state
            .aggregate_rows(E::TABLE, filter, false, aggregate)
            .await
            .map_err(store_error)
    }

    /// The `sessions` row of a session (`None` when the pipeline has not summarised it).
    pub async fn session_row(&self, id: SessionId) -> Result<Option<SessionRow>, StoreError> {
        Ok(self
            .state
            .get::<SessionRow>(id)
            .await
            .map_err(store_error)?
            .map(|v| v.record))
    }

    /// The protected credential records of a session (no clear secret, no sealed material),
    /// oldest first, at most `max`.
    pub async fn credentials_of_session(
        &self,
        id: SessionId,
        max: usize,
    ) -> Result<Vec<CredentialRow>, StoreError> {
        self.by_session::<CredentialRow>(id, "observed_at", max)
            .await
    }

    /// The late enrichment updates of a session, oldest first, at most `max`.
    pub async fn enrichment_of_session(
        &self,
        id: SessionId,
        max: usize,
    ) -> Result<Vec<EnrichmentRow>, StoreError> {
        self.by_session::<EnrichmentRow>(id, "enriched_at", max)
            .await
    }

    /// The quarantined events with reason `code` (every code when `None`), newest first, at
    /// most `max`.
    pub async fn quarantines_by_code(
        &self,
        code: Option<&str>,
        max: usize,
    ) -> Result<Vec<QuarantineRow>, StoreError> {
        let mut q = RowQuery::new(self.page_size());
        if let Some(code) = code {
            if code.len() > MAX_KEY_BYTES {
                return Ok(Vec::new());
            }
            q.filter = RowFilter::Cond(Cond::Eq("code".into(), SqlValue::Text(code.to_owned())));
        }
        q.sort = vec![RowSort::new("quarantined_at", true)];
        q.id_descending = true;
        self.collect(q, max).await
    }

    /// Quarantined events per reason code (most frequent first, at most `limit` codes).
    pub async fn quarantine_codes(&self, limit: u32) -> Result<Vec<(String, u64)>, StoreError> {
        let v = self
            .aggregate::<QuarantineRow>(
                &RowFilter::All,
                &RowAggregate::Top {
                    column: "code".into(),
                    limit: limit.clamp(1, 100),
                },
            )
            .await?;
        Ok(match v {
            AggregateValue::Top(groups) => groups
                .into_iter()
                .filter_map(|(v, n)| match v {
                    SqlValue::Text(t) => Some((t, n)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        })
    }

    async fn by_session<E: Entity>(
        &self,
        id: SessionId,
        time_column: &str,
        max: usize,
    ) -> Result<Vec<E>, StoreError> {
        let mut q = RowQuery::new(self.page_size());
        q.filter = RowFilter::Cond(Cond::Eq(
            "session_id".into(),
            SqlValue::Text(id.to_string()),
        ));
        q.sort = vec![RowSort::new(time_column, false)];
        self.collect(q, max).await
    }

    async fn collect<E: Entity>(&self, mut q: RowQuery, max: usize) -> Result<Vec<E>, StoreError> {
        let mut out = Vec::new();
        if max == 0 {
            return Ok(out);
        }
        loop {
            let page = self.query::<E>(&q).await?;
            let n = page.items.len();
            for v in page.items {
                if out.len() >= max {
                    return Ok(out);
                }
                out.push(v.record);
            }
            match page.next {
                Some(next) if out.len() < max && n > 0 => q.after = Some(next),
                _ => return Ok(out),
            }
        }
    }
}
