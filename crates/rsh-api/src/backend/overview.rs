//! The overview's figures on the state store, each one aggregate query pushed down to the store
//! (no row is read into the API):
//!
//! * [`StoreActivity`] ([`ActivityStats`]): the pipeline's `sessions` rows started in the
//!   window: count, distinct sources, and the most frequent products, vulnerabilities,
//!   severities, source classes and actors.
//! * [`StoreSignals`] ([`PlatformSignals`]): sessions on internal decoys (`sessions.exposure`),
//!   token trips (`honeytoken_trips.tripped_at`) and alerts raised in the window per severity
//!   (`alerts.first_seen`). The platform's state (decoy health, fidelity) has no row the
//!   pipeline writes: it answers "unknown" until the fleet and fidelity components store it.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::{ActorId, ExposureClass, Timestamp};
use rsh_store::state::model::{Alert as AlertRow, TokenTrip as TripRow};
use rsh_store::state::query::{AggregateValue, MAX_TOP, RowAggregate, RowFilter};
use rsh_store::state::value::SqlField;
use rsh_store::state::{Cond, Entity, SessionRow, SqlValue, StateStore, TableSpec};

use super::store_error;
use crate::modules::overview::ports::{
    ActivityFigures, ActivityStats, PlatformSignals, PlatformStatus, SignalFigures,
};
use crate::store::StoreError;

/// Rows of `column` in `[from, to)`.
fn window(column: &str, from: Timestamp, to: Timestamp) -> RowFilter {
    RowFilter::and([
        RowFilter::Cond(Cond::Ge(column.into(), SqlValue::Timestamp(from))),
        RowFilter::Cond(Cond::Lt(column.into(), SqlValue::Timestamp(to))),
    ])
}

async fn aggregate(
    state: &dyn StateStore,
    table: &'static TableSpec,
    filter: &RowFilter,
    what: RowAggregate,
) -> Result<AggregateValue, StoreError> {
    state
        .aggregate_rows(table, filter, false, &what)
        .await
        .map_err(store_error)
}

async fn count(
    state: &dyn StateStore,
    table: &'static TableSpec,
    filter: &RowFilter,
) -> Result<u64, StoreError> {
    match aggregate(state, table, filter, RowAggregate::Count).await? {
        AggregateValue::Count(n) => Ok(n),
        _ => Err(StoreError::Unavailable("unexpected aggregate".into())),
    }
}

async fn distinct(
    state: &dyn StateStore,
    table: &'static TableSpec,
    filter: &RowFilter,
    column: &str,
) -> Result<u64, StoreError> {
    match aggregate(
        state,
        table,
        filter,
        RowAggregate::CountDistinct(column.into()),
    )
    .await?
    {
        AggregateValue::Count(n) => Ok(n),
        _ => Err(StoreError::Unavailable("unexpected aggregate".into())),
    }
}

/// The most frequent values of `column`, and whether more groups exist.
async fn top_values(
    state: &dyn StateStore,
    table: &'static TableSpec,
    filter: &RowFilter,
    column: &str,
) -> Result<(Vec<(SqlValue, u64)>, bool), StoreError> {
    let what = RowAggregate::Top {
        column: column.into(),
        limit: MAX_TOP,
    };
    match aggregate(state, table, filter, what).await? {
        AggregateValue::Top(groups) => {
            let full = groups.len() >= MAX_TOP as usize;
            Ok((groups, full))
        }
        _ => Err(StoreError::Unavailable("unexpected aggregate".into())),
    }
}

/// [`top_values`] of a text column.
async fn top(
    state: &dyn StateStore,
    table: &'static TableSpec,
    filter: &RowFilter,
    column: &str,
) -> Result<(Vec<(String, u64)>, bool), StoreError> {
    let (groups, full) = top_values(state, table, filter, column).await?;
    let out = groups
        .into_iter()
        .filter_map(|(v, n)| match v {
            SqlValue::Text(s) => Some((s, n)),
            _ => None,
        })
        .collect();
    Ok((out, full))
}

fn add(map: &mut BTreeMap<String, u64>, key: String, n: u64) {
    let v = map.entry(key).or_insert(0);
    *v = v.saturating_add(n);
}

/// [`ActivityStats`] over the pipeline's `sessions` rows.
pub struct StoreActivity {
    state: Arc<dyn StateStore>,
}

impl StoreActivity {
    /// Aggregates over `state`'s `sessions` table.
    pub fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }
}

impl ActivityStats for StoreActivity {
    fn window<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<ActivityFigures, StoreError>> {
        Box::pin(async move {
            let st = self.state.as_ref();
            let t = SessionRow::TABLE;
            let f = window("started_at", from, to);
            let mut out = ActivityFigures {
                sessions: count(st, t, &f).await?,
                distinct_sources: distinct(st, t, &f, "source_ip").await?,
                ..ActivityFigures::default()
            };
            let (profiles, more) = top(st, t, &f, "profile").await?;
            out.truncated |= more;
            for (p, n) in profiles {
                let product = p.split('@').next().unwrap_or(&p);
                add(&mut out.by_product, crate::error::clip(product, 128), n);
            }
            for (column, map) in [
                ("vulns", &mut out.by_vuln),
                ("severity", &mut out.by_severity),
                ("source_class", &mut out.by_source_class),
            ] {
                let (groups, more) = top(st, t, &f, column).await?;
                out.truncated |= more;
                for (k, n) in groups {
                    add(map, crate::error::clip(&k, 64), n);
                }
            }
            let (actors, more) = top_values(st, t, &f, "actor_id").await?;
            out.truncated |= more;
            for (a, n) in actors {
                if let SqlValue::Uuid(u) = a
                    && let Ok(id) = ActorId::from_uuid(u)
                {
                    let v = out.by_actor.entry(id).or_insert(0);
                    *v = v.saturating_add(n);
                }
            }
            Ok(out)
        })
    }
}

/// [`PlatformSignals`] over the `sessions`, `honeytoken_trips` and `alerts` rows.
pub struct StoreSignals {
    state: Arc<dyn StateStore>,
}

impl StoreSignals {
    /// Counts over `state`.
    pub fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }
}

impl PlatformSignals for StoreSignals {
    fn window<'a>(
        &'a self,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<SignalFigures, StoreError>> {
        Box::pin(async move {
            let st = self.state.as_ref();
            let internal = RowFilter::and([
                window("started_at", from, to),
                RowFilter::Cond(Cond::Eq(
                    "exposure".into(),
                    ExposureClass::Internal.to_sql(),
                )),
            ]);
            let mut out = SignalFigures {
                internal_hits: count(st, SessionRow::TABLE, &internal).await?,
                token_trips: count(st, TripRow::TABLE, &window("tripped_at", from, to)).await?,
                ..SignalFigures::default()
            };
            let (groups, _) = top(
                st,
                AlertRow::TABLE,
                &window("first_seen", from, to),
                "severity",
            )
            .await?;
            for (k, n) in groups {
                add(&mut out.alerts_by_severity, k, n);
            }
            Ok(out)
        })
    }

    fn status<'a>(&'a self) -> BoxFuture<'a, Result<PlatformStatus, StoreError>> {
        Box::pin(async { Ok(PlatformStatus::default()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;
    use rsh_store::state::MemoryStateStore;

    #[tokio::test]
    async fn empty_store_answers_zeros() {
        let env = Arc::new(TestEnv::new(1_797_218_100, 1));
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env));
        let from = Timestamp::from_unix_seconds(1_797_000_000).unwrap();
        let to = Timestamp::from_unix_seconds(1_798_000_000).unwrap();
        let a = StoreActivity::new(state.clone())
            .window(from, to)
            .await
            .unwrap();
        assert_eq!(a, ActivityFigures::default());
        let s = StoreSignals::new(state).window(from, to).await.unwrap();
        assert_eq!(s, SignalFigures::default());
    }
}
