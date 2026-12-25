//! [`CasActorStateStore`] over the `actor_state` table of the state database.
//!
//! Writes to one namespace are serialised by a transaction-scoped advisory lock (two-key form,
//! class [`ACTOR_LOCK_CLASS`], key `hashtext(namespace)`), which makes the per-namespace entry
//! limit exact and conditional writes atomic.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::ports::{ActorStateStore, PortError, Revisioned, SwapOutcome};
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use super::{
    ActorStateLimits, CasActorStateStore, CasOutcome, ScannedEntry, StateEntry, as_u64,
    expected_i64, expiry, revisioned, swap_outcome, validate,
};
use crate::error::{StoreError, StoreResult};
use crate::observer::{Backend, NoopObserver, StoreObserver};
use crate::state::PgStateStore;
use crate::state::pg::{from_odt, map_err, ts};
use crate::state::value::micros;

/// Advisory-lock class of actor-state namespaces (first key of the two-key form).
pub const ACTOR_LOCK_CLASS: i32 = 0x7273_6163;

const LIVE: &str = "(expires_at IS NULL OR expires_at > $3)";

/// Actor state in PostgreSQL.
#[derive(Clone)]
pub struct PgActorStateStore {
    pool: PgPool,
    env: Arc<dyn Env>,
    limits: ActorStateLimits,
    observer: Arc<dyn StoreObserver>,
}

impl std::fmt::Debug for PgActorStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgActorStateStore")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

enum Write {
    Put(Bytes, Option<Timestamp>),
    Delete,
}

impl PgActorStateStore {
    /// A store over `pool` (connections must be able to use `actor_state`).
    pub fn new(pool: PgPool, env: Arc<dyn Env>) -> Self {
        Self {
            pool,
            env,
            limits: ActorStateLimits::default(),
            observer: Arc::new(NoopObserver),
        }
    }

    /// A store sharing the pool and clock of a [`PgStateStore`].
    pub fn from_state_store(store: &PgStateStore) -> Self {
        Self::new(store.pool().clone(), store.env().clone())
    }

    /// Sets limits.
    pub fn with_limits(mut self, limits: ActorStateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the metrics observer.
    pub fn with_observer(mut self, observer: Arc<dyn StoreObserver>) -> Self {
        self.observer = observer;
        self
    }

    fn now(&self) -> Timestamp {
        micros(Timestamp::now(self.env.as_ref()))
    }

    async fn timed<T>(
        &self,
        op: &'static str,
        f: impl std::future::Future<Output = StoreResult<T>>,
    ) -> StoreResult<T> {
        let start = self.env.monotonic();
        let r = f.await;
        let elapsed = self.env.monotonic().saturating_sub(start);
        self.observer
            .operation(Backend::Postgres, op, elapsed, r.is_ok());
        r
    }

    async fn entry(&self, namespace: &str, key: &str) -> StoreResult<Option<StateEntry>> {
        validate(&self.limits, namespace, key, None)?;
        let now = ts(self.now());
        let row = sqlx::query(
            "SELECT value, revision, expires_at FROM actor_state \
             WHERE namespace = $1 AND key = $2 AND (expires_at IS NULL OR expires_at > $3)",
        )
        .bind(namespace)
        .bind(key)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_err)?;
        let Some(row) = row else { return Ok(None) };
        let value: Vec<u8> = row.try_get(0).map_err(map_err)?;
        let revision: i64 = row.try_get(1).map_err(map_err)?;
        let expires_at = match row
            .try_get::<Option<OffsetDateTime>, _>(2)
            .map_err(map_err)?
        {
            Some(t) => Some(from_odt(t)?),
            None => None,
        };
        Ok(Some(StateEntry {
            value: Bytes::from(value),
            revision,
            expires_at,
        }))
    }

    /// The one write path: optional revision check, then put or delete, in one transaction
    /// under the namespace lock. Returns the outcome and whether a live entry existed.
    async fn write(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<Option<i64>>,
        op: Write,
    ) -> StoreResult<(CasOutcome, bool)> {
        let now = ts(self.now());
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
            .bind(ACTOR_LOCK_CLASS)
            .bind(namespace)
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
        let row = sqlx::query(
            "SELECT revision, (expires_at IS NULL OR expires_at > $3) FROM actor_state \
             WHERE namespace = $1 AND key = $2 FOR UPDATE",
        )
        .bind(namespace)
        .bind(key)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_err)?;
        let exists = row.is_some();
        let current = match row {
            Some(r) => {
                let rev: i64 = r.try_get(0).map_err(map_err)?;
                let is_live: bool = r.try_get(1).map_err(map_err)?;
                is_live.then_some(rev)
            }
            None => None,
        };
        if let Some(exp) = expected
            && exp != current
        {
            tx.rollback().await.map_err(map_err)?;
            return Ok((CasOutcome::Conflict { current }, current.is_some()));
        }
        let outcome = match op {
            Write::Put(value, expires_at) => {
                if current.is_none() {
                    let max = i64::try_from(self.limits.max_entries).unwrap_or(i64::MAX);
                    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                        "SELECT count(*) FROM (SELECT 1 FROM actor_state \
                         WHERE namespace = $1 AND key <> $2 AND {LIVE} LIMIT $4) t"
                    )))
                    .bind(namespace)
                    .bind(key)
                    .bind(now)
                    .bind(max)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_err)?;
                    if n >= max {
                        tx.rollback().await.map_err(map_err)?;
                        return Err(crate::StoreError::LimitExceeded {
                            what: "actor-state entries per namespace",
                            limit: as_u64(self.limits.max_entries),
                        });
                    }
                }
                let revision: i64 = sqlx::query_scalar(
                    "INSERT INTO actor_state (namespace, key, value, expires_at, revision, updated_at) \
                     VALUES ($1, $2, $3, $4, nextval('actor_state_revision_seq'), $5) \
                     ON CONFLICT (namespace, key) DO UPDATE SET value = EXCLUDED.value, \
                     expires_at = EXCLUDED.expires_at, revision = EXCLUDED.revision, \
                     updated_at = EXCLUDED.updated_at RETURNING revision",
                )
                .bind(namespace)
                .bind(key)
                .bind(value.as_ref())
                .bind(expires_at.map(ts))
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_err)?;
                CasOutcome::Applied { revision }
            }
            Write::Delete => {
                if exists {
                    sqlx::query("DELETE FROM actor_state WHERE namespace = $1 AND key = $2")
                        .bind(namespace)
                        .bind(key)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_err)?;
                }
                CasOutcome::Applied {
                    revision: current.unwrap_or(0),
                }
            }
        };
        tx.commit().await.map_err(map_err)?;
        Ok((outcome, current.is_some()))
    }

    /// [`CasActorStateStore::scan_after`]: in the order of the primary key, which the index
    /// serves.
    async fn scan(
        &self,
        after: Option<(&str, &str)>,
        limit: usize,
    ) -> StoreResult<Vec<ScannedEntry>> {
        // A cursor is a position read from the table, whatever limits wrote it; the database
        // takes no NUL in a text.
        if after.is_some_and(|(n, k)| n.contains('\0') || k.contains('\0')) {
            return Err(StoreError::invalid("NUL in the cursor"));
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let now = ts(self.now());
        let query = match after {
            None => sqlx::query(
                "SELECT namespace, key, value, revision, expires_at FROM actor_state \
                 WHERE expires_at IS NULL OR expires_at > $1 \
                 ORDER BY namespace, key LIMIT $2",
            )
            .bind(now)
            .bind(limit),
            Some((namespace, key)) => sqlx::query(
                "SELECT namespace, key, value, revision, expires_at FROM actor_state \
                 WHERE (namespace, key) > ($3, $4) \
                 AND (expires_at IS NULL OR expires_at > $1) \
                 ORDER BY namespace, key LIMIT $2",
            )
            .bind(now)
            .bind(limit)
            .bind(namespace)
            .bind(key),
        };
        let rows = query.fetch_all(&self.pool).await.map_err(map_err)?;
        rows.into_iter()
            .map(|row| {
                let value: Vec<u8> = row.try_get(2).map_err(map_err)?;
                let expires_at = row
                    .try_get::<Option<OffsetDateTime>, _>(4)
                    .map_err(map_err)?
                    .map(from_odt)
                    .transpose()?;
                Ok(ScannedEntry {
                    namespace: row.try_get(0).map_err(map_err)?,
                    key: row.try_get(1).map_err(map_err)?,
                    entry: StateEntry {
                        value: Bytes::from(value),
                        revision: row.try_get(3).map_err(map_err)?,
                        expires_at,
                    },
                })
            })
            .collect()
    }

    async fn key_list(
        &self,
        namespace: &str,
        after: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<String>> {
        validate(&self.limits, namespace, after.unwrap_or(""), None)?;
        let limit = i64::try_from(limit.min(self.limits.max_entries)).unwrap_or(i64::MAX);
        sqlx::query_scalar(
            "SELECT key FROM actor_state \
             WHERE namespace = $1 AND (expires_at IS NULL OR expires_at > $2) \
             AND ($3::text IS NULL OR key COLLATE \"C\" > $3) \
             ORDER BY key COLLATE \"C\" LIMIT $4",
        )
        .bind(namespace)
        .bind(ts(self.now()))
        .bind(after)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)
    }
}

impl ActorStateStore for PgActorStateStore {
    fn get<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            let e = self.timed("actor_get", self.entry(namespace, key)).await?;
            Ok(e.map(|e| e.value))
        })
    }

    fn put<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, Some(&value))?;
            let expires_at = expiry(self.now(), ttl)?;
            self.timed(
                "actor_put",
                self.write(namespace, key, None, Write::Put(value, expires_at)),
            )
            .await?;
            Ok(())
        })
    }

    fn delete<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, None)?;
            let (_, existed) = self
                .timed(
                    "actor_delete",
                    self.write(namespace, key, None, Write::Delete),
                )
                .await?;
            Ok(existed)
        })
    }

    fn keys<'a>(
        &'a self,
        namespace: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, PortError>> {
        Box::pin(async move {
            Ok(self
                .timed("actor_keys", self.key_list(namespace, None, limit))
                .await?)
        })
    }

    fn supports_revisions(&self) -> bool {
        true
    }

    fn get_revisioned<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Revisioned>, PortError>> {
        Box::pin(async move {
            let e = CasActorStateStore::get_entry(self, namespace, key).await?;
            Ok(e.map(revisioned).transpose()?)
        })
    }

    fn compare_and_swap<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: Option<u64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        Box::pin(async move {
            let o = CasActorStateStore::compare_and_set(
                self,
                namespace,
                key,
                expected.map(expected_i64),
                value,
                ttl,
            )
            .await?;
            Ok(swap_outcome(o)?)
        })
    }

    fn delete_if_revision<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: u64,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        Box::pin(async move {
            let o = CasActorStateStore::compare_and_delete(
                self,
                namespace,
                key,
                expected_i64(expected),
            )
            .await?;
            Ok(swap_outcome(o)?)
        })
    }
}

impl CasActorStateStore for PgActorStateStore {
    fn get_entry<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<StateEntry>>> {
        Box::pin(self.timed("actor_get", self.entry(namespace, key)))
    }

    fn compare_and_set<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: Option<i64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, Some(&value))?;
            let expires_at = expiry(self.now(), ttl)?;
            let (o, _) = self
                .timed(
                    "actor_cas",
                    self.write(
                        namespace,
                        key,
                        Some(expected),
                        Write::Put(value, expires_at),
                    ),
                )
                .await?;
            Ok(o)
        })
    }

    fn compare_and_delete<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: i64,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, None)?;
            let (o, _) = self
                .timed(
                    "actor_cas_delete",
                    self.write(namespace, key, Some(Some(expected)), Write::Delete),
                )
                .await?;
            Ok(o)
        })
    }

    fn keys_after<'a>(
        &'a self,
        namespace: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(self.timed("actor_keys", self.key_list(namespace, after, limit)))
    }

    fn scan_after<'a>(
        &'a self,
        after: Option<(&'a str, &'a str)>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ScannedEntry>>> {
        Box::pin(self.timed("actor_scan", self.scan(after, limit)))
    }

    fn purge_expired(&self, limit: usize) -> BoxFuture<'_, StoreResult<u64>> {
        Box::pin(self.timed("actor_purge", async move {
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            let r = sqlx::query(
                "DELETE FROM actor_state WHERE (namespace, key) IN (\
                 SELECT namespace, key FROM actor_state WHERE expires_at <= $1 LIMIT $2)",
            )
            .bind(ts(self.now()))
            .bind(limit)
            .execute(&self.pool)
            .await
            .map_err(map_err)?;
            Ok(r.rows_affected())
        }))
    }

    fn limits(&self) -> ActorStateLimits {
        self.limits
    }
}
