//! PostgreSQL backend of the state store (sqlx, runtime queries only, rustls).
//!
//! Every statement is built from the static table specifications (identifiers) with `$n`
//! placeholders (values); nothing from a caller is interpolated into SQL text.

use std::fmt::Write as _;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use sqlx::postgres::{PgArguments, PgConnectOptions, PgPool, PgPoolOptions, PgRow};
use sqlx::{AssertSqlSafe, Connection, Executor, PgConnection, Postgres, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::api::{
    Applied, ChangeSet, Cond, ListQuery, Op, OutboxMessage, RCond, RowPage, StateLimits,
    StateStore, validate_changes, validate_conditions, validate_list,
};
use super::audit::{self, AuditRecord};
use super::migrations::{self, MIGRATION_LOCK_KEY, MIGRATIONS, MIGRATIONS_TABLE};
use super::table::{HistoryEntry, HistoryOp, Meta, StoredRow, TableSpec, snapshot};
use super::value::{SqlType, SqlValue, micros};
use crate::config::{PostgresConfig, is_identifier};
use crate::error::{StoreError, StoreResult};
use crate::health::{HealthReport, SchemaVersion};
use crate::observer::{Backend, NoopObserver, StoreObserver};

type Query<'q> = sqlx::query::Query<'q, Postgres, PgArguments>;

/// Advisory-lock key serialising audit appends (`"rshaudt"`).
pub const AUDIT_LOCK_KEY: i64 = 0x0072_7368_6175_6474;

/// Maps a sqlx error to a store error (never echoes connection strings).
pub(crate) fn map_err(e: sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::Database(db) => {
            let code = db.code().map(|c| c.into_owned()).unwrap_or_default();
            let constraint = db.constraint().unwrap_or("unnamed").to_owned();
            let msg = db.message().chars().take(300).collect::<String>();
            match code.as_str() {
                "23505" | "23503" | "23514" | "23502" | "23P01" => {
                    StoreError::Constraint(format!("constraint {constraint} violated"))
                }
                "42501" => StoreError::Forbidden(msg),
                c if c.starts_with("28") => StoreError::Forbidden(msg),
                "57014" => StoreError::Timeout(msg),
                "40001" | "40P01" | "55P03" | "57P01" | "57P02" | "57P03" => {
                    StoreError::Unavailable(msg)
                }
                c if c.starts_with("08") || c.starts_with("53") => StoreError::Unavailable(msg),
                "42P01" | "42703" | "42883" => StoreError::Schema(msg),
                c if c.starts_with("22") => StoreError::Invalid(msg),
                _ => StoreError::Rejected(format!("{code}: {msg}")),
            }
        }
        sqlx::Error::PoolTimedOut => StoreError::Timeout("waiting for a connection".into()),
        sqlx::Error::PoolClosed | sqlx::Error::WorkerCrashed => StoreError::Closed,
        sqlx::Error::Io(e) => StoreError::Unavailable(format!("I/O: {}", e.kind())),
        sqlx::Error::Tls(_) => StoreError::Unavailable("TLS handshake failed".into()),
        sqlx::Error::Protocol(m) => StoreError::Unavailable(format!("protocol: {m}")),
        sqlx::Error::Configuration(_) => StoreError::invalid("invalid connection settings"),
        sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => {
            StoreError::Integrity("unexpected column value".into())
        }
        other => StoreError::Unavailable(other.to_string().chars().take(200).collect()),
    }
}

fn connect_options(cfg: &PostgresConfig) -> StoreResult<PgConnectOptions> {
    let opts = PgConnectOptions::from_str(cfg.url.expose())
        .map_err(|_| StoreError::invalid("postgres.url is not a valid connection URL"))?;
    Ok(opts.application_name("rsh-store"))
}

pub(crate) fn ts(t: Timestamp) -> OffsetDateTime {
    micros(t).as_offset_date_time()
}

pub(crate) fn from_odt(t: OffsetDateTime) -> StoreResult<Timestamp> {
    Timestamp::from_unix_nanos(t.unix_timestamp_nanos())
        .ok_or_else(|| StoreError::Integrity("timestamp out of range".into()))
}

fn bind<'q>(q: Query<'q>, v: &SqlValue, ty: SqlType) -> Query<'q> {
    match v {
        SqlValue::Null => match ty {
            SqlType::Uuid => q.bind(None::<Uuid>),
            SqlType::Text => q.bind(None::<String>),
            SqlType::BigInt => q.bind(None::<i64>),
            SqlType::Double => q.bind(None::<f64>),
            SqlType::Bool => q.bind(None::<bool>),
            SqlType::Timestamp => q.bind(None::<OffsetDateTime>),
            SqlType::TextArray => q.bind(None::<Vec<String>>),
            SqlType::Json => q.bind(None::<serde_json::Value>),
            SqlType::Bytes => q.bind(None::<Vec<u8>>),
            SqlType::Inet => q.bind(None::<IpNet>),
        },
        SqlValue::Uuid(u) => q.bind(*u),
        SqlValue::Text(s) => q.bind(s.clone()),
        SqlValue::BigInt(n) => q.bind(*n),
        SqlValue::Double(f) => q.bind(*f),
        SqlValue::Bool(b) => q.bind(*b),
        SqlValue::Timestamp(t) => q.bind(ts(*t)),
        SqlValue::TextArray(a) => q.bind(a.clone()),
        SqlValue::Json(j) => q.bind(j.clone()),
        SqlValue::Bytes(b) => q.bind(b.clone()),
        SqlValue::Inet(n) => q.bind(*n),
    }
}

fn get_value(row: &PgRow, idx: usize, ty: SqlType) -> StoreResult<SqlValue> {
    fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> SqlValue) -> SqlValue {
        v.map_or(SqlValue::Null, f)
    }
    Ok(match ty {
        SqlType::Uuid => opt(
            row.try_get::<Option<Uuid>, _>(idx).map_err(map_err)?,
            SqlValue::Uuid,
        ),
        SqlType::Text => opt(
            row.try_get::<Option<String>, _>(idx).map_err(map_err)?,
            SqlValue::Text,
        ),
        SqlType::BigInt => opt(
            row.try_get::<Option<i64>, _>(idx).map_err(map_err)?,
            SqlValue::BigInt,
        ),
        SqlType::Double => opt(
            row.try_get::<Option<f64>, _>(idx).map_err(map_err)?,
            SqlValue::Double,
        ),
        SqlType::Bool => opt(
            row.try_get::<Option<bool>, _>(idx).map_err(map_err)?,
            SqlValue::Bool,
        ),
        SqlType::Timestamp => match row
            .try_get::<Option<OffsetDateTime>, _>(idx)
            .map_err(map_err)?
        {
            Some(t) => SqlValue::Timestamp(from_odt(t)?),
            None => SqlValue::Null,
        },
        SqlType::TextArray => opt(
            row.try_get::<Option<Vec<String>>, _>(idx)
                .map_err(map_err)?,
            SqlValue::TextArray,
        ),
        SqlType::Json => opt(
            row.try_get::<Option<serde_json::Value>, _>(idx)
                .map_err(map_err)?,
            SqlValue::Json,
        ),
        SqlType::Bytes => opt(
            row.try_get::<Option<Vec<u8>>, _>(idx).map_err(map_err)?,
            SqlValue::Bytes,
        ),
        SqlType::Inet => opt(
            row.try_get::<Option<IpNet>, _>(idx).map_err(map_err)?,
            SqlValue::Inet,
        ),
    })
}

/// `id, revision, created_at, updated_at, deleted_at, <columns>`.
fn select_list(t: &TableSpec) -> String {
    let mut s = String::from("id, revision, created_at, updated_at, deleted_at");
    for c in t.columns {
        let _ = write!(s, ", {}", c.name);
    }
    s
}

fn decode_row(t: &TableSpec, row: &PgRow) -> StoreResult<StoredRow> {
    let id: Uuid = row.try_get(0).map_err(map_err)?;
    let revision: i64 = row.try_get(1).map_err(map_err)?;
    let created_at = from_odt(row.try_get(2).map_err(map_err)?)?;
    let updated_at = from_odt(row.try_get(3).map_err(map_err)?)?;
    let deleted_at = match row
        .try_get::<Option<OffsetDateTime>, _>(4)
        .map_err(map_err)?
    {
        Some(t) => Some(from_odt(t)?),
        None => None,
    };
    let mut values = Vec::with_capacity(t.columns.len());
    for (i, c) in t.columns.iter().enumerate() {
        values.push(get_value(row, i + 5, c.ty)?);
    }
    Ok(StoredRow {
        id,
        meta: Meta {
            revision,
            created_at,
            updated_at,
            deleted_at,
        },
        values,
    })
}

/// Placeholder counter.
struct Params(usize);

impl Params {
    fn next(&mut self) -> String {
        self.0 += 1;
        format!("${}", self.0)
    }
}

fn where_clause(
    conds: &[RCond],
    include_deleted: bool,
    p: &mut Params,
    binds: &mut Vec<(SqlValue, SqlType)>,
) -> String {
    let mut parts = Vec::new();
    if !include_deleted {
        parts.push("deleted_at IS NULL".to_string());
    }
    for c in conds {
        parts.push(match c {
            RCond::Cmp(col, ty, op, v) => {
                binds.push((v.clone(), *ty));
                format!("{col} {} {}", op.sql(), p.next())
            }
            RCond::In(col, ty, vals) => {
                let list: Vec<String> = vals
                    .iter()
                    .map(|v| {
                        binds.push((v.clone(), *ty));
                        p.next()
                    })
                    .collect();
                format!("{col} IN ({})", list.join(", "))
            }
            RCond::IsNull(col) => format!("{col} IS NULL"),
            RCond::NotNull(col) => format!("{col} IS NOT NULL"),
            RCond::Contains(col, v) => {
                binds.push((SqlValue::Text(v.clone()), SqlType::Text));
                format!("{} = ANY({col})", p.next())
            }
            RCond::Within(col, net) => {
                binds.push((SqlValue::Inet(*net), SqlType::Inet));
                format!("{col} <<= {}", p.next())
            }
        });
    }
    if parts.is_empty() {
        "TRUE".into()
    } else {
        parts.join(" AND ")
    }
}

/// Report of a migration run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationReport {
    /// Versions applied by this run.
    pub applied: Vec<i64>,
    /// Version now in force.
    pub version: SchemaVersion,
}

/// Applies pending migrations over a dedicated connection (as the login, without
/// `SET ROLE`), serialised by an advisory lock. Refuses a database whose recorded checksums
/// differ from this build's files or that has versions this build does not know.
pub async fn migrate(cfg: &PostgresConfig) -> StoreResult<MigrationReport> {
    let opts = connect_options(cfg)?;
    let mut conn = PgConnection::connect_with(&opts).await.map_err(map_err)?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_LOCK_KEY)
        .execute(&mut conn)
        .await
        .map_err(map_err)?;
    let result = run_migrations(&mut conn).await;
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK_KEY)
        .execute(&mut conn)
        .await;
    let _ = conn.close().await;
    result
}

async fn recorded_migrations(
    conn: impl Executor<'_, Database = Postgres>,
) -> StoreResult<Vec<(i64, String, String)>> {
    let rows =
        sqlx::query("SELECT version, name, checksum FROM rsh_schema_migrations ORDER BY version")
            .fetch_all(conn)
            .await
            .map_err(map_err)?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get::<i64, _>(0).map_err(map_err)?,
                r.try_get::<String, _>(1).map_err(map_err)?,
                r.try_get::<String, _>(2).map_err(map_err)?,
            ))
        })
        .collect()
}

fn check_recorded(recorded: &[(i64, String, String)]) -> StoreResult<()> {
    for (v, name, sum) in recorded {
        match MIGRATIONS.iter().find(|m| m.version == *v) {
            None => {
                return Err(StoreError::Schema(format!(
                    "database has migration {v} ({name}) unknown to this build"
                )));
            }
            Some(m) if m.checksum() != *sum => {
                return Err(StoreError::Schema(format!(
                    "checksum mismatch for migration {v} ({name}): the database was migrated \
                     with a different file"
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn version_of(recorded: &[(i64, String, String)]) -> Option<SchemaVersion> {
    use sha2::{Digest, Sha256};
    let last = recorded.last()?;
    let mut h = Sha256::new();
    for (v, _, sum) in recorded {
        h.update(v.to_be_bytes());
        h.update(sum.as_bytes());
    }
    Some(SchemaVersion {
        component: "state".into(),
        version: last.0,
        checksum: hex::encode(h.finalize()),
    })
}

async fn run_migrations(conn: &mut PgConnection) -> StoreResult<MigrationReport> {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS rsh_schema_migrations (\n    version bigint PRIMARY KEY,\n    \
         name text NOT NULL,\n    checksum text NOT NULL,\n    \
         applied_at timestamptz NOT NULL DEFAULT now()\n)",
    )
    .execute(&mut *conn)
    .await
    .map_err(map_err)?;
    let recorded = recorded_migrations(&mut *conn).await?;
    check_recorded(&recorded)?;
    let mut applied = Vec::new();
    for m in MIGRATIONS {
        if recorded.iter().any(|(v, _, _)| *v == m.version) {
            continue;
        }
        let mut tx = conn.begin().await.map_err(map_err)?;
        sqlx::raw_sql(AssertSqlSafe(m.sql))
            .execute(&mut *tx)
            .await
            .map_err(|e| match map_err(e) {
                StoreError::Rejected(msg) | StoreError::Schema(msg) | StoreError::Invalid(msg) => {
                    StoreError::Schema(format!("migration {} ({}): {msg}", m.version, m.name))
                }
                other => other,
            })?;
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {MIGRATIONS_TABLE} (version, name, checksum) VALUES ($1, $2, $3)"
        )))
        .bind(m.version)
        .bind(m.name)
        .bind(m.checksum())
        .execute(&mut *tx)
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        tracing::info!(
            version = m.version,
            name = m.name,
            "applied state-store migration"
        );
        applied.push(m.version);
    }
    let recorded = recorded_migrations(&mut *conn).await?;
    let version =
        version_of(&recorded).ok_or_else(|| StoreError::Schema("no migration recorded".into()))?;
    Ok(MigrationReport { applied, version })
}

/// The PostgreSQL state store.
pub struct PgStateStore {
    pool: PgPool,
    env: Arc<dyn Env>,
    limits: StateLimits,
    observer: Arc<dyn StoreObserver>,
}

impl std::fmt::Debug for PgStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStateStore")
            .field("pool_size", &self.pool.size())
            .finish_non_exhaustive()
    }
}

impl PgStateStore {
    /// Opens a pool (lazily: connections are made on first use). Every connection gets
    /// `statement_timeout`, UTC and, when `app_role` is set, `SET ROLE <app_role>`.
    pub fn connect(cfg: &PostgresConfig, env: Arc<dyn Env>) -> StoreResult<Self> {
        let opts = connect_options(cfg)?;
        let role = cfg.app_role.clone();
        if !role.is_empty() && !is_identifier(&role) {
            return Err(StoreError::invalid(
                "postgres.app_role must be a plain identifier",
            ));
        }
        let timeout = cfg.statement_timeout_ms;
        let pool = PgPoolOptions::new()
            .max_connections(cfg.max_connections.max(1))
            .min_connections(cfg.min_connections.min(cfg.max_connections))
            .acquire_timeout(Duration::from_millis(cfg.acquire_timeout_ms.max(1)))
            .after_connect(move |conn, _meta| {
                let role = role.clone();
                Box::pin(async move {
                    // Integers and a validated identifier only.
                    let mut setup =
                        format!("SET statement_timeout = {timeout}; SET TIME ZONE 'UTC';");
                    if !role.is_empty() {
                        let _ = write!(setup, " SET ROLE {role};");
                    }
                    sqlx::raw_sql(AssertSqlSafe(setup))
                        .execute(&mut *conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_lazy_with(opts);
        Ok(Self {
            pool,
            env,
            limits: StateLimits::default(),
            observer: Arc::new(NoopObserver),
        })
    }

    /// Sets the metrics observer.
    pub fn with_observer(mut self, observer: Arc<dyn StoreObserver>) -> Self {
        self.observer = observer;
        self
    }

    /// Sets limits.
    pub fn with_limits(mut self, limits: StateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The pool (for the actor-state store and jobs sharing it).
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The environment (clock) of the store.
    pub fn env(&self) -> &Arc<dyn Env> {
        &self.env
    }

    /// Closes the pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    fn now_us(&self) -> Timestamp {
        micros(Timestamp::now(self.env.as_ref()))
    }

    fn observe<T>(&self, op: &'static str, start: Instant, r: &StoreResult<T>) {
        self.observer
            .operation(Backend::Postgres, op, start.elapsed(), r.is_ok());
    }

    async fn diagnose(
        tx: &mut PgConnection,
        t: &'static TableSpec,
        id: Uuid,
        expected: i64,
        want_deleted: bool,
    ) -> StoreError {
        let q = sqlx::query(AssertSqlSafe(format!(
            "SELECT revision, deleted_at IS NOT NULL FROM {} WHERE id = $1",
            t.name
        )))
        .bind(id);
        match q.fetch_optional(&mut *tx).await {
            Err(e) => map_err(e),
            Ok(None) => StoreError::NotFound {
                kind: t.name,
                id: id.to_string(),
            },
            Ok(Some(row)) => {
                let rev: i64 = row.try_get(0).unwrap_or(0);
                let deleted: bool = row.try_get(1).unwrap_or(false);
                if want_deleted && !deleted {
                    StoreError::invalid(format!("{} {id} is not deleted", t.name))
                } else if !want_deleted && deleted {
                    StoreError::NotFound {
                        kind: t.name,
                        id: id.to_string(),
                    }
                } else {
                    StoreError::Conflict {
                        kind: t.name,
                        id: id.to_string(),
                        expected,
                        actual: Some(rev),
                    }
                }
            }
        }
    }

    async fn write_history(
        tx: &mut PgConnection,
        t: &'static TableSpec,
        row: &StoredRow,
        op: HistoryOp,
        at: Timestamp,
        actor: &str,
    ) -> StoreResult<()> {
        if !t.history {
            return Ok(());
        }
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {} (id, revision, operation, changed_at, changed_by, snapshot) \
             VALUES ($1, $2, $3, $4, $5, $6)",
            t.history_table()
        )))
        .bind(row.id)
        .bind(row.meta.revision)
        .bind(op.as_str())
        .bind(ts(at))
        .bind(actor.to_owned())
        .bind(snapshot(t, row))
        .execute(&mut *tx)
        .await
        .map_err(map_err)?;
        Ok(())
    }

    async fn apply_op(
        tx: &mut PgConnection,
        op: Op,
        now: Timestamp,
        actor: &str,
    ) -> StoreResult<Option<Meta>> {
        match op {
            Op::Insert {
                table: t,
                id,
                values,
            } => {
                let mut p = Params(0);
                let id_p = p.next();
                let now_p = p.next();
                let mut cols = String::new();
                let mut vals = String::new();
                for c in t.columns {
                    let _ = write!(cols, ", {}", c.name);
                    let _ = write!(vals, ", {}", p.next());
                }
                let sql = format!(
                    "INSERT INTO {} (id, revision, created_at, updated_at, deleted_at{cols}) \
                     VALUES ({id_p}, 1, {now_p}, {now_p}, NULL{vals})",
                    t.name
                );
                let mut q = sqlx::query(AssertSqlSafe(sql)).bind(id).bind(ts(now));
                for (c, v) in t.columns.iter().zip(&values) {
                    q = bind(q, v, c.ty);
                }
                q.execute(&mut *tx).await.map_err(map_err)?;
                let row = StoredRow {
                    id,
                    meta: Meta {
                        revision: 1,
                        created_at: now,
                        updated_at: now,
                        deleted_at: None,
                    },
                    values,
                };
                Self::write_history(tx, t, &row, HistoryOp::Insert, now, actor).await?;
                Ok(Some(row.meta))
            }
            Op::Update {
                table: t,
                id,
                expected_revision,
                values,
            } => {
                let mut p = Params(3);
                let mut sets = String::new();
                for c in t.columns {
                    let _ = write!(sets, ", {} = {}", c.name, p.next());
                }
                let sql = format!(
                    "UPDATE {} SET revision = revision + 1, updated_at = $3{sets} \
                     WHERE id = $1 AND revision = $2 AND deleted_at IS NULL RETURNING {}",
                    t.name,
                    select_list(t)
                );
                let mut q = sqlx::query(AssertSqlSafe(sql))
                    .bind(id)
                    .bind(expected_revision)
                    .bind(ts(now));
                for (c, v) in t.columns.iter().zip(&values) {
                    q = bind(q, v, c.ty);
                }
                match q.fetch_optional(&mut *tx).await.map_err(map_err)? {
                    Some(r) => {
                        let row = decode_row(t, &r)?;
                        Self::write_history(tx, t, &row, HistoryOp::Update, now, actor).await?;
                        Ok(Some(row.meta))
                    }
                    None => Err(Self::diagnose(tx, t, id, expected_revision, false).await),
                }
            }
            Op::Delete {
                table: t,
                id,
                expected_revision,
            } => {
                let sql = if t.soft_delete {
                    format!(
                        "UPDATE {} SET revision = revision + 1, updated_at = $3, deleted_at = $3 \
                         WHERE id = $1 AND revision = $2 AND deleted_at IS NULL RETURNING {}",
                        t.name,
                        select_list(t)
                    )
                } else {
                    format!(
                        "DELETE FROM {} WHERE id = $1 AND revision = $2 AND deleted_at IS NULL \
                         RETURNING {}",
                        t.name,
                        select_list(t)
                    )
                };
                let mut q = sqlx::query(AssertSqlSafe(sql))
                    .bind(id)
                    .bind(expected_revision);
                if t.soft_delete {
                    q = q.bind(ts(now));
                }
                match q.fetch_optional(&mut *tx).await.map_err(map_err)? {
                    Some(r) => {
                        let mut row = decode_row(t, &r)?;
                        if !t.soft_delete {
                            row.meta.revision = row.meta.revision.saturating_add(1);
                            row.meta.updated_at = now;
                        }
                        Self::write_history(tx, t, &row, HistoryOp::Delete, now, actor).await?;
                        Ok(t.soft_delete.then_some(row.meta))
                    }
                    None => Err(Self::diagnose(tx, t, id, expected_revision, false).await),
                }
            }
            Op::Restore {
                table: t,
                id,
                expected_revision,
            } => {
                let sql = format!(
                    "UPDATE {} SET revision = revision + 1, updated_at = $3, deleted_at = NULL \
                     WHERE id = $1 AND revision = $2 AND deleted_at IS NOT NULL RETURNING {}",
                    t.name,
                    select_list(t)
                );
                let q = sqlx::query(AssertSqlSafe(sql))
                    .bind(id)
                    .bind(expected_revision)
                    .bind(ts(now));
                match q.fetch_optional(&mut *tx).await.map_err(map_err)? {
                    Some(r) => {
                        let row = decode_row(t, &r)?;
                        Self::write_history(tx, t, &row, HistoryOp::Restore, now, actor).await?;
                        Ok(Some(row.meta))
                    }
                    None => Err(Self::diagnose(tx, t, id, expected_revision, true).await),
                }
            }
            Op::Purge { table: t, id } => {
                sqlx::query(AssertSqlSafe(format!(
                    "DELETE FROM {} WHERE id = $1",
                    t.name
                )))
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(map_err)?;
                if t.history {
                    sqlx::query(AssertSqlSafe(format!(
                        "DELETE FROM {} WHERE id = $1",
                        t.history_table()
                    )))
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_err)?;
                }
                Ok(None)
            }
        }
    }

    async fn apply_inner(&self, changes: &ChangeSet) -> StoreResult<Applied> {
        let ops = validate_changes(changes, &self.limits)?;
        let now = self.now_us();
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        let mut metas = Vec::with_capacity(ops.len());
        for op in ops {
            metas.push(Self::apply_op(&mut tx, op, now, &changes.actor).await?);
        }
        let mut audit_seqs = Vec::with_capacity(changes.audit.len());
        if !changes.audit.is_empty() {
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(AUDIT_LOCK_KEY)
                .execute(&mut *tx)
                .await
                .map_err(map_err)?;
            let last = sqlx::query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_err)?;
            let mut prev = match last {
                Some(r) => {
                    let seq: i64 = r.try_get(0).map_err(map_err)?;
                    let hash: Vec<u8> = r.try_get(1).map_err(map_err)?;
                    let hash: [u8; 32] = hash
                        .try_into()
                        .map_err(|_| StoreError::Integrity("audit hash length".into()))?;
                    Some((seq, hash))
                }
                None => None,
            };
            for a in &changes.audit {
                let details = audit::prepare(&changes.actor, a)?;
                let rec = audit::next_record(prev, now, &changes.actor, a, details)?;
                sqlx::query(
                    "INSERT INTO audit_log (seq, at, actor, action, subject_kind, subject_id, \
                     details, prev_hash, hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(rec.seq)
                .bind(ts(rec.at))
                .bind(rec.actor.clone())
                .bind(rec.action.clone())
                .bind(rec.subject_kind.clone())
                .bind(rec.subject_id.clone())
                .bind(rec.details.clone())
                .bind(rec.prev_hash.to_vec())
                .bind(rec.hash.to_vec())
                .execute(&mut *tx)
                .await
                .map_err(map_err)?;
                prev = Some((rec.seq, rec.hash));
                audit_seqs.push(rec.seq);
            }
        }
        for m in &changes.outbox {
            sqlx::query(
                "INSERT INTO outbox (topic, key, payload, created_at) VALUES ($1, $2, $3, $4)",
            )
            .bind(m.topic.clone())
            .bind(m.key.clone())
            .bind(m.payload.clone())
            .bind(ts(now))
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
        }
        tx.commit().await.map_err(map_err)?;
        Ok(Applied { metas, audit_seqs })
    }
}

impl StateStore for PgStateStore {
    fn now(&self) -> Timestamp {
        self.now_us()
    }

    fn limits(&self) -> StateLimits {
        self.limits
    }

    fn apply<'a>(&'a self, changes: &'a ChangeSet) -> BoxFuture<'a, StoreResult<Applied>> {
        Box::pin(async move {
            let start = Instant::now();
            let r = self.apply_inner(changes).await;
            self.observe("apply", start, &r);
            r
        })
    }

    fn get_row<'a>(
        &'a self,
        table: &'static TableSpec,
        id: Uuid,
    ) -> BoxFuture<'a, StoreResult<Option<StoredRow>>> {
        Box::pin(async move {
            let start = Instant::now();
            let sql = format!(
                "SELECT {} FROM {} WHERE id = $1",
                select_list(table),
                table.name
            );
            let r = async {
                let row = sqlx::query(AssertSqlSafe(sql))
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                row.map(|r| decode_row(table, &r)).transpose()
            }
            .await;
            self.observe("get", start, &r);
            r
        })
    }

    fn list_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, StoreResult<RowPage>> {
        Box::pin(async move {
            let start = Instant::now();
            let r = async {
                let conds = validate_list(table, query, &self.limits)?;
                let mut p = Params(0);
                let mut binds = Vec::new();
                let mut wh = where_clause(&conds, query.include_deleted, &mut p, &mut binds);
                if let Some(after) = query.after {
                    binds.push((SqlValue::Uuid(after), SqlType::Uuid));
                    let op = if query.descending { "<" } else { ">" };
                    let _ = write!(wh, " AND id {op} {}", p.next());
                }
                let sql = format!(
                    "SELECT {} FROM {} WHERE {wh} ORDER BY id {} LIMIT {}",
                    select_list(table),
                    table.name,
                    if query.descending { "DESC" } else { "ASC" },
                    u64::from(query.limit) + 1
                );
                let mut q = sqlx::query(AssertSqlSafe(sql));
                for (v, ty) in &binds {
                    q = bind(q, v, *ty);
                }
                let rows = q.fetch_all(&self.pool).await.map_err(map_err)?;
                let mut out = rows
                    .iter()
                    .map(|r| decode_row(table, r))
                    .collect::<StoreResult<Vec<_>>>()?;
                let want = usize::try_from(query.limit).unwrap_or(usize::MAX);
                let next = if out.len() > want {
                    out.truncate(want);
                    out.last().map(|r| r.id)
                } else {
                    None
                };
                self.observer
                    .rows_read(Backend::Postgres, "list", out.len() as u64);
                Ok(RowPage { rows: out, next })
            }
            .await;
            self.observe("list", start, &r);
            r
        })
    }

    fn count_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        conditions: &'a [Cond],
        include_deleted: bool,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            let conds = validate_conditions(table, conditions, &self.limits)?;
            let mut p = Params(0);
            let mut binds = Vec::new();
            let wh = where_clause(&conds, include_deleted, &mut p, &mut binds);
            let mut q = sqlx::query(AssertSqlSafe(format!(
                "SELECT count(*) FROM {} WHERE {wh}",
                table.name
            )));
            for (v, ty) in &binds {
                q = bind(q, v, *ty);
            }
            let row = q.fetch_one(&self.pool).await.map_err(map_err)?;
            let n: i64 = row.try_get(0).map_err(map_err)?;
            Ok(u64::try_from(n).unwrap_or(0))
        })
    }

    fn history<'a>(
        &'a self,
        table: &'static TableSpec,
        id: Uuid,
    ) -> BoxFuture<'a, StoreResult<Vec<HistoryEntry>>> {
        Box::pin(async move {
            if !table.history {
                return Err(StoreError::invalid(format!(
                    "{} keeps no history",
                    table.name
                )));
            }
            let rows = sqlx::query(AssertSqlSafe(format!(
                "SELECT revision, operation, changed_at, changed_by, snapshot FROM {} \
                 WHERE id = $1 ORDER BY revision",
                table.history_table()
            )))
            .bind(id)
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?;
            rows.iter()
                .map(|r| {
                    let op: String = r.try_get(1).map_err(map_err)?;
                    Ok(HistoryEntry {
                        revision: r.try_get(0).map_err(map_err)?,
                        operation: HistoryOp::parse(&op)
                            .ok_or_else(|| StoreError::Integrity("history operation".into()))?,
                        changed_at: from_odt(r.try_get(2).map_err(map_err)?)?,
                        changed_by: r.try_get(3).map_err(map_err)?,
                        snapshot: r.try_get(4).map_err(map_err)?,
                    })
                })
                .collect()
        })
    }

    fn audit_records(
        &self,
        after: i64,
        limit: u32,
    ) -> BoxFuture<'_, StoreResult<Vec<AuditRecord>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT seq, at, actor, action, subject_kind, subject_id, details, prev_hash, hash \
                 FROM audit_log WHERE seq > $1 ORDER BY seq LIMIT $2",
            )
            .bind(after)
            .bind(i64::from(limit.clamp(1, 10_000)))
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?;
            rows.iter()
                .map(|r| {
                    let hash32 = |v: Vec<u8>| -> StoreResult<[u8; 32]> {
                        v.try_into()
                            .map_err(|_| StoreError::Integrity("audit hash length".into()))
                    };
                    Ok(AuditRecord {
                        seq: r.try_get(0).map_err(map_err)?,
                        at: from_odt(r.try_get(1).map_err(map_err)?)?,
                        actor: r.try_get(2).map_err(map_err)?,
                        action: r.try_get(3).map_err(map_err)?,
                        subject_kind: r.try_get(4).map_err(map_err)?,
                        subject_id: r.try_get(5).map_err(map_err)?,
                        details: r.try_get(6).map_err(map_err)?,
                        prev_hash: hash32(r.try_get(7).map_err(map_err)?)?,
                        hash: hash32(r.try_get(8).map_err(map_err)?)?,
                    })
                })
                .collect()
        })
    }

    fn claim_outbox<'a>(
        &'a self,
        consumer: &'a str,
        limit: u32,
        lease: Duration,
    ) -> BoxFuture<'a, StoreResult<Vec<OutboxMessage>>> {
        Box::pin(async move {
            if consumer.is_empty() || consumer.len() > 256 || consumer.contains('\0') {
                return Err(StoreError::invalid("consumer must be 1..=256 bytes"));
            }
            let now = self.now_us();
            let until = micros(now.checked_add(lease).unwrap_or(now));
            let rows = sqlx::query(
                "UPDATE outbox SET claimed_by = $1, claimed_until = $2, attempts = attempts + 1 \
                 WHERE seq IN (SELECT seq FROM outbox WHERE delivered_at IS NULL \
                 AND (claimed_until IS NULL OR claimed_until < $3) ORDER BY seq LIMIT $4 \
                 FOR UPDATE SKIP LOCKED) \
                 RETURNING seq, topic, key, payload, created_at, attempts",
            )
            .bind(consumer.to_owned())
            .bind(ts(until))
            .bind(ts(now))
            .bind(i64::from(limit.clamp(1, 10_000)))
            .fetch_all(&self.pool)
            .await
            .map_err(map_err)?;
            let mut out = rows
                .iter()
                .map(|r| {
                    Ok(OutboxMessage {
                        seq: r.try_get(0).map_err(map_err)?,
                        topic: r.try_get(1).map_err(map_err)?,
                        key: r.try_get(2).map_err(map_err)?,
                        payload: r.try_get(3).map_err(map_err)?,
                        created_at: from_odt(r.try_get(4).map_err(map_err)?)?,
                        attempts: r.try_get(5).map_err(map_err)?,
                    })
                })
                .collect::<StoreResult<Vec<_>>>()?;
            out.sort_by_key(|m| m.seq);
            Ok(out)
        })
    }

    fn ack_outbox<'a>(
        &'a self,
        consumer: &'a str,
        seqs: &'a [i64],
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            if seqs.len() > 10_000 {
                return Err(StoreError::LimitExceeded {
                    what: "outbox acknowledgements",
                    limit: 10_000,
                });
            }
            let r = sqlx::query(
                "UPDATE outbox SET delivered_at = $1 WHERE seq = ANY($2) AND claimed_by = $3 \
                 AND delivered_at IS NULL",
            )
            .bind(ts(self.now_us()))
            .bind(seqs.to_vec())
            .bind(consumer.to_owned())
            .execute(&self.pool)
            .await
            .map_err(map_err)?;
            Ok(r.rows_affected())
        })
    }

    fn schema_version(&self) -> BoxFuture<'_, StoreResult<Option<SchemaVersion>>> {
        Box::pin(async move {
            match recorded_migrations(&self.pool).await {
                Ok(r) => Ok(version_of(&r)),
                Err(StoreError::Schema(_)) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }

    fn health(&self) -> BoxFuture<'_, HealthReport> {
        Box::pin(async move {
            let start = Instant::now();
            let ping = sqlx::query("SELECT 1").execute(&self.pool).await;
            let mut report = HealthReport::new(Backend::Postgres, start.elapsed());
            match ping {
                Err(e) => report.detail = Some(map_err(e).to_string()),
                Ok(_) => {
                    report.reachable = true;
                    match self.schema_version().await {
                        Ok(v) => {
                            let expected = migrations::expected_version();
                            report.schema_current = v.as_ref() == Some(&expected);
                            if v.is_none() {
                                report.detail = Some("schema not applied".into());
                            } else if !report.schema_current {
                                report.detail = Some(format!(
                                    "schema differs: this build expects {expected:?}"
                                ));
                            }
                            report.schema = v;
                        }
                        Err(e) => report.detail = Some(e.to_string()),
                    }
                }
            }
            report
        })
    }
}
