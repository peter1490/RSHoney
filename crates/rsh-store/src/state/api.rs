//! The state-store API: an object-safe row-level trait ([`StateStore`]) implemented by the
//! PostgreSQL backend and the in-memory double, and typed helpers over it
//! ([`StateStoreExt`]).

use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::ids::{Id, IdKind};
use serde::Serialize;
use uuid::Uuid;

use super::audit::{AuditInput, AuditRecord, AuditVerification, ChainVerifier};
use super::entity::{Entity, Versioned};
use super::table::{HistoryEntry, Meta, StoredRow, TableSpec};
use super::value::{SqlType, SqlValue};
use crate::error::{StoreError, StoreResult};
use crate::health::{HealthReport, SchemaVersion};

/// One write.
#[derive(Clone, Debug)]
pub enum Op {
    /// Inserts a row (revision 1).
    Insert {
        /// Table.
        table: &'static TableSpec,
        /// Identifier.
        id: Uuid,
        /// Entity columns.
        values: Vec<SqlValue>,
    },
    /// Replaces the entity columns of a live row at `expected_revision`.
    Update {
        /// Table.
        table: &'static TableSpec,
        /// Identifier.
        id: Uuid,
        /// Revision the caller read.
        expected_revision: i64,
        /// Entity columns.
        values: Vec<SqlValue>,
    },
    /// Deletes a live row at `expected_revision`: soft delete on tables that keep history of
    /// deletions, removal otherwise.
    Delete {
        /// Table.
        table: &'static TableSpec,
        /// Identifier.
        id: Uuid,
        /// Revision the caller read.
        expected_revision: i64,
    },
    /// Restores a soft-deleted row at `expected_revision`.
    Restore {
        /// Table.
        table: &'static TableSpec,
        /// Identifier.
        id: Uuid,
        /// Revision the caller read.
        expected_revision: i64,
    },
    /// Removes a row and its history whatever its state (retention, erasure). A missing row is
    /// not an error, so jobs can be re-run.
    Purge {
        /// Table.
        table: &'static TableSpec,
        /// Identifier.
        id: Uuid,
    },
    /// Replaces the snapshot of one history entry (erasure of personal data recorded in past
    /// revisions; tables with history only). The operation, time and author of the entry are
    /// kept. A missing entry is not an error, so erasures can be re-run.
    RewriteHistory {
        /// Table (with history).
        table: &'static TableSpec,
        /// Identifier.
        id: Uuid,
        /// Revision whose snapshot is replaced.
        revision: i64,
        /// The new snapshot.
        snapshot: serde_json::Value,
    },
}

/// A message for other components, written in the same transaction as the change it
/// announces (transactional outbox).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct OutboxInput {
    /// Topic (`desired_state.activated`, `alert.created`…).
    pub topic: String,
    /// Key (ordering and deduplication for consumers).
    pub key: String,
    /// Payload.
    pub payload: serde_json::Value,
}

/// A set of writes applied atomically: all operations, audit records and outbox messages, or
/// nothing.
#[derive(Clone, Debug, Default)]
pub struct ChangeSet {
    /// Principal making the change (user id, API key id, `system:<job>`).
    pub actor: String,
    /// Writes, in order.
    pub ops: Vec<Op>,
    /// Audit records to append.
    pub audit: Vec<AuditInput>,
    /// Outbox messages.
    pub outbox: Vec<OutboxInput>,
}

impl ChangeSet {
    /// An empty change set for `actor`.
    pub fn new(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            ..Self::default()
        }
    }

    /// Adds an operation.
    pub fn op(mut self, op: Op) -> Self {
        self.ops.push(op);
        self
    }

    /// Adds an audit record.
    pub fn audit(mut self, a: AuditInput) -> Self {
        self.audit.push(a);
        self
    }

    /// Adds an outbox message.
    pub fn outbox(mut self, m: OutboxInput) -> Self {
        self.outbox.push(m);
        self
    }
}

/// Result of [`StateStore::apply`]: per operation, the row's metadata after the change (`None`
/// when the row was removed).
#[derive(Clone, Debug, PartialEq)]
pub struct Applied {
    /// One entry per operation.
    pub metas: Vec<Option<Meta>>,
    /// Sequence numbers of the audit records appended.
    pub audit_seqs: Vec<i64>,
}

/// A condition on a column (entity or metadata). Values are bound, never interpolated.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub enum Cond {
    /// Equal (not null).
    Eq(String, SqlValue),
    /// Not null and different.
    Ne(String, SqlValue),
    /// Less than (numbers, timestamps, identifiers).
    Lt(String, SqlValue),
    /// At most.
    Le(String, SqlValue),
    /// Greater than.
    Gt(String, SqlValue),
    /// At least.
    Ge(String, SqlValue),
    /// One of (at least one value).
    In(String, Vec<SqlValue>),
    /// Is null.
    IsNull(String),
    /// Is not null.
    NotNull(String),
    /// Text array contains an element.
    Contains(String, String),
    /// Address column inside a network (inclusive: the network itself matches).
    Within(String, ipnet::IpNet),
}

/// A list request: conditions (all must hold), keyset pagination on `id` (UUIDv7, so creation
/// order).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ListQuery {
    /// Conditions.
    pub conditions: Vec<Cond>,
    /// Include soft-deleted rows.
    pub include_deleted: bool,
    /// Continue after this id.
    pub after: Option<Uuid>,
    /// Newest first.
    pub descending: bool,
    /// Most rows (1 ..= the store's limit).
    pub limit: u32,
}

impl ListQuery {
    /// Live rows, oldest first.
    pub fn new(limit: u32) -> Self {
        Self {
            conditions: Vec::new(),
            include_deleted: false,
            after: None,
            descending: false,
            limit,
        }
    }

    /// Adds a condition.
    pub fn when(mut self, c: Cond) -> Self {
        self.conditions.push(c);
        self
    }
}

/// A page of rows.
#[derive(Clone, Debug, PartialEq)]
pub struct RowPage {
    /// Rows.
    pub rows: Vec<StoredRow>,
    /// Id to continue after, when more rows may follow.
    pub next: Option<Uuid>,
}

/// A page of records.
#[derive(Clone, Debug, PartialEq)]
pub struct Page<E> {
    /// Records.
    pub items: Vec<Versioned<E>>,
    /// Id to continue after.
    pub next: Option<Uuid>,
}

/// A sorted page of records ([`StateStoreExt::query_records`]).
#[derive(Clone, Debug, PartialEq)]
pub struct SortedRecords<E> {
    /// Records, in order.
    pub items: Vec<Versioned<E>>,
    /// Position of the last record, when more may follow.
    pub next: Option<super::query::RowCursor>,
}

/// An outbox message handed to a consumer.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct OutboxMessage {
    /// Sequence number (increasing; gaps possible in PostgreSQL after rollbacks).
    pub seq: i64,
    /// Topic.
    pub topic: String,
    /// Key.
    pub key: String,
    /// Payload.
    pub payload: serde_json::Value,
    /// When written.
    pub created_at: Timestamp,
    /// Deliveries attempted, this one included.
    pub attempts: i64,
}

/// What [`StateStore::rewrite_outbox`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboxRewrite {
    /// The last message examined; `None` when there is none after the position given.
    pub last: Option<i64>,
    /// Messages that changed.
    pub changed: u64,
}

/// Limits of the state store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateLimits {
    /// Most rows per list page.
    pub max_list_rows: u32,
    /// Most operations per change set.
    pub max_ops: usize,
    /// Most conditions per list request.
    pub max_conditions: usize,
    /// Most values in an `In` condition.
    pub max_in_values: usize,
}

impl Default for StateLimits {
    fn default() -> Self {
        Self {
            max_list_rows: 1_000,
            max_ops: 1_000,
            max_conditions: 32,
            max_in_values: 1_000,
        }
    }
}

/// The state store, row level. Object-safe: hold it as `Arc<dyn StateStore>`; the typed API
/// is [`StateStoreExt`].
pub trait StateStore: Send + Sync {
    /// The store's clock (the `Env` it was built with).
    fn now(&self) -> Timestamp;
    /// Limits in force.
    fn limits(&self) -> StateLimits;
    /// Applies a change set atomically.
    fn apply<'a>(&'a self, changes: &'a ChangeSet) -> BoxFuture<'a, StoreResult<Applied>>;
    /// A row, deleted or not.
    fn get_row<'a>(
        &'a self,
        table: &'static TableSpec,
        id: Uuid,
    ) -> BoxFuture<'a, StoreResult<Option<StoredRow>>>;
    /// Rows matching a query.
    fn list_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, StoreResult<RowPage>>;
    /// Number of rows matching conditions.
    fn count_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        conditions: &'a [Cond],
        include_deleted: bool,
    ) -> BoxFuture<'a, StoreResult<u64>>;
    /// History of a row (tables with history), oldest first.
    fn history<'a>(
        &'a self,
        table: &'static TableSpec,
        id: Uuid,
    ) -> BoxFuture<'a, StoreResult<Vec<HistoryEntry>>>;
    /// Audit records with `seq > after`, in order.
    fn audit_records(&self, after: i64, limit: u32)
    -> BoxFuture<'_, StoreResult<Vec<AuditRecord>>>;
    /// Claims up to `limit` undelivered messages for `lease` (messages whose lease expired are
    /// handed out again).
    fn claim_outbox<'a>(
        &'a self,
        consumer: &'a str,
        limit: u32,
        lease: Duration,
    ) -> BoxFuture<'a, StoreResult<Vec<OutboxMessage>>>;
    /// Marks messages claimed by `consumer` as delivered; returns how many were.
    fn ack_outbox<'a>(
        &'a self,
        consumer: &'a str,
        seqs: &'a [i64],
    ) -> BoxFuture<'a, StoreResult<u64>>;
    /// Rewrites messages with `seq > after`, delivered or not, in order, at most `limit` of
    /// them: `rewrite` changes the key and the payload of a message and says whether it did.
    /// An erasure uses it, so that no queued message keeps an erased address.
    fn rewrite_outbox<'a>(
        &'a self,
        after: i64,
        limit: u32,
        rewrite: &'a (dyn Fn(&mut OutboxMessage) -> bool + Send + Sync),
    ) -> BoxFuture<'a, StoreResult<OutboxRewrite>>;
    /// Applied schema version.
    fn schema_version(&self) -> BoxFuture<'_, StoreResult<Option<SchemaVersion>>>;
    /// Rows matching a filter tree, sorted, one keyset page ([`super::query`]). Backends of
    /// this crate implement it; the default refuses.
    fn query_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        query: &'a super::query::RowQuery,
    ) -> BoxFuture<'a, StoreResult<super::query::SortedPage>> {
        let _ = (table, query);
        Box::pin(async { Err(StoreError::invalid("sorted queries are not supported")) })
    }
    /// An aggregate over the rows matching a filter tree ([`super::query`]). Backends of this
    /// crate implement it; the default refuses.
    fn aggregate_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        filter: &'a super::query::RowFilter,
        include_deleted: bool,
        aggregate: &'a super::query::RowAggregate,
    ) -> BoxFuture<'a, StoreResult<super::query::AggregateValue>> {
        let _ = (table, filter, include_deleted, aggregate);
        Box::pin(async { Err(StoreError::invalid("aggregates are not supported")) })
    }
    /// Health.
    fn health(&self) -> BoxFuture<'_, HealthReport>;
}

// ---------------------------------------------------------------------------------------------
// Validation shared by the backends
// ---------------------------------------------------------------------------------------------

/// A validated condition.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum RCond {
    Cmp(&'static str, SqlType, CmpOp, SqlValue),
    In(&'static str, SqlType, Vec<SqlValue>),
    IsNull(&'static str),
    NotNull(&'static str),
    Contains(&'static str, String),
    Within(&'static str, ipnet::IpNet),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    pub(crate) fn sql(self) -> &'static str {
        match self {
            CmpOp::Eq => "=",
            CmpOp::Ne => "<>",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
        }
    }
}

fn column_of(table: &'static TableSpec, name: &str) -> StoreResult<(&'static str, SqlType)> {
    if let Some((n, t)) = super::table::META_COLUMNS.iter().find(|(n, _)| *n == name) {
        return Ok((n, *t));
    }
    table
        .columns
        .iter()
        .find(|c| c.name == name)
        .map(|c| (c.name, c.ty))
        .ok_or_else(|| {
            StoreError::invalid(format!(
                "{} has no column {:?}",
                table.name,
                name.chars().take(64).collect::<String>()
            ))
        })
}

fn check_value(col: &str, ty: SqlType, v: SqlValue) -> StoreResult<SqlValue> {
    if v.is_null() {
        return Err(StoreError::invalid(format!(
            "{col}: compare with null using IsNull"
        )));
    }
    if !v.matches(ty) {
        return Err(StoreError::invalid(format!(
            "{col}: value of the wrong type"
        )));
    }
    if let Some(p) = v.problem() {
        return Err(StoreError::invalid(format!("{col}: {p}")));
    }
    Ok(v.normalised())
}

pub(crate) fn validate_conditions(
    table: &'static TableSpec,
    conds: &[Cond],
    limits: &StateLimits,
) -> StoreResult<Vec<RCond>> {
    if conds.len() > limits.max_conditions {
        return Err(StoreError::LimitExceeded {
            what: "conditions",
            limit: limits.max_conditions as u64,
        });
    }
    let mut out = Vec::with_capacity(conds.len());
    for c in conds {
        let rc = match c {
            Cond::Eq(n, v) | Cond::Ne(n, v) => {
                let (name, ty) = column_of(table, n)?;
                if matches!(ty, SqlType::Json | SqlType::Bytes | SqlType::TextArray) {
                    return Err(StoreError::invalid(format!("{name} cannot be compared")));
                }
                let op = if matches!(c, Cond::Eq(..)) {
                    CmpOp::Eq
                } else {
                    CmpOp::Ne
                };
                RCond::Cmp(name, ty, op, check_value(name, ty, v.clone())?)
            }
            Cond::Lt(n, v) | Cond::Le(n, v) | Cond::Gt(n, v) | Cond::Ge(n, v) => {
                let (name, ty) = column_of(table, n)?;
                // Text ordering depends on the database collation: not offered.
                if !matches!(
                    ty,
                    SqlType::BigInt | SqlType::Double | SqlType::Timestamp | SqlType::Uuid
                ) {
                    return Err(StoreError::invalid(format!("{name} cannot be ordered")));
                }
                let op = match c {
                    Cond::Lt(..) => CmpOp::Lt,
                    Cond::Le(..) => CmpOp::Le,
                    Cond::Gt(..) => CmpOp::Gt,
                    _ => CmpOp::Ge,
                };
                RCond::Cmp(name, ty, op, check_value(name, ty, v.clone())?)
            }
            Cond::In(n, values) => {
                let (name, ty) = column_of(table, n)?;
                if matches!(ty, SqlType::Json | SqlType::Bytes | SqlType::TextArray) {
                    return Err(StoreError::invalid(format!("{name} cannot be compared")));
                }
                if values.is_empty() || values.len() > limits.max_in_values {
                    return Err(StoreError::invalid(format!(
                        "{name}: In needs 1 ..= {} values",
                        limits.max_in_values
                    )));
                }
                let vals = values
                    .iter()
                    .map(|v| check_value(name, ty, v.clone()))
                    .collect::<StoreResult<Vec<_>>>()?;
                RCond::In(name, ty, vals)
            }
            Cond::IsNull(n) | Cond::NotNull(n) => {
                let (name, _) = column_of(table, n)?;
                let nullable = name == "deleted_at"
                    || table.columns.iter().any(|c| c.name == name && c.nullable);
                if !nullable {
                    return Err(StoreError::invalid(format!("{name} is never null")));
                }
                if matches!(c, Cond::IsNull(_)) {
                    RCond::IsNull(name)
                } else {
                    RCond::NotNull(name)
                }
            }
            Cond::Contains(n, v) => {
                let (name, ty) = column_of(table, n)?;
                if ty != SqlType::TextArray {
                    return Err(StoreError::invalid(format!("{name} is not an array")));
                }
                if v.contains('\0') {
                    return Err(StoreError::invalid(format!("{name}: NUL in value")));
                }
                RCond::Contains(name, v.clone())
            }
            Cond::Within(n, net) => {
                let (name, ty) = column_of(table, n)?;
                if ty != SqlType::Inet {
                    return Err(StoreError::invalid(format!("{name} is not an address")));
                }
                RCond::Within(name, net.trunc())
            }
        };
        out.push(rc);
    }
    Ok(out)
}

pub(crate) fn validate_list(
    table: &'static TableSpec,
    q: &ListQuery,
    limits: &StateLimits,
) -> StoreResult<Vec<RCond>> {
    if q.limit == 0 || q.limit > limits.max_list_rows {
        return Err(StoreError::LimitExceeded {
            what: "list rows",
            limit: u64::from(limits.max_list_rows),
        });
    }
    validate_conditions(table, &q.conditions, limits)
}

/// Checks a change set before any backend touches storage; returns rows normalised.
pub(crate) fn validate_changes(changes: &ChangeSet, limits: &StateLimits) -> StoreResult<Vec<Op>> {
    if changes.ops.len() > limits.max_ops {
        return Err(StoreError::LimitExceeded {
            what: "operations per change set",
            limit: limits.max_ops as u64,
        });
    }
    if changes.actor.is_empty() || changes.actor.contains('\0') || changes.actor.len() > 1024 {
        return Err(StoreError::invalid(
            "actor must be 1..=1024 bytes without NUL",
        ));
    }
    for a in &changes.audit {
        super::audit::prepare(&changes.actor, a)?;
    }
    for m in &changes.outbox {
        let bad = |s: &str| s.is_empty() || s.len() > 512 || s.contains('\0');
        if bad(&m.topic) || m.key.len() > 512 || m.key.contains('\0') {
            return Err(StoreError::invalid(
                "outbox topic must be 1..=512 bytes, key at most 512, without NUL",
            ));
        }
        if SqlValue::Json(m.payload.clone()).problem().is_some() {
            return Err(StoreError::invalid("outbox payload contains NUL"));
        }
    }
    let mut out = Vec::with_capacity(changes.ops.len());
    for op in &changes.ops {
        out.push(match op {
            Op::Insert { table, id, values } => Op::Insert {
                table,
                id: *id,
                values: table
                    .validate_row(values.clone())
                    .map_err(StoreError::Invalid)?,
            },
            Op::Update {
                table,
                id,
                expected_revision,
                values,
            } => Op::Update {
                table,
                id: *id,
                expected_revision: *expected_revision,
                values: table
                    .validate_row(values.clone())
                    .map_err(StoreError::Invalid)?,
            },
            Op::Restore { table, .. } if !table.soft_delete => {
                return Err(StoreError::invalid(format!(
                    "{} does not soft-delete",
                    table.name
                )));
            }
            Op::RewriteHistory { table, .. } if !table.history => {
                return Err(StoreError::invalid(format!(
                    "{} keeps no history",
                    table.name
                )));
            }
            Op::RewriteHistory { snapshot, .. }
                if SqlValue::Json(snapshot.clone()).problem().is_some() =>
            {
                return Err(StoreError::invalid("history snapshot contains NUL"));
            }
            other => other.clone(),
        });
    }
    Ok(out)
}

/// Constraint name of a unique index (as in the DDL).
pub(crate) fn unique_name(table: &TableSpec, cols: &[&str]) -> String {
    format!("{}_{}_key", table.name, cols.join("_"))
}

/// Constraint name of a foreign key (PostgreSQL's default).
pub(crate) fn fkey_name(table: &str, col: &str) -> String {
    format!("{table}_{col}_fkey")
}

// ---------------------------------------------------------------------------------------------
// Typed helpers
// ---------------------------------------------------------------------------------------------

fn kind_name<E: Entity>() -> &'static str {
    <E::Kind as IdKind>::NAME
}

fn decode<E: Entity>(row: StoredRow) -> StoreResult<Versioned<E>> {
    let id = Id::<E::Kind>::from_uuid(row.id)
        .map_err(|e| StoreError::Integrity(format!("{}: {e}", E::TABLE.name)))?;
    let record = E::from_row(id, row.values).map_err(StoreError::Integrity)?;
    Ok(Versioned {
        record,
        meta: row.meta,
    })
}

fn first_meta(applied: Applied) -> StoreResult<Meta> {
    applied
        .metas
        .into_iter()
        .next()
        .flatten()
        .ok_or_else(|| StoreError::Integrity("no metadata returned".into()))
}

/// Typed operations over any [`StateStore`]. Every write appends an audit record
/// (`<table>.<operation>`) in the same transaction.
pub trait StateStoreExt: StateStore {
    /// Inserts a record.
    fn create<'a, E: Entity>(
        &'a self,
        actor: &'a str,
        record: &'a E,
    ) -> BoxFuture<'a, StoreResult<Versioned<E>>> {
        Box::pin(async move {
            let cs = ChangeSet::new(actor)
                .op(Op::Insert {
                    table: E::TABLE,
                    id: record.id().uuid(),
                    values: record.to_row(),
                })
                .audit(AuditInput::new(
                    format!("{}.create", E::TABLE.name),
                    kind_name::<E>(),
                    record.id().to_string(),
                ));
            let meta = first_meta(self.apply(&cs).await?)?;
            let stored = self.get_row(E::TABLE, record.id().uuid()).await?;
            match stored {
                Some(row) => decode(row),
                None => Ok(Versioned {
                    record: record.clone(),
                    meta,
                }),
            }
        })
    }

    /// A live record.
    fn get<'a, E: Entity>(
        &'a self,
        id: Id<E::Kind>,
    ) -> BoxFuture<'a, StoreResult<Option<Versioned<E>>>> {
        Box::pin(async move {
            match self.get_row(E::TABLE, id.uuid()).await? {
                Some(row) if row.meta.deleted_at.is_none() => decode(row).map(Some),
                _ => Ok(None),
            }
        })
    }

    /// A record, soft-deleted or not.
    fn get_any<'a, E: Entity>(
        &'a self,
        id: Id<E::Kind>,
    ) -> BoxFuture<'a, StoreResult<Option<Versioned<E>>>> {
        Box::pin(async move {
            match self.get_row(E::TABLE, id.uuid()).await? {
                Some(row) => decode(row).map(Some),
                None => Ok(None),
            }
        })
    }

    /// Replaces a record read at `expected_revision`.
    fn update<'a, E: Entity>(
        &'a self,
        actor: &'a str,
        record: &'a E,
        expected_revision: i64,
    ) -> BoxFuture<'a, StoreResult<Versioned<E>>> {
        Box::pin(async move {
            let cs = ChangeSet::new(actor)
                .op(Op::Update {
                    table: E::TABLE,
                    id: record.id().uuid(),
                    expected_revision,
                    values: record.to_row(),
                })
                .audit(
                    AuditInput::new(
                        format!("{}.update", E::TABLE.name),
                        kind_name::<E>(),
                        record.id().to_string(),
                    )
                    .with_details(serde_json::json!({ "revision": expected_revision + 1 })),
                );
            let meta = first_meta(self.apply(&cs).await?)?;
            match self.get_row(E::TABLE, record.id().uuid()).await? {
                Some(row) => decode(row),
                None => Ok(Versioned {
                    record: record.clone(),
                    meta,
                }),
            }
        })
    }

    /// Deletes a record read at `expected_revision` (soft delete where the table keeps
    /// deletions).
    fn delete<'a, E: Entity>(
        &'a self,
        actor: &'a str,
        id: Id<E::Kind>,
        expected_revision: i64,
    ) -> BoxFuture<'a, StoreResult<Option<Meta>>> {
        Box::pin(async move {
            let cs = ChangeSet::new(actor)
                .op(Op::Delete {
                    table: E::TABLE,
                    id: id.uuid(),
                    expected_revision,
                })
                .audit(AuditInput::new(
                    format!("{}.delete", E::TABLE.name),
                    kind_name::<E>(),
                    id.to_string(),
                ));
            Ok(self.apply(&cs).await?.metas.into_iter().next().flatten())
        })
    }

    /// Restores a soft-deleted record.
    fn restore<'a, E: Entity>(
        &'a self,
        actor: &'a str,
        id: Id<E::Kind>,
        expected_revision: i64,
    ) -> BoxFuture<'a, StoreResult<Meta>> {
        Box::pin(async move {
            let cs = ChangeSet::new(actor)
                .op(Op::Restore {
                    table: E::TABLE,
                    id: id.uuid(),
                    expected_revision,
                })
                .audit(AuditInput::new(
                    format!("{}.restore", E::TABLE.name),
                    kind_name::<E>(),
                    id.to_string(),
                ));
            first_meta(self.apply(&cs).await?)
        })
    }

    /// Records matching a query.
    fn list<'a, E: Entity>(&'a self, query: &'a ListQuery) -> BoxFuture<'a, StoreResult<Page<E>>> {
        Box::pin(async move {
            let page = self.list_rows(E::TABLE, query).await?;
            let items = page
                .rows
                .into_iter()
                .map(decode::<E>)
                .collect::<StoreResult<Vec<_>>>()?;
            Ok(Page {
                items,
                next: page.next,
            })
        })
    }

    /// Records matching a filter tree, sorted, one keyset page ([`StateStore::query_rows`]).
    fn query_records<'a, E: Entity>(
        &'a self,
        query: &'a super::query::RowQuery,
    ) -> BoxFuture<'a, StoreResult<SortedRecords<E>>> {
        Box::pin(async move {
            let page = self.query_rows(E::TABLE, query).await?;
            let items = page
                .rows
                .into_iter()
                .map(decode::<E>)
                .collect::<StoreResult<Vec<_>>>()?;
            Ok(SortedRecords {
                items,
                next: page.next,
            })
        })
    }

    /// Every live record matching `conditions` (pages through; bounded by `max`).
    fn list_all<'a, E: Entity>(
        &'a self,
        conditions: Vec<Cond>,
        max: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<Versioned<E>>>> {
        Box::pin(async move {
            let mut q = ListQuery::new(self.limits().max_list_rows);
            q.conditions = conditions;
            let mut out = Vec::new();
            loop {
                let page = self.list::<E>(&q).await?;
                out.extend(page.items);
                if out.len() > max {
                    return Err(StoreError::LimitExceeded {
                        what: "records listed",
                        limit: max as u64,
                    });
                }
                match page.next {
                    Some(n) => q.after = Some(n),
                    None => return Ok(out),
                }
            }
        })
    }

    /// Verifies the whole audit chain, page by page.
    fn verify_audit(&self) -> BoxFuture<'_, StoreResult<AuditVerification>> {
        Box::pin(async move {
            let mut v = ChainVerifier::new();
            let mut after = 0i64;
            loop {
                let page = self.audit_records(after, 1_000).await?;
                let Some(last) = page.last() else {
                    return Ok(v.finish());
                };
                after = last.seq;
                for r in &page {
                    if !v.push(r) {
                        return Ok(v.finish());
                    }
                }
            }
        })
    }

    /// Appends one audit record.
    fn append_audit<'a>(
        &'a self,
        actor: &'a str,
        input: AuditInput,
    ) -> BoxFuture<'a, StoreResult<i64>> {
        Box::pin(async move {
            let applied = self.apply(&ChangeSet::new(actor).audit(input)).await?;
            applied
                .audit_seqs
                .first()
                .copied()
                .ok_or_else(|| StoreError::Integrity("no audit sequence returned".into()))
        })
    }
}

impl<S: StateStore + ?Sized> StateStoreExt for S {}
