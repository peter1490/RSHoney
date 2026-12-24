//! In-memory double of the state store, with the observable behaviour of the PostgreSQL
//! backend: same validation, constraint names, revision rules, soft delete, history, audit
//! chain and outbox semantics. Change sets are atomic (an undo log rolls back a failed one).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use uuid::Uuid;

use super::api::{
    Applied, ChangeSet, CmpOp, Cond, ListQuery, Op, OutboxMessage, OutboxRewrite, RCond, RowPage,
    StateLimits, StateStore, fkey_name, unique_name, validate_changes, validate_conditions,
    validate_list,
};
use super::audit::{self, AuditRecord};
use super::migrations;
use super::model;
use super::query::{
    AggregateValue, FlatKey, KeyPart, QAggregate, QFilter, QSort, RowAggregate, RowCursor,
    RowFilter, RowQuery, SortedPage, compare_keys, key_parts, part_cmp, sort_value, text_matches,
    validate_aggregate, validate_filter, validate_query,
};
use super::table::{HistoryEntry, HistoryOp, Meta, StoredRow, TableSpec, snapshot};
use super::value::{SqlValue, micros};
use crate::error::{StoreError, StoreResult};
use crate::health::{HealthReport, SchemaVersion};
use crate::observer::Backend;

#[derive(Clone, Debug)]
struct OutboxRow {
    msg: OutboxMessage,
    claimed_by: Option<String>,
    claimed_until: Option<Timestamp>,
    delivered_at: Option<Timestamp>,
}

#[derive(Default)]
struct Inner {
    tables: HashMap<&'static str, BTreeMap<Uuid, StoredRow>>,
    history: HashMap<&'static str, BTreeMap<(Uuid, i64), HistoryEntry>>,
    audit: Vec<AuditRecord>,
    outbox: Vec<OutboxRow>,
    next_outbox: i64,
}

enum Undo {
    Row(&'static str, Uuid, Option<StoredRow>),
    HistoryAdded(&'static str, (Uuid, i64)),
    HistoryRemoved(&'static str, Vec<((Uuid, i64), HistoryEntry)>),
}

/// The in-memory state store.
pub struct MemoryStateStore {
    env: Arc<dyn Env>,
    limits: StateLimits,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for MemoryStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStateStore").finish_non_exhaustive()
    }
}

impl MemoryStateStore {
    /// An empty store.
    pub fn new(env: Arc<dyn Env>) -> Self {
        Self::with_limits(env, StateLimits::default())
    }

    /// An empty store with explicit limits.
    pub fn with_limits(env: Arc<dyn Env>, limits: StateLimits) -> Self {
        Self {
            env,
            limits,
            inner: Mutex::new(Inner {
                next_outbox: 1,
                ..Inner::default()
            }),
        }
    }

    /// Test hook: rewrites an audit record in place (simulates tampering by someone with
    /// storage access, for verification tests).
    pub fn tamper_audit(&self, seq: i64, f: impl FnOnce(&mut AuditRecord)) -> bool {
        let mut inner = self.inner.lock();
        match inner.audit.iter_mut().find(|r| r.seq == seq) {
            Some(r) => {
                f(r);
                true
            }
            None => false,
        }
    }

    fn now(&self) -> Timestamp {
        micros(Timestamp::now(self.env.as_ref()))
    }
}

fn meta_value(row: &StoredRow, name: &str) -> Option<SqlValue> {
    Some(match name {
        "id" => SqlValue::Uuid(row.id),
        "revision" => SqlValue::BigInt(row.meta.revision),
        "created_at" => SqlValue::Timestamp(row.meta.created_at),
        "updated_at" => SqlValue::Timestamp(row.meta.updated_at),
        "deleted_at" => row
            .meta
            .deleted_at
            .map_or(SqlValue::Null, SqlValue::Timestamp),
        _ => return None,
    })
}

fn value_of(table: &TableSpec, row: &StoredRow, name: &str) -> SqlValue {
    meta_value(row, name).unwrap_or_else(|| {
        table
            .column_index(name)
            .and_then(|i| row.values.get(i).cloned())
            .unwrap_or(SqlValue::Null)
    })
}

fn cmp_values(a: &SqlValue, b: &SqlValue) -> Option<Ordering> {
    match (a, b) {
        (SqlValue::Uuid(x), SqlValue::Uuid(y)) => Some(x.cmp(y)),
        (SqlValue::BigInt(x), SqlValue::BigInt(y)) => Some(x.cmp(y)),
        (SqlValue::Double(x), SqlValue::Double(y)) => x.partial_cmp(y),
        (SqlValue::Timestamp(x), SqlValue::Timestamp(y)) => Some(x.cmp(y)),
        (SqlValue::Null, _) | (_, SqlValue::Null) => None,
        (x, y) => (x == y).then_some(Ordering::Equal),
    }
}

fn eval(table: &TableSpec, row: &StoredRow, c: &RCond) -> bool {
    match c {
        RCond::Cmp(name, _, op, v) => {
            let x = value_of(table, row, name);
            if x.is_null() {
                return false;
            }
            match op {
                CmpOp::Eq => x == *v,
                CmpOp::Ne => x != *v,
                CmpOp::Lt => cmp_values(&x, v) == Some(Ordering::Less),
                CmpOp::Le => matches!(cmp_values(&x, v), Some(Ordering::Less | Ordering::Equal)),
                CmpOp::Gt => cmp_values(&x, v) == Some(Ordering::Greater),
                CmpOp::Ge => matches!(cmp_values(&x, v), Some(Ordering::Greater | Ordering::Equal)),
            }
        }
        RCond::In(name, _, vals) => {
            let x = value_of(table, row, name);
            !x.is_null() && vals.contains(&x)
        }
        RCond::IsNull(name) => value_of(table, row, name).is_null(),
        RCond::NotNull(name) => !value_of(table, row, name).is_null(),
        RCond::Contains(name, v) => matches!(
            value_of(table, row, name),
            SqlValue::TextArray(a) if a.contains(v)
        ),
        RCond::Within(name, net) => matches!(
            value_of(table, row, name),
            SqlValue::Inet(n) if net.contains(&n)
        ),
    }
}

/// Whether a row passes a validated filter tree.
fn eval_query(table: &TableSpec, row: &StoredRow, f: &QFilter) -> bool {
    match f {
        QFilter::True => true,
        QFilter::And(v) => v.iter().all(|x| eval_query(table, row, x)),
        QFilter::Or(v) => v.iter().any(|x| eval_query(table, row, x)),
        QFilter::Not(x) => !eval_query(table, row, x),
        QFilter::Cond(c) => eval(table, row, c),
        QFilter::Text {
            col,
            array,
            op,
            needle,
        } => match value_of(table, row, col) {
            SqlValue::Text(s) if !array => text_matches(*op, needle, &s),
            SqlValue::TextArray(a) if *array => a.iter().any(|s| text_matches(*op, needle, s)),
            _ => false,
        },
    }
}

/// The flattened sort key of a row.
fn row_key(table: &TableSpec, row: &StoredRow, sort: &[QSort]) -> (Vec<Option<KeyPart>>, Uuid) {
    let mut parts = Vec::new();
    for s in sort {
        let v = sort_value(s.ty, &value_of(table, row, s.col));
        parts.extend(key_parts(s, &v));
    }
    (parts, row.id)
}

fn part_value(p: KeyPart) -> SqlValue {
    match p {
        KeyPart::Text(t) => SqlValue::Text(t),
        KeyPart::Int(n) => SqlValue::BigInt(n),
        KeyPart::Float(f) => SqlValue::Double(f),
        KeyPart::Bool(b) => SqlValue::Bool(b),
        KeyPart::Ts(t) => SqlValue::Timestamp(t),
        KeyPart::Uuid(u) => SqlValue::Uuid(u),
        KeyPart::Inet(n) => SqlValue::Inet(n),
    }
}

/// The values a row contributes to a group (arrays: each element; nulls none).
fn group_parts(v: SqlValue) -> Vec<KeyPart> {
    match v {
        SqlValue::Null | SqlValue::Json(_) | SqlValue::Bytes(_) => Vec::new(),
        SqlValue::TextArray(a) => a.into_iter().map(KeyPart::Text).collect(),
        SqlValue::Text(t) => vec![KeyPart::Text(t)],
        SqlValue::BigInt(n) => vec![KeyPart::Int(n)],
        SqlValue::Double(f) => vec![KeyPart::Float(f)],
        SqlValue::Bool(b) => vec![KeyPart::Bool(b)],
        SqlValue::Timestamp(t) => vec![KeyPart::Ts(t)],
        SqlValue::Uuid(u) => vec![KeyPart::Uuid(u)],
        SqlValue::Inet(n) => vec![KeyPart::Inet(n)],
    }
}

impl Inner {
    fn rows(&self, t: &str) -> Option<&BTreeMap<Uuid, StoredRow>> {
        self.tables.get(t)
    }

    fn check_unique(&self, table: &'static TableSpec, row: &StoredRow) -> StoreResult<()> {
        if table.soft_delete && row.meta.deleted_at.is_some() {
            return Ok(());
        }
        let Some(rows) = self.rows(table.name) else {
            return Ok(());
        };
        for cols in table.unique {
            let key: Vec<SqlValue> = cols.iter().map(|c| value_of(table, row, c)).collect();
            if key.iter().any(SqlValue::is_null) {
                continue;
            }
            let clash = rows.values().any(|other| {
                other.id != row.id
                    && !(table.soft_delete && other.meta.deleted_at.is_some())
                    && cols
                        .iter()
                        .zip(&key)
                        .all(|(c, k)| value_of(table, other, c) == *k)
            });
            if clash {
                return Err(StoreError::Constraint(format!(
                    "constraint {} violated",
                    unique_name(table, cols)
                )));
            }
        }
        Ok(())
    }

    fn check_references(&self, table: &'static TableSpec, row: &StoredRow) -> StoreResult<()> {
        for (col, target) in table.references {
            if let SqlValue::Uuid(u) = value_of(table, row, col) {
                let exists = self.rows(target).is_some_and(|r| r.contains_key(&u));
                if !exists {
                    return Err(StoreError::Constraint(format!(
                        "constraint {} violated",
                        fkey_name(table.name, col)
                    )));
                }
            }
        }
        Ok(())
    }

    fn check_not_referenced(&self, table: &'static TableSpec, id: Uuid) -> StoreResult<()> {
        for other in model::all_tables() {
            for (col, target) in other.references {
                if *target != table.name {
                    continue;
                }
                let referenced = self.rows(other.name).is_some_and(|rows| {
                    rows.values()
                        .any(|r| value_of(other, r, col) == SqlValue::Uuid(id))
                });
                if referenced {
                    return Err(StoreError::Constraint(format!(
                        "constraint {} violated",
                        fkey_name(other.name, col)
                    )));
                }
            }
        }
        Ok(())
    }

    fn put(&mut self, undo: &mut Vec<Undo>, table: &'static TableSpec, row: StoredRow) {
        let prev = self
            .tables
            .entry(table.name)
            .or_default()
            .insert(row.id, row.clone());
        undo.push(Undo::Row(table.name, row.id, prev));
    }

    fn remove(&mut self, undo: &mut Vec<Undo>, table: &'static TableSpec, id: Uuid) {
        let prev = self.tables.entry(table.name).or_default().remove(&id);
        undo.push(Undo::Row(table.name, id, prev));
    }

    fn record_history(
        &mut self,
        undo: &mut Vec<Undo>,
        table: &'static TableSpec,
        row: &StoredRow,
        op: HistoryOp,
        at: Timestamp,
        actor: &str,
    ) {
        if !table.history {
            return;
        }
        let key = (row.id, row.meta.revision);
        self.history.entry(table.name).or_default().insert(
            key,
            HistoryEntry {
                revision: row.meta.revision,
                operation: op,
                changed_at: at,
                changed_by: actor.to_owned(),
                snapshot: snapshot(table, row),
            },
        );
        undo.push(Undo::HistoryAdded(table.name, key));
    }

    fn rollback(&mut self, undo: Vec<Undo>) {
        for u in undo.into_iter().rev() {
            match u {
                Undo::Row(t, id, prev) => {
                    let rows = self.tables.entry(t).or_default();
                    match prev {
                        Some(r) => {
                            rows.insert(id, r);
                        }
                        None => {
                            rows.remove(&id);
                        }
                    }
                }
                Undo::HistoryAdded(t, key) => {
                    self.history.entry(t).or_default().remove(&key);
                }
                Undo::HistoryRemoved(t, entries) => {
                    let h = self.history.entry(t).or_default();
                    for (k, v) in entries {
                        h.insert(k, v);
                    }
                }
            }
        }
    }

    fn current(
        &self,
        table: &'static TableSpec,
        id: Uuid,
        expected: i64,
        want_deleted: bool,
    ) -> StoreResult<StoredRow> {
        let not_found = || StoreError::NotFound {
            kind: table.name,
            id: id.to_string(),
        };
        let row = self
            .rows(table.name)
            .and_then(|r| r.get(&id))
            .ok_or_else(not_found)?;
        let deleted = row.meta.deleted_at.is_some();
        if want_deleted && !deleted {
            return Err(StoreError::invalid(format!(
                "{} {id} is not deleted",
                table.name
            )));
        }
        if !want_deleted && deleted {
            return Err(not_found());
        }
        if row.meta.revision != expected {
            return Err(StoreError::Conflict {
                kind: table.name,
                id: id.to_string(),
                expected,
                actual: Some(row.meta.revision),
            });
        }
        Ok(row.clone())
    }

    fn apply_op(
        &mut self,
        undo: &mut Vec<Undo>,
        op: Op,
        now: Timestamp,
        actor: &str,
    ) -> StoreResult<Option<Meta>> {
        match op {
            Op::Insert { table, id, values } => {
                if self.rows(table.name).is_some_and(|r| r.contains_key(&id)) {
                    return Err(StoreError::Constraint(format!(
                        "constraint {}_pkey violated",
                        table.name
                    )));
                }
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
                self.check_unique(table, &row)?;
                self.check_references(table, &row)?;
                self.put(undo, table, row.clone());
                self.record_history(undo, table, &row, HistoryOp::Insert, now, actor);
                Ok(Some(row.meta))
            }
            Op::Update {
                table,
                id,
                expected_revision,
                values,
            } => {
                let mut row = self.current(table, id, expected_revision, false)?;
                row.values = values;
                row.meta.revision = row.meta.revision.saturating_add(1);
                row.meta.updated_at = now;
                self.check_unique(table, &row)?;
                self.check_references(table, &row)?;
                self.put(undo, table, row.clone());
                self.record_history(undo, table, &row, HistoryOp::Update, now, actor);
                Ok(Some(row.meta))
            }
            Op::Delete {
                table,
                id,
                expected_revision,
            } => {
                let mut row = self.current(table, id, expected_revision, false)?;
                row.meta.revision = row.meta.revision.saturating_add(1);
                row.meta.updated_at = now;
                if table.soft_delete {
                    row.meta.deleted_at = Some(now);
                    self.put(undo, table, row.clone());
                    self.record_history(undo, table, &row, HistoryOp::Delete, now, actor);
                    Ok(Some(row.meta))
                } else {
                    self.check_not_referenced(table, id)?;
                    self.remove(undo, table, id);
                    self.record_history(undo, table, &row, HistoryOp::Delete, now, actor);
                    Ok(None)
                }
            }
            Op::Restore {
                table,
                id,
                expected_revision,
            } => {
                let mut row = self.current(table, id, expected_revision, true)?;
                row.meta.revision = row.meta.revision.saturating_add(1);
                row.meta.updated_at = now;
                row.meta.deleted_at = None;
                self.check_unique(table, &row)?;
                self.put(undo, table, row.clone());
                self.record_history(undo, table, &row, HistoryOp::Restore, now, actor);
                Ok(Some(row.meta))
            }
            Op::Purge { table, id } => {
                if self.rows(table.name).is_some_and(|r| r.contains_key(&id)) {
                    self.check_not_referenced(table, id)?;
                    self.remove(undo, table, id);
                }
                if table.history {
                    let h = self.history.entry(table.name).or_default();
                    let keys: Vec<(Uuid, i64)> = h
                        .range((id, i64::MIN)..=(id, i64::MAX))
                        .map(|(k, _)| *k)
                        .collect();
                    let removed: Vec<_> = keys
                        .into_iter()
                        .filter_map(|k| h.remove(&k).map(|v| (k, v)))
                        .collect();
                    if !removed.is_empty() {
                        undo.push(Undo::HistoryRemoved(table.name, removed));
                    }
                }
                Ok(None)
            }
            Op::RewriteHistory {
                table,
                id,
                revision,
                snapshot,
            } => {
                let h = self.history.entry(table.name).or_default();
                if let Some(old) = h.remove(&(id, revision)) {
                    let mut new = old.clone();
                    new.snapshot = snapshot;
                    undo.push(Undo::HistoryRemoved(
                        table.name,
                        vec![((id, revision), old)],
                    ));
                    h.insert((id, revision), new);
                    undo.push(Undo::HistoryAdded(table.name, (id, revision)));
                }
                Ok(None)
            }
        }
    }
}

impl StateStore for MemoryStateStore {
    fn now(&self) -> Timestamp {
        MemoryStateStore::now(self)
    }

    fn limits(&self) -> StateLimits {
        self.limits
    }

    fn apply<'a>(&'a self, changes: &'a ChangeSet) -> BoxFuture<'a, StoreResult<Applied>> {
        Box::pin(async move {
            let ops = validate_changes(changes, &self.limits)?;
            let now = self.now();
            let mut inner = self.inner.lock();
            let mut undo = Vec::new();
            let mut metas = Vec::with_capacity(ops.len());
            for op in ops {
                match inner.apply_op(&mut undo, op, now, &changes.actor) {
                    Ok(m) => metas.push(m),
                    Err(e) => {
                        inner.rollback(undo);
                        return Err(e);
                    }
                }
            }
            // Audit and outbox cannot fail past validation (except sequence exhaustion).
            let mut records = Vec::with_capacity(changes.audit.len());
            let mut prev = inner.audit.last().map(|r| (r.seq, r.hash));
            for a in &changes.audit {
                let details = match audit::prepare(&changes.actor, a) {
                    Ok(d) => d,
                    Err(e) => {
                        inner.rollback(undo);
                        return Err(e);
                    }
                };
                match audit::next_record(prev, now, &changes.actor, a, details) {
                    Ok(r) => {
                        prev = Some((r.seq, r.hash));
                        records.push(r);
                    }
                    Err(e) => {
                        inner.rollback(undo);
                        return Err(e);
                    }
                }
            }
            let audit_seqs = records.iter().map(|r| r.seq).collect();
            inner.audit.extend(records);
            for m in &changes.outbox {
                let seq = inner.next_outbox;
                inner.next_outbox = seq.saturating_add(1);
                inner.outbox.push(OutboxRow {
                    msg: OutboxMessage {
                        seq,
                        topic: m.topic.clone(),
                        key: m.key.clone(),
                        payload: m.payload.clone(),
                        created_at: now,
                        attempts: 0,
                    },
                    claimed_by: None,
                    claimed_until: None,
                    delivered_at: None,
                });
            }
            Ok(Applied { metas, audit_seqs })
        })
    }

    fn get_row<'a>(
        &'a self,
        table: &'static TableSpec,
        id: Uuid,
    ) -> BoxFuture<'a, StoreResult<Option<StoredRow>>> {
        Box::pin(async move {
            let inner = self.inner.lock();
            Ok(inner.rows(table.name).and_then(|r| r.get(&id)).cloned())
        })
    }

    fn list_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, StoreResult<RowPage>> {
        Box::pin(async move {
            let conds = validate_list(table, query, &self.limits)?;
            let inner = self.inner.lock();
            let Some(rows) = inner.rows(table.name) else {
                return Ok(RowPage {
                    rows: Vec::new(),
                    next: None,
                });
            };
            let keep = |r: &&StoredRow| {
                (query.include_deleted || r.meta.deleted_at.is_none())
                    && conds.iter().all(|c| eval(table, r, c))
            };
            let want = usize::try_from(query.limit).unwrap_or(usize::MAX);
            let mut out: Vec<StoredRow> = if query.descending {
                let it: Box<dyn Iterator<Item = &StoredRow>> = match query.after {
                    Some(a) => Box::new(rows.range(..a).rev().map(|(_, r)| r)),
                    None => Box::new(rows.values().rev()),
                };
                it.filter(keep)
                    .take(want.saturating_add(1))
                    .cloned()
                    .collect()
            } else {
                let it: Box<dyn Iterator<Item = &StoredRow>> = match query.after {
                    Some(a) => Box::new(
                        rows.range((std::ops::Bound::Excluded(a), std::ops::Bound::Unbounded))
                            .map(|(_, r)| r),
                    ),
                    None => Box::new(rows.values()),
                };
                it.filter(keep)
                    .take(want.saturating_add(1))
                    .cloned()
                    .collect()
            };
            let next = if out.len() > want {
                out.truncate(want);
                out.last().map(|r| r.id)
            } else {
                None
            };
            Ok(RowPage { rows: out, next })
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
            let inner = self.inner.lock();
            let n = inner.rows(table.name).map_or(0, |rows| {
                rows.values()
                    .filter(|r| {
                        (include_deleted || r.meta.deleted_at.is_none())
                            && conds.iter().all(|c| eval(table, r, c))
                    })
                    .count()
            });
            Ok(n as u64)
        })
    }

    fn query_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        query: &'a RowQuery,
    ) -> BoxFuture<'a, StoreResult<SortedPage>> {
        Box::pin(async move {
            let q = validate_query(table, query, &self.limits)?;
            let inner = self.inner.lock();
            let Some(rows) = inner.rows(table.name) else {
                return Ok(SortedPage {
                    rows: Vec::new(),
                    next: None,
                });
            };
            let after = q.after.as_ref().map(|(values, id)| {
                let mut parts = Vec::new();
                for (s, v) in q.sort.iter().zip(values) {
                    parts.extend(key_parts(s, v));
                }
                (parts, *id)
            });
            let mut matching: Vec<(FlatKey, &StoredRow)> = rows
                .values()
                .filter(|r| q.include_deleted || r.meta.deleted_at.is_none())
                .filter(|r| eval_query(table, r, &q.filter))
                .map(|r| (row_key(table, r, &q.sort), r))
                .filter(|(k, _)| {
                    after
                        .as_ref()
                        .is_none_or(|a| compare_keys(&q.sort, q.id_desc, k, a) == Ordering::Greater)
                })
                .collect();
            matching.sort_by(|a, b| compare_keys(&q.sort, q.id_desc, &a.0, &b.0));
            let want = usize::try_from(q.limit).unwrap_or(usize::MAX);
            let more = matching.len() > want;
            matching.truncate(want);
            let out: Vec<StoredRow> = matching.into_iter().map(|(_, r)| r.clone()).collect();
            let next = if more {
                out.last().map(|r| RowCursor {
                    values: q
                        .sort
                        .iter()
                        .map(|s| sort_value(s.ty, &value_of(table, r, s.col)))
                        .collect(),
                    id: r.id,
                })
            } else {
                None
            };
            Ok(SortedPage { rows: out, next })
        })
    }

    fn aggregate_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        filter: &'a RowFilter,
        include_deleted: bool,
        aggregate: &'a RowAggregate,
    ) -> BoxFuture<'a, StoreResult<AggregateValue>> {
        Box::pin(async move {
            let f = validate_filter(table, filter, &self.limits)?;
            let agg = validate_aggregate(table, aggregate)?;
            let inner = self.inner.lock();
            let rows: Vec<&StoredRow> = inner
                .rows(table.name)
                .map(|rows| {
                    rows.values()
                        .filter(|r| include_deleted || r.meta.deleted_at.is_none())
                        .filter(|r| eval_query(table, r, &f))
                        .collect()
                })
                .unwrap_or_default();
            let parts_of = |col: &str| -> Vec<KeyPart> {
                rows.iter()
                    .flat_map(|r| group_parts(value_of(table, r, col)))
                    .collect()
            };
            Ok(match agg {
                QAggregate::Count => AggregateValue::Count(rows.len() as u64),
                QAggregate::Distinct(col, _) => {
                    let mut p = parts_of(col);
                    p.sort_by(part_cmp);
                    p.dedup_by(|a, b| part_cmp(a, b) == Ordering::Equal);
                    AggregateValue::Count(p.len() as u64)
                }
                QAggregate::Min(col, _) => AggregateValue::Value(
                    parts_of(col)
                        .into_iter()
                        .min_by(part_cmp)
                        .map_or(SqlValue::Null, part_value),
                ),
                QAggregate::Max(col, _) => AggregateValue::Value(
                    parts_of(col)
                        .into_iter()
                        .max_by(part_cmp)
                        .map_or(SqlValue::Null, part_value),
                ),
                QAggregate::Top(col, _, limit) => {
                    let mut p = parts_of(col);
                    p.sort_by(part_cmp);
                    let mut groups: Vec<(KeyPart, u64)> = Vec::new();
                    for x in p {
                        match groups.last_mut() {
                            Some((v, n)) if part_cmp(v, &x) == Ordering::Equal => *n += 1,
                            _ => groups.push((x, 1)),
                        }
                    }
                    groups.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| part_cmp(&a.0, &b.0)));
                    groups.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
                    AggregateValue::Top(
                        groups
                            .into_iter()
                            .map(|(v, n)| (part_value(v), n))
                            .collect(),
                    )
                }
            })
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
            let inner = self.inner.lock();
            Ok(inner.history.get(table.name).map_or_else(Vec::new, |h| {
                h.range((id, i64::MIN)..=(id, i64::MAX))
                    .map(|(_, e)| e.clone())
                    .collect()
            }))
        })
    }

    fn audit_records(
        &self,
        after: i64,
        limit: u32,
    ) -> BoxFuture<'_, StoreResult<Vec<AuditRecord>>> {
        Box::pin(async move {
            let limit = usize::try_from(limit.clamp(1, 10_000)).unwrap_or(10_000);
            let inner = self.inner.lock();
            Ok(inner
                .audit
                .iter()
                .filter(|r| r.seq > after)
                .take(limit)
                .cloned()
                .collect())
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
            let limit = usize::try_from(limit.clamp(1, 10_000)).unwrap_or(10_000);
            let now = self.now();
            let until = micros(now.checked_add(lease).unwrap_or(now));
            let mut inner = self.inner.lock();
            let mut out = Vec::new();
            for row in inner.outbox.iter_mut() {
                if out.len() >= limit {
                    break;
                }
                let free = row.delivered_at.is_none() && row.claimed_until.is_none_or(|u| u < now);
                if free {
                    row.claimed_by = Some(consumer.to_owned());
                    row.claimed_until = Some(until);
                    row.msg.attempts = row.msg.attempts.saturating_add(1);
                    out.push(row.msg.clone());
                }
            }
            Ok(out)
        })
    }

    fn ack_outbox<'a>(
        &'a self,
        consumer: &'a str,
        seqs: &'a [i64],
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            let now = self.now();
            let mut inner = self.inner.lock();
            let mut n = 0u64;
            for row in inner.outbox.iter_mut() {
                if seqs.contains(&row.msg.seq)
                    && row.delivered_at.is_none()
                    && row.claimed_by.as_deref() == Some(consumer)
                {
                    row.delivered_at = Some(now);
                    n = n.saturating_add(1);
                }
            }
            Ok(n)
        })
    }

    fn rewrite_outbox<'a>(
        &'a self,
        after: i64,
        limit: u32,
        rewrite: &'a (dyn Fn(&mut OutboxMessage) -> bool + Send + Sync),
    ) -> BoxFuture<'a, StoreResult<OutboxRewrite>> {
        Box::pin(async move {
            let limit = usize::try_from(limit.clamp(1, 10_000)).unwrap_or(10_000);
            let mut inner = self.inner.lock();
            let mut out = OutboxRewrite::default();
            let rows = inner.outbox.iter_mut().filter(|r| r.msg.seq > after);
            for row in rows.take(limit) {
                out.last = Some(row.msg.seq);
                let mut message = row.msg.clone();
                if rewrite(&mut message) {
                    row.msg.key = message.key;
                    row.msg.payload = message.payload;
                    out.changed += 1;
                }
            }
            Ok(out)
        })
    }

    fn schema_version(&self) -> BoxFuture<'_, StoreResult<Option<SchemaVersion>>> {
        Box::pin(async move { Ok(Some(migrations::expected_version())) })
    }

    fn health(&self) -> BoxFuture<'_, HealthReport> {
        Box::pin(async move {
            let mut r = HealthReport::new(Backend::Memory, Duration::ZERO);
            r.reachable = true;
            r.schema = Some(migrations::expected_version());
            r.schema_current = true;
            r
        })
    }
}
