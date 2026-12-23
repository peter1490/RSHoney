//! [`Repository<V>`] in the generic form: records that have no typed table of their own in
//! `rsh-store` (and, for those that have one, the API's full record next to the typed row).
//!
//! **Storage.** One row of the state store's `settings` table per record:
//! `key = "api/<collection>/<record key>"`, `value` = the record as JSON (the shape the API
//! serves and filters on). The revision, `created_at` and `updated_at` are the row's.
//!
//! **Row identifiers.** A row's id is derived from the collection and the record key, so a
//! look-up is a primary-key read and each collection occupies one contiguous id range:
//! the 48 timestamp bits of the UUIDv7 hold a per-collection tag with the top bit set (above
//! any real creation time, so these rows never mix with time-ordered ids), the 74 random bits
//! hold a SHA-256 prefix of the key. The `key` column is checked on every read (a hash
//! collision reads as an error, never as another record).
//!
//! **Lists** read the collection's id range page by page (at most
//! [`BackendLimits::max_collection_scan`](super::BackendLimits) rows, else `TooBroad`) and apply
//! the API's filter, sort and cursor in memory, exactly as the in-memory repository does.
//!
//! **Writes** are one change set: the row, the typed projection's operations
//! ([`Projection`]), and the audit records the request staged with
//! [`Ctx::audit_write`](crate::app::Ctx::audit_write). All or nothing.

use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::ids::Id;
use rsh_store::state::model::{Setting, User, UserId, kind as sk};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    ChangeSet, Cond, Entity, ListQuery as StateQuery, Op, StateStore, StoredRow,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::audit::{actor_of, input_of};
use super::{StateShared, clean_json, clean_text, rev_in, rev_out, store_error};
use crate::audit::AuditUnit;
use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};
use crate::store::{Keyed, Repository, StoreError, Versioned};

/// Longest record key, bytes (keys come from paths: bounded before any hashing).
pub const MAX_KEY_BYTES: usize = 512;

/// Keeps a typed table of `rsh-store` in step with a collection (same transaction).
pub trait Projection<V>: Send + Sync + 'static {
    /// The operations for the record under `key` after a write (`None`: deleted).
    fn ops<'a>(
        &'a self,
        p: &'a Projector<'a>,
        key: &'a str,
        value: Option<&'a V>,
    ) -> BoxFuture<'a, Result<Vec<Op>, rsh_store::StoreError>>;
}

/// What a projection may use: reads of the state store and the users directory.
pub struct Projector<'a> {
    /// The store (reads only; writes go into the change set).
    pub state: &'a dyn StateStore,
    /// Clock and randomness.
    pub env: &'a dyn Env,
    created: Mutex<HashMap<String, UserId>>,
}

/// Auth provider recorded on users created for API principals.
pub const USER_PROVIDER: &str = "rsh-api";

impl<'a> Projector<'a> {
    fn new(state: &'a dyn StateStore, env: &'a dyn Env) -> Self {
        Self {
            state,
            env,
            created: Mutex::new(HashMap::new()),
        }
    }

    fn created_users(&self) -> bool {
        !self.created.lock().is_empty()
    }

    /// The `users` row of a principal (`user:<subject>`, …): found by user name, or created
    /// in this change set (the returned operation must precede the ones that reference it).
    pub async fn user(
        &self,
        principal: &str,
    ) -> Result<(UserId, Option<Op>), rsh_store::StoreError> {
        let name = clean_text(principal, 256);
        if let Some(id) = self.created.lock().get(&name) {
            return Ok((*id, None));
        }
        let q = StateQuery::new(1).when(Cond::Eq("username".into(), SqlValue::Text(name.clone())));
        let page = self.state.list_rows(User::TABLE, &q).await?;
        if let Some(row) = page.rows.first() {
            let id = UserId::from_uuid(row.id)
                .map_err(|e| rsh_store::StoreError::Integrity(e.to_string()))?;
            return Ok((id, None));
        }
        let id = UserId::generate(self.env);
        let user = User {
            id,
            username: name.clone(),
            display_name: None,
            email: None,
            disabled: false,
            auth_provider: USER_PROVIDER.into(),
            external_id: Some(name.clone()),
        };
        self.created.lock().insert(name, id);
        Ok((
            id,
            Some(Op::Insert {
                table: User::TABLE,
                id: id.uuid(),
                values: user.to_row(),
            }),
        ))
    }

    /// A typed row by id (projections read the current revision before updating).
    pub async fn row(
        &self,
        table: &'static rsh_store::state::TableSpec,
        id: Uuid,
    ) -> Result<Option<StoredRow>, rsh_store::StoreError> {
        self.state.get_row(table, id).await
    }
}

/// The 48-bit tag of a collection (top bit set: beyond any real UUIDv7 time).
fn tag_of(collection: &str) -> u128 {
    let h = Sha256::digest(collection.as_bytes());
    let mut b = [0u8; 8];
    b[2..].copy_from_slice(h.get(..6).unwrap_or(&[0; 6]));
    let v = u128::from(u64::from_be_bytes(b));
    (v & 0x7FFF_FFFF_FFFF) | 0x8000_0000_0000
}

fn row_id_in(tag: u128, collection: &str, key: &str) -> Uuid {
    let mut h = Sha256::new();
    h.update(collection.as_bytes());
    h.update([0u8]);
    h.update(key.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(d.get(..16).unwrap_or(&[0; 16]));
    let r = u128::from_be_bytes(b);
    let rand_a = (r >> 64) & 0xFFF;
    let rand_b = r & ((1u128 << 62) - 1);
    Uuid::from_u128((tag << 80) | (7u128 << 76) | (rand_a << 64) | (0b10u128 << 62) | rand_b)
}

/// The row id of a `settings` row that a projection keeps beside a collection's records,
/// in an id range of its own (`collection` is a name no [`DocRepository`] uses).
pub(super) fn side_row_id(collection: &str, key: &str) -> Uuid {
    row_id_in(tag_of(collection), collection, key)
}

/// [`Repository<V>`] over the `settings` table (see the module).
pub struct DocRepository<V> {
    shared: Arc<StateShared>,
    collection: &'static str,
    tag: u128,
    capacity: usize,
    projection: Option<Arc<dyn Projection<V>>>,
    _v: PhantomData<fn() -> V>,
}

impl<V> DocRepository<V> {
    /// The collection `collection` (a short stable name), holding at most `capacity` records.
    pub fn new(shared: Arc<StateShared>, collection: &'static str, capacity: usize) -> Self {
        Self {
            shared,
            collection,
            tag: tag_of(collection),
            capacity,
            projection: None,
            _v: PhantomData,
        }
    }

    /// Keeps a typed table in step.
    pub fn with_projection(mut self, p: Arc<dyn Projection<V>>) -> Self {
        self.projection = Some(p);
        self
    }

    /// The collection name.
    pub fn collection(&self) -> &'static str {
        self.collection
    }

    fn row_id(&self, key: &str) -> Uuid {
        row_id_in(self.tag, self.collection, key)
    }

    fn range(&self) -> (Uuid, Uuid) {
        let base = (self.tag << 80) | (7u128 << 76) | (0b10u128 << 62);
        let top = base | (0xFFFu128 << 64) | ((1u128 << 62) - 1);
        (Uuid::from_u128(base), Uuid::from_u128(top))
    }

    fn range_conds(&self) -> Vec<Cond> {
        let (lo, hi) = self.range();
        vec![
            Cond::Ge("id".into(), SqlValue::Uuid(lo)),
            Cond::Le("id".into(), SqlValue::Uuid(hi)),
        ]
    }

    fn stored_key(&self, key: &str) -> String {
        format!("api/{}/{}", self.collection, clean_text(key, MAX_KEY_BYTES))
    }

    fn record_key<'r>(&self, stored: &'r str) -> Option<&'r str> {
        stored
            .strip_prefix("api/")
            .and_then(|s| s.strip_prefix(self.collection))
            .and_then(|s| s.strip_prefix('/'))
    }
}

fn row_parts(row: &StoredRow) -> Option<(&str, &Value)> {
    match (row.values.first(), row.values.get(1)) {
        (Some(SqlValue::Text(k)), Some(SqlValue::Json(v))) => Some((k.as_str(), v)),
        _ => None,
    }
}

impl<V> DocRepository<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn decode(&self, key: &str, json: &Value) -> Result<V, StoreError> {
        V::deserialize(json).map_err(|e| {
            StoreError::Unavailable(format!(
                "{}/{}: stored record does not decode: {e}",
                self.collection,
                clean_text(key, 64)
            ))
        })
    }

    fn encode(&self, value: &V) -> Result<Value, StoreError> {
        serde_json::to_value(value)
            .map(clean_json)
            .map_err(|e| StoreError::Unavailable(format!("serialisation: {e}")))
    }

    /// Reads the collection (bounded).
    async fn all_rows(&self, max: usize) -> Result<Vec<StoredRow>, StoreError> {
        let st = &self.shared.state;
        let page_size = st.limits().max_list_rows.max(1);
        let mut q = StateQuery::new(page_size);
        q.conditions = self.range_conds();
        let mut out = Vec::new();
        loop {
            let page = st
                .list_rows(Setting::TABLE, &q)
                .await
                .map_err(store_error)?;
            out.extend(page.rows);
            if out.len() > max {
                return Err(StoreError::TooBroad(format!(
                    "collection {} holds more than {max} records",
                    self.collection
                )));
            }
            match page.next {
                Some(n) => q.after = Some(n),
                None => return Ok(out),
            }
        }
    }

    /// The first `limit` records by key. One that does not decode is an error, or with
    /// `readable` logged and left out.
    async fn scanned(&self, limit: usize, readable: bool) -> Result<Vec<Keyed<V>>, StoreError> {
        let rows = self
            .all_rows(self.shared.limits.max_collection_scan)
            .await?;
        let mut out = Vec::new();
        for row in &rows {
            if row.meta.deleted_at.is_some() {
                continue;
            }
            if let Some((stored, json)) = row_parts(row)
                && let Some(k) = self.record_key(stored)
            {
                let value = match self.decode(k, json) {
                    Ok(value) => value,
                    Err(e) if readable => {
                        tracing::error!(error = %e, "record cannot be read: passed over");
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                out.push((
                    k.to_owned(),
                    Versioned {
                        revision: rev_out(row.meta.revision),
                        value,
                    },
                ));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.truncate(limit);
        Ok(out)
    }

    /// Up to `limit` records written at or after `at` (strictly after `row` among those
    /// written at `at`), oldest first: the row's time and identifier, the record's key and
    /// value (an error for a value that does not decode).
    pub(crate) async fn written_after(
        &self,
        at: Timestamp,
        row: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<(Timestamp, Uuid, String, Result<V, StoreError>)>, StoreError> {
        let rows = super::changes::rows_after(
            self.shared.state.as_ref(),
            Setting::TABLE,
            self.range_conds(),
            at,
            row,
            limit,
        )
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let Some((stored, json)) = row_parts(&r) else {
                continue;
            };
            let Some(key) = self.record_key(stored) else {
                continue;
            };
            out.push((
                r.meta.created_at,
                r.id,
                key.to_owned(),
                self.decode(key, json),
            ));
        }
        Ok(out)
    }

    async fn write(&self, key: &str, op: Op, value: Option<&V>) -> Result<i64, StoreError> {
        let unit = AuditUnit::current();
        let staged = unit.as_ref().map(|u| u.take()).unwrap_or_default();
        let give_back = |staged| {
            if let Some(u) = &unit {
                u.restore(staged);
            }
        };
        if !staged.is_empty() && self.shared.audit_failing() {
            give_back(staged);
            return Err(StoreError::AuditUnavailable(
                "audit backend failure (injected)".into(),
            ));
        }
        let mut attempt = 0u8;
        loop {
            attempt = attempt.saturating_add(1);
            let projector = Projector::new(self.shared.state.as_ref(), self.shared.env.as_ref());
            let mut cs = ChangeSet::new(actor_of(&staged));
            let mut extra = Vec::new();
            if let Some(p) = &self.projection {
                match p.ops(&projector, key, value).await {
                    Ok(ops) => extra = ops,
                    Err(e) => {
                        give_back(staged);
                        return Err(store_error(e));
                    }
                }
            }
            // Users created by the projection come first (foreign keys), then the record.
            let (users, rest): (Vec<Op>, Vec<Op>) = extra.into_iter().partition(
                |o| matches!(o, Op::Insert { table, .. } if table.name == User::TABLE.name),
            );
            cs.ops = users;
            let main_index = cs.ops.len();
            cs.ops.push(op.clone());
            cs.ops.extend(rest);
            cs.audit = staged.iter().map(input_of).collect();
            match self.shared.state.apply(&cs).await {
                Ok(applied) => {
                    if let Some(m) = applied.audit_seqs.iter().max() {
                        self.shared.note_seq(*m);
                    }
                    let rev = applied
                        .metas
                        .get(main_index)
                        .copied()
                        .flatten()
                        .map_or(0, |m| m.revision);
                    return Ok(rev);
                }
                // Another request created the same user at the same time: once more.
                Err(rsh_store::StoreError::Constraint(_))
                    if attempt < 2 && projector.created_users() => {}
                Err(e) => {
                    give_back(staged);
                    return Err(store_error(e));
                }
            }
        }
    }

    fn row_values(&self, key: &str, json: Value) -> Result<Vec<SqlValue>, StoreError> {
        let id = Id::<sk::Setting>::from_uuid(self.row_id(key))
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(Setting {
            id,
            key: self.stored_key(key),
            value: json,
        }
        .to_row())
    }
}

impl<V> Repository<V> for DocRepository<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Versioned<V>>, StoreError>> {
        Box::pin(async move {
            if id.len() > MAX_KEY_BYTES {
                return Ok(None);
            }
            let Some(row) = self
                .shared
                .state
                .get_row(Setting::TABLE, self.row_id(id))
                .await
                .map_err(store_error)?
            else {
                return Ok(None);
            };
            if row.meta.deleted_at.is_some() {
                return Ok(None);
            }
            let Some((stored, json)) = row_parts(&row) else {
                return Err(StoreError::Unavailable("malformed settings row".into()));
            };
            if stored != self.stored_key(id) {
                return Err(StoreError::Unavailable(format!(
                    "{}: identifier collision",
                    self.collection
                )));
            }
            Ok(Some(Versioned {
                revision: rev_out(row.meta.revision),
                value: self.decode(id, json)?,
            }))
        })
    }

    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<V>>, StoreError>> {
        Box::pin(async move {
            let rows = self
                .all_rows(self.shared.limits.max_collection_scan)
                .await?;
            let mut keyed: Vec<(String, i64, &Value)> = Vec::with_capacity(rows.len());
            for row in &rows {
                if row.meta.deleted_at.is_some() {
                    continue;
                }
                if let Some((stored, json)) = row_parts(row)
                    && let Some(k) = self.record_key(stored)
                {
                    keyed.push((k.to_owned(), row.meta.revision, json));
                }
            }
            let sel = select(keyed.iter().map(|(k, _, j)| (k.as_str(), *j)), query);
            let index: HashMap<&str, usize> = keyed
                .iter()
                .enumerate()
                .map(|(i, (k, _, _))| (k.as_str(), i))
                .collect();
            let mut items = Vec::with_capacity(sel.ids.len());
            for id in &sel.ids {
                if let Some((k, rev, json)) = index.get(id.as_str()).and_then(|&i| keyed.get(i)) {
                    items.push((
                        k.clone(),
                        Versioned {
                            revision: rev_out(*rev),
                            value: self.decode(k, json)?,
                        },
                    ));
                }
            }
            Ok(PageOut {
                items,
                next: sel.next,
                total: Some(sel.total),
            })
        })
    }

    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        Box::pin(async move {
            if id.len() > MAX_KEY_BYTES {
                return Err(StoreError::Unavailable("record key too long".into()));
            }
            let n = self
                .shared
                .state
                .count_rows(Setting::TABLE, &self.range_conds(), false)
                .await
                .map_err(store_error)?;
            if usize::try_from(n).unwrap_or(usize::MAX) >= self.capacity {
                return Err(StoreError::Full);
            }
            let json = self.encode(&value)?;
            let stored_value = self.decode(id, &json)?;
            let op = Op::Insert {
                table: Setting::TABLE,
                id: self.row_id(id),
                values: self.row_values(id, json)?,
            };
            let rev = self.write(id, op, Some(&stored_value)).await?;
            Ok(Versioned {
                revision: rev_out(rev).max(1),
                value: stored_value,
            })
        })
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        Box::pin(async move {
            if id.len() > MAX_KEY_BYTES {
                return Err(StoreError::NotFound);
            }
            let json = self.encode(&value)?;
            let stored_value = self.decode(id, &json)?;
            let op = Op::Update {
                table: Setting::TABLE,
                id: self.row_id(id),
                expected_revision: rev_in(expected),
                values: self.row_values(id, json)?,
            };
            let rev = self.write(id, op, Some(&stored_value)).await?;
            Ok(Versioned {
                revision: rev_out(rev),
                value: stored_value,
            })
        })
    }

    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if id.len() > MAX_KEY_BYTES {
                return Err(StoreError::NotFound);
            }
            let op = Op::Delete {
                table: Setting::TABLE,
                id: self.row_id(id),
                expected_revision: rev_in(expected),
            };
            self.write(id, op, None).await.map(|_| ())
        })
    }

    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
        Box::pin(self.scanned(limit, false))
    }

    fn scan_readable<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
        Box::pin(self.scanned(limit, true))
    }
}
