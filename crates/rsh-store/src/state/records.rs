//! Reading the records the API keeps in the `settings` table in its generic form, for the
//! processes that apply them (rsh-workers).
//!
//! **Layout** (rsh-api `backend/docs.rs`, which writes them): the key is
//! `api/<collection>/<record key>`, the value the record as JSON, and the row's identifier is
//! derived from the collection and the key so that one collection occupies one contiguous
//! identifier range: the 48 timestamp bits of the UUIDv7 hold a tag of the collection with
//! the top bit set, the rest a digest of the key. Only that range is read here, and only rows
//! whose key carries the collection are returned. The API's store tests check that what it
//! writes is what this reader lists.

use rsh_core::Timestamp;
use rsh_core::ids::Id;
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::api::{Cond, ListQuery, StateStore};
use super::entity::Entity;
use super::model::{Setting, kind};
use super::table::StoredRow;
use super::value::SqlValue;
use crate::error::StoreError;

/// One stored record of a collection.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiRecord {
    /// The record's key within the collection.
    pub key: String,
    /// The record as stored.
    pub value: Value,
    /// The row's revision: the revision the API serves in the record's entity tag.
    pub revision: u64,
    /// When the row was last written (the writer's clock).
    pub updated_at: Timestamp,
}

/// The identifier range of the rows of `collection`.
pub fn api_collection_range(collection: &str) -> (Uuid, Uuid) {
    let digest = Sha256::digest(collection.as_bytes());
    let mut bytes = [0u8; 8];
    bytes[2..].copy_from_slice(digest.get(..6).unwrap_or(&[0; 6]));
    let tag = (u128::from(u64::from_be_bytes(bytes)) & 0x7FFF_FFFF_FFFF) | 0x8000_0000_0000;
    let low = (tag << 80) | (7u128 << 76) | (0b10u128 << 62);
    let high = low | (0xFFFu128 << 64) | ((1u128 << 62) - 1);
    (Uuid::from_u128(low), Uuid::from_u128(high))
}

/// The identifier of the row that holds the record `key` of `collection`.
pub fn api_record_id(collection: &str, key: &str) -> Uuid {
    let (low, _) = api_collection_range(collection);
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
    Uuid::from_u128(low.as_u128() | (rand_a << 64) | rand_b)
}

/// The columns of that row, for a writer of its own [`super::api::Op`]s.
pub fn api_record_row(
    collection: &str,
    key: &str,
    value: Value,
) -> Result<Vec<SqlValue>, StoreError> {
    let id = Id::<kind::Setting>::from_uuid(api_record_id(collection, key))
        .map_err(|e| StoreError::invalid(e.to_string()))?;
    Ok(Setting {
        id,
        key: format!("api/{collection}/{key}"),
        value,
    }
    .to_row())
}

/// The live records of `collection`, at most `max`: more is an error (never a part of the
/// collection that would read as the whole of it).
pub async fn api_records(
    state: &dyn StateStore,
    collection: &str,
    max: usize,
) -> Result<Vec<ApiRecord>, StoreError> {
    let (low, high) = api_collection_range(collection);
    let prefix = format!("api/{collection}/");
    let page = state.limits().max_list_rows.max(1);
    let mut query = ListQuery::new(page);
    query.conditions = vec![
        Cond::Ge("id".into(), SqlValue::Uuid(low)),
        Cond::Le("id".into(), SqlValue::Uuid(high)),
    ];
    let mut out = Vec::new();
    loop {
        let got = state.list_rows(Setting::TABLE, &query).await?;
        for row in &got.rows {
            if let Some(record) = record_of(row, &prefix) {
                if out.len() >= max {
                    return Err(StoreError::LimitExceeded {
                        what: "records of a collection",
                        limit: u64::try_from(max).unwrap_or(u64::MAX),
                    });
                }
                out.push(record);
            }
        }
        match got.next {
            Some(next) => query.after = Some(next),
            None => return Ok(out),
        }
    }
}

fn record_of(row: &StoredRow, prefix: &str) -> Option<ApiRecord> {
    if row.meta.deleted_at.is_some() {
        return None;
    }
    let (Some(SqlValue::Text(key)), Some(SqlValue::Json(value))) =
        (row.values.first(), row.values.get(1))
    else {
        return None;
    };
    Some(ApiRecord {
        key: key.strip_prefix(prefix)?.to_owned(),
        value: value.clone(),
        revision: u64::try_from(row.meta.revision).unwrap_or(0),
        updated_at: row.meta.updated_at,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsh_base::TestEnv;

    use super::*;
    use crate::state::{MemoryStateStore, StateStoreExt};

    async fn write(state: &MemoryStateStore, collection: &str, n: u128) {
        let id = Uuid::from_u128(api_collection_range(collection).0.as_u128() + n);
        let row = Setting {
            id: Id::<kind::Setting>::from_uuid(id).expect("uuid v7"),
            key: format!("api/{collection}/k{n}"),
            value: serde_json::json!({ "n": u64::try_from(n).expect("small") }),
        };
        state.create("system:test", &row).await.expect("written");
    }

    #[tokio::test]
    async fn one_collection_is_listed_whole_or_not_at_all() {
        let state = MemoryStateStore::new(Arc::new(TestEnv::new(1_767_225_600, 1)));
        for n in 1..=3 {
            write(&state, "alert_rule", n).await;
        }
        write(&state, "allow_entry", 1).await;
        let got = api_records(&state, "alert_rule", 3).await.expect("listed");
        let mut keys: Vec<_> = got.iter().map(|r| r.key.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["k1", "k2", "k3"]);
        assert!(got.iter().all(|r| r.revision == 1));
        assert!(matches!(
            api_records(&state, "alert_rule", 2).await,
            Err(StoreError::LimitExceeded { .. })
        ));
        assert!(
            api_records(&state, "nothing", 2)
                .await
                .expect("empty")
                .is_empty()
        );
    }
}
