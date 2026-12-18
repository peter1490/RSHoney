//! Reading the `findings` rows the workers' analysis stages write (one row per finding: the
//! stage, the kind, the subject's columns and the stage's own detail as JSON), and the session
//! rows they point at. Shared by the adapters that serve findings (credential intelligence,
//! exploits, novelty).

use std::collections::{BTreeSet, HashMap};

use rsh_core::SessionId;
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    Cond, Entity, FindingRow, ListQuery as StateQuery, RowFilter, RowQuery, RowSort, SessionRow,
    StateStore, StateStoreExt,
};
use serde_json::Value;

use super::store_error;
use crate::store::StoreError;

/// Session rows read per query when joining findings to their sessions.
const SESSION_BATCH: usize = 200;

/// The newest `max` findings of `stage` whose kind is one of `kinds` (every kind when `kinds`
/// is empty), newest first. Rows that do not decode are skipped.
pub(crate) async fn stage_rows(
    state: &dyn StateStore,
    stage: &str,
    kinds: &[&str],
    max: usize,
) -> Result<Vec<FindingRow>, StoreError> {
    let page_size = state.limits().max_list_rows.clamp(1, 1_000);
    let mut q = RowQuery::new(page_size);
    let mut conds = vec![RowFilter::Cond(Cond::Eq(
        "stage".into(),
        SqlValue::Text(stage.to_owned()),
    ))];
    if !kinds.is_empty() {
        conds.push(RowFilter::Cond(Cond::In(
            "kind".into(),
            kinds
                .iter()
                .map(|k| SqlValue::Text((*k).to_owned()))
                .collect(),
        )));
    }
    q.filter = RowFilter::and(conds);
    q.sort = vec![RowSort::new("detected_at", true)];
    q.id_descending = true;
    let mut out = Vec::new();
    let mut read = 0usize;
    while read < max {
        let page = state
            .query_rows(FindingRow::TABLE, &q)
            .await
            .map_err(store_error)?;
        read = read.saturating_add(page.rows.len());
        for r in &page.rows {
            let Ok(id) = rsh_core::ids::Id::from_uuid(r.id) else {
                continue;
            };
            match FindingRow::from_row(id, r.values.clone()) {
                Ok(row) => out.push(row),
                Err(e) => tracing::warn!(error = %e, stage, "finding row does not decode; skipped"),
            }
        }
        match page.next {
            Some(next) if !page.rows.is_empty() => q.after = Some(next),
            _ => break,
        }
    }
    out.truncate(max);
    Ok(out)
}

/// The session rows of `ids` (missing ones are absent from the map).
pub(crate) async fn session_rows(
    state: &dyn StateStore,
    ids: &BTreeSet<SessionId>,
) -> Result<HashMap<SessionId, SessionRow>, StoreError> {
    let mut out = HashMap::new();
    let ids: Vec<SessionId> = ids.iter().copied().collect();
    for chunk in ids.chunks(SESSION_BATCH) {
        let q = StateQuery::new(u32::try_from(chunk.len()).unwrap_or(1).max(1)).when(Cond::In(
            "id".into(),
            chunk.iter().map(|i| SqlValue::Uuid(i.uuid())).collect(),
        ));
        for v in state
            .list::<SessionRow>(&q)
            .await
            .map_err(store_error)?
            .items
        {
            out.insert(v.record.id, v.record);
        }
    }
    Ok(out)
}

/// A string field of a finding's detail, trimmed, at most `max` characters (`None` when
/// absent, empty or not a string).
pub(crate) fn text(v: &Value, key: &str, max: usize) -> Option<String> {
    let s = v.get(key)?.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    Some(s.chars().take(max).collect())
}

/// The strings of an array field (non-strings and empty strings skipped), each at most `max`
/// characters, at most `max_items` of them.
pub(crate) fn texts(v: &Value, key: &str, max: usize, max_items: usize) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(max_items)
                .map(|s| s.chars().take(max).collect())
                .collect()
        })
        .unwrap_or_default()
}

/// A finite number field.
pub(crate) fn number(v: &Value, key: &str) -> Option<f64> {
    v.get(key)?.as_f64().filter(|x| x.is_finite())
}

/// A value of a closed vocabulary, from its wire spelling.
pub(crate) fn named<T: serde::de::DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_value(Value::String(name.to_owned())).ok()
}

/// The session a finding is about.
pub(crate) fn session_of(row: &FindingRow) -> Option<SessionId> {
    row.session_id.as_deref()?.parse().ok()
}
