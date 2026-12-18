//! A bounded in-memory table of serialisable rows answering list queries: the building block
//! of the in-memory read ports of this module (and of `artifacts`).

use std::collections::HashMap;

use parking_lot::RwLock;
use serde::Serialize;
use serde_json::Value;

use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};
use crate::store::StoreError;

/// Rows keyed by identifier, with their JSON form for filtering. At capacity the oldest row
/// is dropped.
pub struct MemoryRows<T> {
    rows: RwLock<Vec<(String, T, Value)>>,
    capacity: usize,
}

impl<T: Clone + Serialize> MemoryRows<T> {
    /// A table holding at most `capacity` rows.
    pub fn new(capacity: usize) -> Self {
        Self {
            rows: RwLock::new(Vec::new()),
            capacity,
        }
    }

    /// Inserts or replaces the row `key`.
    pub fn upsert(&self, key: &str, row: T) -> Result<(), StoreError> {
        let json =
            serde_json::to_value(&row).map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let mut rows = self.rows.write();
        if let Some(slot) = rows.iter_mut().find(|r| r.0 == key) {
            *slot = (key.to_owned(), row, json);
            return Ok(());
        }
        if rows.len() >= self.capacity && !rows.is_empty() {
            rows.remove(0);
        }
        rows.push((key.to_owned(), row, json));
        Ok(())
    }

    /// The row `key`.
    pub fn get(&self, key: &str) -> Option<T> {
        self.rows
            .read()
            .iter()
            .find(|r| r.0 == key)
            .map(|r| r.1.clone())
    }

    /// Applies `f` to the row `key`, if present.
    pub fn update(&self, key: &str, f: impl FnOnce(&mut T)) -> Result<bool, StoreError> {
        let mut rows = self.rows.write();
        let Some(slot) = rows.iter_mut().find(|r| r.0 == key) else {
            return Ok(false);
        };
        f(&mut slot.1);
        slot.2 =
            serde_json::to_value(&slot.1).map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(true)
    }

    /// One page of rows matching `query`.
    pub fn search(&self, query: &ListQuery) -> PageOut<T> {
        let rows = self.rows.read();
        let sel = select(rows.iter().map(|(id, _, j)| (id.as_str(), j)), query);
        let index: HashMap<&str, &T> = rows.iter().map(|(id, t, _)| (id.as_str(), t)).collect();
        PageOut {
            items: sel
                .ids
                .iter()
                .filter_map(|i| index.get(i.as_str()).map(|t| (*t).clone()))
                .collect(),
            next: sel.next,
            total: Some(sel.total),
        }
    }

    /// Number of rows.
    pub fn len(&self) -> usize {
        self.rows.read().len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Filters, sorts and pages rows computed on the fly (`(id, row)`), following `query`.
pub fn select_rows<T: Clone + Serialize>(rows: Vec<(String, T)>, query: &ListQuery) -> PageOut<T> {
    let json: Vec<(String, T, Value)> = rows
        .into_iter()
        .filter_map(|(k, t)| serde_json::to_value(&t).ok().map(|j| (k, t, j)))
        .collect();
    let sel = select(json.iter().map(|(id, _, j)| (id.as_str(), j)), query);
    let index: HashMap<&str, &T> = json.iter().map(|(id, t, _)| (id.as_str(), t)).collect();
    PageOut {
        items: sel
            .ids
            .iter()
            .filter_map(|i| index.get(i.as_str()).map(|t| (*t).clone()))
            .collect(),
        next: sel.next,
        total: Some(sel.total),
    }
}
