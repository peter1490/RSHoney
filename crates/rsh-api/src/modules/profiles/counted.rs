//! Miss records as served.
//!
//! The workers write one record per missed request shape and, beside it, its counters
//! (`rsh_store::state::misses`). Counting changes only the counters, so the revision an
//! analyst writes against does not move while the request keeps arriving. This repository
//! puts the two together: every read carries the latest count, sighting times, decoys and
//! sessions; filters and sorts apply to those values. Writes go to the record.

use std::collections::HashMap;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_store::state::misses::MissTally;
use serde_json::Value;

use super::model::Miss;
use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};
use crate::store::{Keyed, Repository, StoreError, Versioned};

/// [`Repository<Miss>`] over the records and their counters (see the module).
pub struct CountedMisses {
    records: Arc<dyn Repository<Miss>>,
    tallies: Arc<dyn Repository<MissTally>>,
}

/// The counters of `tally`, on `miss`.
fn apply(miss: &mut Miss, tally: &MissTally) {
    miss.count = tally.count;
    miss.first_seen = tally.first_seen;
    miss.last_seen = tally.last_seen;
    miss.decoys.clone_from(&tally.decoys);
    miss.sessions.clone_from(&tally.sessions);
}

impl CountedMisses {
    /// `records` with the counters of `tallies`, both keyed by miss identifier.
    pub fn new(
        records: Arc<dyn Repository<Miss>>,
        tallies: Arc<dyn Repository<MissTally>>,
    ) -> Self {
        Self { records, tallies }
    }

    async fn counted(
        &self,
        id: &str,
        mut miss: Versioned<Miss>,
    ) -> Result<Versioned<Miss>, StoreError> {
        if let Some(t) = self.tallies.get(id).await? {
            apply(&mut miss.value, &t.value);
        }
        Ok(miss)
    }

    /// Every record that can be read, with its counters, in identifier order. (A counter that
    /// cannot be read leaves its record as written.)
    async fn all(&self) -> Result<Vec<Keyed<Miss>>, StoreError> {
        let mut records = self.records.scan_readable(usize::MAX).await?;
        let tallies: HashMap<String, MissTally> = self
            .tallies
            .scan_readable(usize::MAX)
            .await?
            .into_iter()
            .map(|(id, t)| (id, t.value))
            .collect();
        for (id, miss) in &mut records {
            if let Some(t) = tallies.get(id) {
                apply(&mut miss.value, t);
            }
        }
        Ok(records)
    }
}

impl Repository<Miss> for CountedMisses {
    fn get<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Versioned<Miss>>, StoreError>> {
        Box::pin(async move {
            match self.records.get(id).await? {
                Some(miss) => Ok(Some(self.counted(id, miss).await?)),
                None => Ok(None),
            }
        })
    }

    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<Miss>>, StoreError>> {
        Box::pin(async move {
            let all = self.all().await?;
            let mut rows: Vec<(&str, Value)> = Vec::with_capacity(all.len());
            for (id, miss) in &all {
                let json = serde_json::to_value(&miss.value)
                    .map_err(|e| StoreError::Unavailable(format!("serialisation: {e}")))?;
                rows.push((id, json));
            }
            let sel = select(rows.iter().map(|(id, j)| (*id, j)), query);
            let index: HashMap<&str, &Keyed<Miss>> =
                all.iter().map(|item| (item.0.as_str(), item)).collect();
            Ok(PageOut {
                items: sel
                    .ids
                    .iter()
                    .filter_map(|id| index.get(id.as_str()).map(|&item| item.clone()))
                    .collect(),
                next: sel.next,
                total: Some(sel.total),
            })
        })
    }

    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: Miss,
    ) -> BoxFuture<'a, Result<Versioned<Miss>, StoreError>> {
        Box::pin(async move {
            let made = self.records.insert(id, value).await?;
            self.counted(id, made).await
        })
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: Miss,
    ) -> BoxFuture<'a, Result<Versioned<Miss>, StoreError>> {
        Box::pin(async move {
            let written = self.records.update(id, expected, value).await?;
            self.counted(id, written).await
        })
    }

    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.records.delete(id, expected).await?;
            // Without its record a counter would be counted on by the next sighting.
            if let Some(t) = self.tallies.get(id).await? {
                self.tallies.delete(id, t.revision).await?;
            }
            Ok(())
        })
    }

    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<Miss>>, StoreError>> {
        Box::pin(async move {
            let mut all = self.all().await?;
            all.truncate(limit);
            Ok(all)
        })
    }
}
