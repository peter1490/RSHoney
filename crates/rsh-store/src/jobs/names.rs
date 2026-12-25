//! What the cases that keep things name of sessions and files.
//!
//! A small set is held by the job; a large one is only in the events store, in the set its
//! deletes read ([`crate::events::EventStore::referenced`]), so the job asks for what it
//! compares and never holds it whole. A question to the store fails unless that set is whole:
//! a value that went missing must not read as one nobody names.

use std::collections::BTreeSet;

use crate::error::StoreResult;
use crate::events::{EventStore, RefKind, RefScope, References};

/// Values asked about, or read, in one request.
const PAGE: usize = 10_000;

/// The sessions, files, event identifiers and keys that cases name.
pub(super) enum Names<'a> {
    /// All of them, here.
    Memory(&'a References),
    /// In the set of `scope` in the events store.
    Stored {
        events: &'a dyn EventStore,
        scope: &'a RefScope,
    },
}

impl Names<'_> {
    /// Those of `values` that are named as `kind`.
    pub(super) async fn among(
        &self,
        kind: RefKind,
        values: BTreeSet<String>,
    ) -> StoreResult<BTreeSet<String>> {
        match self {
            Names::Memory(references) => {
                let named = references.of(kind.name());
                Ok(values
                    .into_iter()
                    .filter(|v| named.is_some_and(|n| n.contains(v)))
                    .collect())
            }
            Names::Stored { events, scope } => {
                let values: Vec<String> = values.into_iter().collect();
                let mut named = BTreeSet::new();
                for chunk in values.chunks(PAGE) {
                    named.extend(events.referenced(scope, kind, chunk).await?);
                }
                Ok(named)
            }
        }
    }

    /// Whether `value` is named as `kind`.
    pub(super) async fn has(&self, kind: RefKind, value: &str) -> StoreResult<bool> {
        let one = BTreeSet::from([value.to_owned()]);
        Ok(!self.among(kind, one).await?.is_empty())
    }

    /// The next values named as `kind`, in byte order, after `after`; none past the last.
    pub(super) async fn page(
        &self,
        kind: RefKind,
        after: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<String>> {
        match self {
            Names::Memory(references) => Ok(references
                .of(kind.name())
                .into_iter()
                .flatten()
                .filter(|v| after.is_none_or(|a| v.as_str() > a))
                .take(limit)
                .cloned()
                .collect()),
            Names::Stored { events, scope } => {
                events.referenced_page(scope, kind, after, limit).await
            }
        }
    }

    /// How many different values are named as `kind`.
    pub(super) async fn count(&self, kind: RefKind) -> StoreResult<u64> {
        if let Names::Memory(references) = self {
            return Ok(references.of(kind.name()).map_or(0, |v| v.len() as u64));
        }
        let mut count = 0u64;
        let mut after: Option<String> = None;
        loop {
            let page = self.page(kind, after.as_deref(), PAGE).await?;
            count = count.saturating_add(page.len() as u64);
            match page.last() {
                Some(last) if page.len() == PAGE => after = Some(last.clone()),
                _ => return Ok(count),
            }
        }
    }
}
