//! Credential attempts on the events store: the `rshoney.credential` events the workers stored,
//! their secret sealed by the credentials stage (never clear: an event carrying a clear secret
//! is not served).
//!
//! An attempt's identifier is derived from its event: the event's time (milliseconds) in the
//! identifier's time bits, a hash of the event identifier in the rest. Reading one attempt
//! therefore searches that one millisecond. Lists push a superset of the filter down to the
//! events store ([`super::sessions::Translator`]), read at most [`MAX_CANDIDATES`] candidates in
//! the time range (newest first, or oldest first when sorted by ascending time) and evaluate
//! the request exactly in memory.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::event::{Column, SecretField};
use rsh_core::{DecoyId, Event, SessionId, Timestamp};
use rsh_store::config::QueryLimits;
use rsh_store::events::{
    EventStore, Filter as EvFilter, Order, SearchQuery, TimeRange, Value as EvValue,
};
use sha2::{Digest, Sha256};

use super::BackendLimits;
use super::sessions::{Translator, query_error, started_bounds};
use crate::ids::CredentialAttemptId;
use crate::list::{ListQuery, PageOut};
use crate::modules::credentials::rows::select_rows;
use crate::modules::credentials::{CredentialAttempt, CredentialStore, StoredAttempt};
use crate::store::StoreError;

/// Most events a list reads before evaluating it.
pub const MAX_CANDIDATES: usize = 10_000;
/// Clock skew allowed past now.
const SKEW: Duration = Duration::from_secs(3600);
const DATASET: &str = "rshoney.credential";

/// Catalogue field → event column source.
const SOURCES: &[(&str, &str)] = &[
    ("at", "@timestamp"),
    ("session", "rshoney.session.id"),
    ("decoy", "rshoney.decoy.id"),
    ("source.ip", "source.ip"),
    ("service", "rshoney.credential.service"),
    ("mechanism", "rshoney.credential.mechanism"),
    ("username", "user.name"),
    ("domain", "user.domain"),
    ("secret_kind", "rshoney.credential.secret_kind"),
    ("secret_hash", "rshoney.credential.secret_hash"),
    ("result", "rshoney.credential.result"),
    ("honey_account", "rshoney.credential.honey_account"),
];

fn column(source: &str) -> Option<&'static Column> {
    rsh_core::event::columns().find(|c| c.source == source)
}

fn columns() -> &'static HashMap<String, &'static Column> {
    static MAP: LazyLock<HashMap<String, &'static Column>> = LazyLock::new(|| {
        SOURCES
            .iter()
            .filter_map(|(f, s)| column(s).map(|c| ((*f).to_owned(), c)))
            .collect()
    });
    &MAP
}

fn dataset_filter() -> EvFilter {
    match column("event.dataset") {
        Some(c) => EvFilter::Eq {
            column: c.name.to_owned(),
            value: EvValue::String(DATASET.to_owned()),
        },
        None => EvFilter::All,
    }
}

/// The attempt identifier of the event `event_id` at `at`.
pub fn attempt_id(at: Timestamp, event_id: &str) -> Option<CredentialAttemptId> {
    let ms = u64::try_from(at.unix_millis()).ok()? & 0xFFFF_FFFF_FFFF;
    let h = Sha256::digest(format!("credential-attempt:{event_id}").as_bytes());
    let rest: [u8; 10] = h.get(..10)?.try_into().ok()?;
    let uuid = uuid::Builder::from_unix_timestamp_millis(ms, &rest).into_uuid();
    CredentialAttemptId::from_uuid(uuid).ok()
}

/// The attempt an event records, without anything clear (`None`: not a servable attempt).
pub fn attempt_of(ev: &Event) -> Option<StoredAttempt> {
    if ev.dataset().as_str() != DATASET {
        return None;
    }
    let c = ev.rshoney.credential.as_ref()?;
    let secret = match &c.secret {
        Some(SecretField::Clear { .. }) => return None,
        Some(s) => s.clone(),
        None => SecretField::Redacted,
    };
    let event_id = ev.event.id.as_deref().filter(|s| !s.is_empty())?;
    let session_id = ev
        .rshoney
        .session
        .as_ref()
        .and_then(|s| s.id.as_deref())
        .and_then(|s| s.parse::<SessionId>().ok())?;
    let user = ev.user.as_ref();
    Some(StoredAttempt {
        attempt: CredentialAttempt {
            id: attempt_id(ev.timestamp, event_id)?,
            at: ev.timestamp,
            session_id,
            decoy_id: ev
                .rshoney
                .decoy
                .as_ref()
                .and_then(|d| d.id.as_deref())
                .and_then(|d| d.parse::<DecoyId>().ok()),
            source_ip: ev.source.as_ref().and_then(|s| s.ip),
            service: c.service.clone().unwrap_or_default(),
            mechanism: c.mechanism.clone().unwrap_or_default(),
            username: user.and_then(|u| u.name.clone()).unwrap_or_default(),
            domain: user.and_then(|u| u.domain.clone()),
            secret_kind: c
                .secret_kind
                .map(|k| k.as_str().to_owned())
                .unwrap_or_else(|| "none".to_owned()),
            secret_hash: c.secret_hash.clone(),
            result: c
                .result
                .map(|r| r.as_str().to_owned())
                .unwrap_or_else(|| "rejected".to_owned()),
            honey_account: c.honey_account.unwrap_or(false),
        },
        secret,
    })
}

/// The record identifier `rsh-credintel` bound an event's seal to
/// (`rshoney.credential.extra.credintel.record_id`), when present and plausible.
pub fn seal_binding_of(ev: &Event) -> Option<String> {
    ev.rshoney
        .credential
        .as_ref()?
        .extra
        .get("credintel")?
        .get("record_id")?
        .as_str()
        .filter(|r| !r.is_empty() && r.len() <= crate::modules::credentials::seals::MAX_RECORD_ID)
        .map(str::to_owned)
}

/// [`CredentialStore`] on an [`EventStore`].
pub struct EventCredentialStore {
    events: Arc<dyn EventStore>,
    env: Arc<dyn rsh_base::Env>,
    limits: BackendLimits,
    query: QueryLimits,
}

impl EventCredentialStore {
    /// Attempts of `events`; `query` are the events store's own limits.
    pub fn new(
        events: Arc<dyn EventStore>,
        env: Arc<dyn rsh_base::Env>,
        limits: BackendLimits,
        query: QueryLimits,
    ) -> Self {
        Self {
            events,
            env,
            limits,
            query,
        }
    }

    fn page_rows(&self) -> u32 {
        u32::try_from(self.query.max_result_rows.clamp(1, 5_000)).unwrap_or(5_000)
    }

    fn range(&self, query: &ListQuery) -> Result<Option<TimeRange>, StoreError> {
        let now = Timestamp::now(self.env.as_ref());
        let (lo, hi) = started_bounds(query.filter.as_ref(), query.fields);
        let from = match lo {
            Some(l) => l.max(Timestamp::UNIX_EPOCH),
            None => now
                .checked_sub(self.limits.default_session_window)
                .unwrap_or(Timestamp::UNIX_EPOCH),
        };
        let to = hi.unwrap_or_else(|| now.checked_add(SKEW).unwrap_or(now));
        if from >= to {
            return Ok(None);
        }
        let days = self
            .query
            .max_range_days
            .min(self.limits.max_session_range_days);
        let max = Duration::from_secs(u64::from(days).saturating_mul(86_400));
        // `from` is before `to`: no difference means one too long for a `Duration`.
        if to.duration_since(from).is_none_or(|d| d > max) {
            return Err(StoreError::InvalidTimeRange(format!(
                "credential attempts are searched over at most {days} days; bound `at`"
            )));
        }
        Ok(Some(TimeRange::new(from, to)))
    }

    /// Attempts in `range` matching `filter` (a superset), in `order`, at most `max`; and
    /// whether more exist.
    async fn read(
        &self,
        range: TimeRange,
        filter: EvFilter,
        order: Order,
        max: usize,
    ) -> Result<(Vec<StoredAttempt>, bool), StoreError> {
        let (found, more) = self.read_bound(range, filter, order, max).await?;
        Ok((found.into_iter().map(|(a, _)| a).collect(), more))
    }

    /// [`Self::read`], with each attempt's seal binding.
    async fn read_bound(
        &self,
        range: TimeRange,
        filter: EvFilter,
        order: Order,
        max: usize,
    ) -> Result<(Vec<(StoredAttempt, Option<String>)>, bool), StoreError> {
        let filter = match filter {
            EvFilter::All => dataset_filter(),
            f => EvFilter::And {
                filters: vec![dataset_filter(), f],
            },
        };
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let q = SearchQuery {
                range,
                filter: filter.clone(),
                columns: None,
                order,
                limit: self.page_rows(),
                after: after.take(),
            };
            let page = self.events.search(&q).await.map_err(query_error)?;
            for row in &page.rows {
                if out.len() >= max {
                    return Ok((out, true));
                }
                if let Ok(ev) = row.event()
                    && let Some(a) = attempt_of(&ev)
                {
                    out.push((a, seal_binding_of(&ev)));
                }
            }
            match page.next {
                Some(c) if !page.rows.is_empty() => after = Some(c),
                _ => return Ok((out, false)),
            }
        }
    }
}

impl CredentialStore for EventCredentialStore {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CredentialAttempt>, StoreError>> {
        Box::pin(async move {
            let Some(range) = self.range(query)? else {
                return Ok(PageOut {
                    items: Vec::new(),
                    next: None,
                    total: Some(0),
                });
            };
            let filter = match &query.filter {
                Some(f) => {
                    Translator::with_columns(query.fields, &self.query, columns()).translate(f)
                }
                None => EvFilter::All,
            };
            let time = query.fields.time_field;
            let ascending = query
                .sort
                .keys
                .first()
                .is_some_and(|k| Some(k.field) == time && !k.descending);
            let order = if ascending {
                Order::OldestFirst
            } else {
                Order::NewestFirst
            };
            let (found, more) = self.read(range, filter, order, MAX_CANDIDATES).await?;
            let rows = found
                .into_iter()
                .map(|a| (a.attempt.id.to_string(), a.attempt))
                .collect();
            let mut page = select_rows(rows, query);
            if more {
                page.total = None;
            }
            Ok(page)
        })
    }

    fn get(
        &self,
        id: CredentialAttemptId,
    ) -> BoxFuture<'_, Result<Option<StoredAttempt>, StoreError>> {
        Box::pin(async move {
            let ms = i64::try_from(id.timestamp_millis()).unwrap_or(i64::MAX);
            let (Some(from), Some(to)) = (
                Timestamp::from_unix_millis(ms),
                ms.checked_add(1).and_then(Timestamp::from_unix_millis),
            ) else {
                return Ok(None);
            };
            let (found, _) = self
                .read(
                    TimeRange::new(from, to),
                    EvFilter::All,
                    Order::OldestFirst,
                    MAX_CANDIDATES,
                )
                .await?;
            Ok(found.into_iter().find(|a| a.attempt.id == id))
        })
    }

    fn get_bound(
        &self,
        id: CredentialAttemptId,
    ) -> BoxFuture<'_, Result<Option<(StoredAttempt, Option<String>)>, StoreError>> {
        Box::pin(async move {
            let ms = i64::try_from(id.timestamp_millis()).unwrap_or(i64::MAX);
            let (Some(from), Some(to)) = (
                Timestamp::from_unix_millis(ms),
                ms.checked_add(1).and_then(Timestamp::from_unix_millis),
            ) else {
                return Ok(None);
            };
            let (found, _) = self
                .read_bound(
                    TimeRange::new(from, to),
                    EvFilter::All,
                    Order::OldestFirst,
                    MAX_CANDIDATES,
                )
                .await?;
            Ok(found.into_iter().find(|(a, _)| a.attempt.id == id))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_carry_the_event_time() {
        let at = Timestamp::from_unix_millis(1_797_218_100_123).unwrap();
        let a = attempt_id(at, "0000000000000000000000000000a001").unwrap();
        let b = attempt_id(at, "0000000000000000000000000000a002").unwrap();
        assert_ne!(a, b);
        assert_eq!(a.timestamp_millis(), 1_797_218_100_123);
        assert_eq!(attempt_id(at, "0000000000000000000000000000a001"), Some(a));
        assert!(columns().contains_key("username"));
        assert!(columns().contains_key("at"));
    }
}
