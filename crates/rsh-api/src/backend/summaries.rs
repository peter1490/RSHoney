//! Session search on the summaries the workers pipeline writes (the `sessions` table, rsh-store
//! migration 0003), in front of [`EventSessionStore`].
//!
//! A search whose filter, sort and cursor map onto the table's columns runs there, pushed down
//! ([`super::rows`]): that is where the pipeline's verdicts live (severity, attack stage,
//! actor, source class). A search on event fields or free text over commands goes to the
//! events store, which can answer anything. Until the pipeline has written a first summary,
//! every search goes to the events store. A session's detail always comes from its events,
//! with the pipeline's summary laid over it when there is one, so a list row and its detail
//! agree.
//!
//! **Session lists at scale.** When a roll-up store is attached
//! ([`SummarySessionStore::with_rollups`]), a list sorted by `started_at` or `ended_at`
//! (descending) with no free text and no upper time bound reads its candidates from
//! ClickHouse's per-session roll-up (`SessionSummary::query`, most recent activity first, at
//! most [`ROLLUP_CANDIDATES`]); the pipeline's rows of those sessions give the summaries, and the
//! filter, sort and cursor are applied to them exactly. The page is served only when it is
//! provably complete: every session that could belong to it is a candidate (its last activity
//! is above the oldest candidate's, or the window is the one the caller asked for). Otherwise,
//! and when the roll-up is empty (not built yet, or another events store), the list takes the
//! path above. Cursors are the same keyset positions on both paths.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rsh_core::ids::kind as core;
use rsh_core::{SessionId, Sha256Digest, Timestamp};
use rsh_store::events::{
    DimFilter, EventStore, SessionOrder, SessionSummary as RollupSession, TimeRange,
};
use rsh_store::state::{
    CredentialRow, EnrichmentRow, Entity, RowFilter, RowQuery, SessionRow, StateStore, StoredRow,
};
use serde_json::Value;

use super::derived::DerivedRows;
use super::rows::{Col, RowMap, id_codec, page};
use super::sessions::EventSessionStore;
use super::store_error;
use crate::list::eval::select;
use crate::list::filter::{Cmp, Filter, Predicate};
use crate::list::{CursorPos, ListQuery, PageOut};
use crate::modules::sessions::marks;
use crate::modules::sessions::model::{
    CredentialRecordView, EnrichmentUpdateView, SessionIntake, SessionRecord, SessionStore,
    SessionSummary,
};
use crate::store::StoreError;

/// Most sessions one roll-up read returns as candidates of a page.
pub const ROLLUP_CANDIDATES: u32 = 2_000;

fn map() -> RowMap {
    RowMap {
        table: SessionRow::TABLE,
        columns: vec![
            Col::new("id", "id"),
            Col::new("started_at", "started_at"),
            Col::new("ended_at", "last_seen"),
            Col::new("decoy", "decoy_id"),
            Col::new("sensor", "sensor_id"),
            Col::new("source.ip", "source_ip"),
            Col::new("destination.port", "destination_port"),
            Col::new("protocol", "protocol"),
            Col::new("profile", "profile"),
            Col::new("transactions", "transaction_count"),
            Col::new("response_source", "response_sources"),
            Col::new("stage", "stage"),
            Col::new("vuln", "vulns"),
            Col::new("source_class", "source_class"),
            Col {
                field: "actor",
                column: "actor_id",
                id: Some(id_codec::<core::Actor>()),
            },
            Col::new("severity", "severity"),
            Col::new("credentials", "credential_count"),
        ],
        // Commands are not on the summary: free text goes to the events store.
        free_text: Vec::new(),
        id: id_codec::<core::Session>(),
    }
}

/// The API's summary of a pipeline row.
pub(crate) fn summary_of(r: &SessionRow) -> SessionSummary {
    SessionSummary {
        id: r.id,
        started_at: r.started_at,
        ended_at: Some(r.last_seen),
        decoy_id: r.decoy_id.clone(),
        sensor_id: r.sensor_id.clone(),
        source_ip: r.source_ip,
        destination_port: r.destination_port.and_then(|p| u16::try_from(p).ok()),
        protocol: r.protocol.clone(),
        profile: r.profile.clone(),
        transaction_count: u64::try_from(r.transaction_count).unwrap_or(0),
        response_sources: r
            .response_sources
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
        max_stage: r.stage.as_deref().and_then(|s| s.parse().ok()),
        vulns: r.vulns.clone(),
        source_class: r.source_class.as_deref().and_then(|s| s.parse().ok()),
        actor_id: r.actor_id,
        severity: r.severity,
        credential_count: u64::try_from(r.credential_count).unwrap_or(0),
        capture_sha256: r
            .capture_sha256
            .as_deref()
            .and_then(|s| s.parse::<Sha256Digest>().ok()),
    }
}

fn decode(row: &StoredRow) -> Result<SessionRow, StoreError> {
    let id = SessionId::from_uuid(row.id)
        .map_err(|e| StoreError::Unavailable(format!("session row id: {e}")))?;
    SessionRow::from_row(id, row.values.clone())
        .map_err(|e| StoreError::Unavailable(format!("session row: {e}")))
}

/// The roll-up side of session lists.
struct Rollups {
    store: Arc<dyn EventStore>,
    env: Arc<dyn Env>,
    window: Duration,
}

/// [`SessionStore`] on the pipeline's summaries, the events store behind it.
pub struct SummarySessionStore {
    state: Arc<dyn StateStore>,
    derived: DerivedRows,
    events: Arc<EventSessionStore>,
    rollups: Option<Rollups>,
    map: RowMap,
    seen: AtomicBool,
}

impl SummarySessionStore {
    /// Over the state store's `sessions` table and the events store.
    pub fn new(state: Arc<dyn StateStore>, events: Arc<EventSessionStore>) -> Self {
        Self {
            derived: DerivedRows::new(state.clone()),
            state,
            events,
            rollups: None,
            map: map(),
            seen: AtomicBool::new(false),
        }
    }

    /// Reads list candidates from the per-session roll-up of `store` (see the module); a list
    /// without a lower time bound looks back `window`.
    pub fn with_rollups(
        mut self,
        store: Arc<dyn EventStore>,
        env: Arc<dyn Env>,
        window: Duration,
    ) -> Self {
        self.rollups = Some(Rollups { store, env, window });
        self
    }

    /// Whether the pipeline has written a summary (remembered once true).
    async fn pipeline_writes(&self) -> Result<bool, StoreError> {
        if self.seen.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let any = self
            .state
            .query_rows(SessionRow::TABLE, &RowQuery::new(1))
            .await
            .map_err(store_error)?;
        let seen = !any.rows.is_empty();
        if seen {
            self.seen.store(true, Ordering::Relaxed);
        }
        Ok(seen)
    }
}

impl SessionStore for SummarySessionStore {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        Box::pin(async move {
            // The text of events is searched where the events that are hidden from it are
            // known.
            if marks::searches_text(query) {
                return self.events.search(query).await;
            }
            if self.pipeline_writes().await?
                && let Some(page) = self.rollup_search(query).await?
            {
                return Ok(page);
            }
            if self.pipeline_writes().await?
                && let Some((rows, next)) =
                    page(self.state.as_ref(), &self.map, query, RowFilter::All).await?
            {
                let items = rows
                    .iter()
                    .map(|r| decode(r).map(|s| summary_of(&s)))
                    .collect::<Result<Vec<_>, _>>()?;
                return Ok(PageOut {
                    items,
                    next,
                    total: None,
                });
            }
            self.events.search(query).await
        })
    }

    fn get<'a>(
        &'a self,
        id: SessionId,
        max_transactions: usize,
    ) -> BoxFuture<'a, Result<Option<(SessionRecord, bool)>, StoreError>> {
        Box::pin(async move {
            let row = self.derived.session_row(id).await?;
            let from_events = self.events.get(id, max_transactions).await?;
            Ok(match (from_events, row) {
                (Some((mut rec, more)), Some(r)) => {
                    rec.summary = summary_of(&r);
                    Some((rec, more))
                }
                (Some(x), None) => Some(x),
                (None, Some(r)) => Some((
                    SessionRecord {
                        summary: summary_of(&r),
                        transactions: Vec::new(),
                    },
                    false,
                )),
                (None, None) => None,
            })
        })
    }

    fn search_cleartext<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        if marks::searches_text(query) {
            self.events.search_cleartext(query)
        } else {
            self.search(query)
        }
    }

    fn marked_naming<'a>(
        &'a self,
        sha: &'a Sha256Digest,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.events.marked_naming(sha, from, to)
    }

    fn intake<'a>(
        &'a self,
        id: SessionId,
        max: usize,
    ) -> BoxFuture<'a, Result<SessionIntake, StoreError>> {
        Box::pin(async move {
            let credentials = self.derived.credentials_of_session(id, max).await?;
            let enrichment = self.derived.enrichment_of_session(id, max).await?;
            Ok(SessionIntake {
                credential_records: credentials.iter().map(credential_view).collect(),
                enrichment_updates: enrichment.iter().map(enrichment_view).collect(),
            })
        })
    }
}

fn clip_opt(v: &Option<String>, max: usize) -> Option<String> {
    v.as_deref()
        .map(|s| crate::error::clip(s, max))
        .filter(|s| !s.is_empty())
}

/// The served form of a credential record (bounded texts; no secret material exists in it).
fn credential_view(r: &CredentialRow) -> CredentialRecordView {
    CredentialRecordView {
        record_id: crate::error::clip(&r.record_id, 128),
        observed_at: r.observed_at,
        service: crate::error::clip(&r.service, 64),
        mechanism: crate::error::clip(&r.mechanism, 64),
        username: clip_opt(&r.username, 512),
        auth_domain: clip_opt(&r.auth_domain, 512),
        workstation: clip_opt(&r.workstation, 512),
        secret_kind: crate::error::clip(&r.secret_kind, 64),
        secret_scheme: clip_opt(&r.secret_scheme, 128),
        secret_hash: clip_opt(&r.secret_hash, 256),
        public_key_fingerprint: clip_opt(&r.public_key_fingerprint, 256),
        secret_len: u64::try_from(r.secret_len).unwrap_or(0),
        crackable: r.crackable,
        sealed: r.sealed,
    }
}

/// The served form of a late enrichment update.
fn enrichment_view(r: &EnrichmentRow) -> EnrichmentUpdateView {
    EnrichmentUpdateView {
        enriched_at: r.enriched_at,
        source_ip: r.source_ip,
        changed: r
            .changed
            .iter()
            .take(64)
            .map(|c| crate::error::clip(c, 128))
            .collect(),
        asn: r.asn.and_then(|a| u32::try_from(a).ok()),
        as_org: clip_opt(&r.as_org, 256),
        country: clip_opt(&r.country, 8),
        reverse_dns: clip_opt(&r.reverse_dns, 256),
        reverse_dns_confirmed: r.reverse_dns_confirmed,
        classes: r
            .classes
            .iter()
            .take(32)
            .map(|c| crate::error::clip(c, 64))
            .collect(),
        allow_listed: r.allow_listed,
    }
}

/// What a roll-up read for a list needs.
struct RollupPlan {
    range: TimeRange,
    filters: Vec<DimFilter>,
    /// Whether the caller bounded the list from below (the window is theirs).
    bounded: bool,
}

/// The lower time bound a conjunction of date terms on `started_at` / `ended_at` sets, whether
/// an upper bound is present, and whether every term is one the roll-up path can serve.
fn walk_terms(
    f: &Filter,
    set: &crate::list::FieldSet,
    lower: &mut Option<Timestamp>,
    upper: &mut bool,
    ips: &mut BTreeSet<String>,
) -> bool {
    match f {
        Filter::And(children) => children
            .iter()
            .all(|c| walk_terms(c, set, lower, upper, ips)),
        // Disjunctions and negations are evaluated exactly on the candidates; they set no
        // bound. Free text inside them still needs the events store.
        Filter::Or(children) => children.iter().all(|c| summary_only(c, set)),
        Filter::Not(child) => summary_only(child, set),
        Filter::Term(t) => {
            let Some(i) = t.field else {
                return false;
            };
            let Some(def) = set.at(i) else {
                return false;
            };
            match (def.name.as_str(), &t.predicate) {
                ("started_at" | "ended_at", Predicate::Date(cmp, at)) => {
                    match cmp {
                        Cmp::Ge | Cmp::Gt | Cmp::Eq => {
                            *lower = Some(lower.map_or(*at, |l| l.max(*at)));
                            if *cmp == Cmp::Eq {
                                *upper = true;
                            }
                        }
                        Cmp::Lt | Cmp::Le => *upper = true,
                    }
                    true
                }
                ("source.ip", Predicate::Ip(ip)) => {
                    ips.insert(ip.to_string());
                    true
                }
                // Fields of the event schema (`event.*`) are not on the summary.
                (name, _) => !name.starts_with("event."),
            }
        }
    }
}

/// Whether every term names a summary field (no free text, no event field).
fn summary_only(f: &Filter, set: &crate::list::FieldSet) -> bool {
    match f {
        Filter::And(c) | Filter::Or(c) => c.iter().all(|x| summary_only(x, set)),
        Filter::Not(c) => summary_only(c, set),
        Filter::Term(t) => t
            .field
            .and_then(|i| set.at(i))
            .is_some_and(|d| !d.name.starts_with("event.")),
    }
}

/// The summary of a roll-up row when the pipeline has no row for the session.
fn rollup_summary(r: &RollupSession) -> Option<SessionSummary> {
    let id = r.session_id.parse::<SessionId>().ok()?;
    let started_at = r.first_seen.or(r.last_seen)?;
    Some(SessionSummary {
        id,
        started_at,
        ended_at: r.last_seen,
        decoy_id: Some(crate::error::clip(&r.decoy_id, 128)).filter(|d| !d.is_empty()),
        sensor_id: None,
        source_ip: r.source_ip.parse().ok(),
        destination_port: None,
        protocol: None,
        profile: None,
        transaction_count: r.events,
        response_sources: Vec::new(),
        max_stage: None,
        vulns: Vec::new(),
        source_class: None,
        actor_id: None,
        severity: None,
        credential_count: r.credential_attempts,
        capture_sha256: None,
    })
}

impl SummarySessionStore {
    fn rollup_plan(&self, query: &ListQuery, r: &Rollups) -> Option<RollupPlan> {
        let set = query.fields;
        let [key] = query.sort.keys.as_slice() else {
            return None;
        };
        let name = set.at(key.field)?.name.as_str();
        if !key.descending || !matches!(name, "started_at" | "ended_at") {
            return None;
        }
        if query.limit == 0 || query.limit >= ROLLUP_CANDIDATES as usize {
            return None;
        }
        let mut lower = None;
        let mut upper = false;
        let mut ips = BTreeSet::new();
        if let Some(f) = &query.filter
            && !walk_terms(f, set, &mut lower, &mut upper, &mut ips)
        {
            return None;
        }
        if upper {
            return None;
        }
        let now = Timestamp::now(r.env.as_ref());
        let to = now.checked_add(Duration::from_secs(3600)).unwrap_or(now);
        let (from, bounded) = match lower {
            Some(l) => (l, true),
            None => (now.checked_sub(r.window).unwrap_or(now), false),
        };
        if from >= to {
            return None;
        }
        let filters = if ips.len() == 1 {
            vec![DimFilter {
                dim: "source_ip".into(),
                values: ips.into_iter().collect(),
            }]
        } else {
            Vec::new()
        };
        Some(RollupPlan {
            range: TimeRange::new(from, to),
            filters,
            bounded,
        })
    }

    /// One page from the roll-up candidates, or `None` when the roll-up cannot answer it
    /// exactly (see the module).
    async fn rollup_search(
        &self,
        query: &ListQuery,
    ) -> Result<Option<PageOut<SessionSummary>>, StoreError> {
        let Some(r) = &self.rollups else {
            return Ok(None);
        };
        let Some(plan) = self.rollup_plan(query, r) else {
            return Ok(None);
        };
        let rq = RollupSession::query(
            plan.range,
            plan.filters,
            SessionOrder::LastSeen,
            ROLLUP_CANDIDATES,
        );
        let rows = match r.store.rollup(&rq).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::debug!(error = %e, "session roll-up unavailable; listing from rows");
                return Ok(None);
            }
        };
        let candidates: Vec<RollupSession> =
            rows.iter().filter_map(RollupSession::from_row).collect();
        if candidates.is_empty() {
            return Ok(None);
        }
        let truncated = rows.len() >= ROLLUP_CANDIDATES as usize;
        // Sessions older than this may be missing from the candidates.
        let floor = if truncated {
            candidates.iter().filter_map(|c| c.last_seen).min()
        } else if !plan.bounded {
            Some(plan.range.from)
        } else {
            None
        };
        if truncated && floor.is_none() {
            return Ok(None);
        }
        let ids: BTreeSet<SessionId> = candidates
            .iter()
            .filter_map(|c| c.session_id.parse::<SessionId>().ok())
            .collect();
        let pipeline = super::findings::session_rows(self.state.as_ref(), &ids).await?;
        let mut seen = BTreeSet::new();
        let mut keyed: Vec<(String, Value, SessionSummary)> = Vec::with_capacity(candidates.len());
        for c in &candidates {
            let Ok(id) = c.session_id.parse::<SessionId>() else {
                continue;
            };
            if !seen.insert(id) {
                continue;
            }
            let summary = match pipeline.get(&id) {
                Some(row) => summary_of(row),
                None => match rollup_summary(c) {
                    Some(s) => s,
                    None => continue,
                },
            };
            let json = serde_json::to_value(&summary)
                .map_err(|e| StoreError::Unavailable(format!("session summary: {e}")))?;
            keyed.push((id.to_string(), json, summary));
        }
        let sel = select(keyed.iter().map(|(k, j, _)| (k.as_str(), j)), query);
        let index: std::collections::HashMap<&str, &SessionSummary> =
            keyed.iter().map(|(k, _, s)| (k.as_str(), s)).collect();
        let items: Vec<SessionSummary> = sel
            .ids
            .iter()
            .filter_map(|id| index.get(id.as_str()).map(|s| (*s).clone()))
            .collect();
        let Some(floor) = floor else {
            // Every session active since the caller's bound is a candidate: exact.
            return Ok(Some(PageOut {
                items,
                next: sel.next,
                total: None,
            }));
        };
        // Partial knowledge: only a full page whose last row is above the floor is exact.
        let sort_field = query
            .sort
            .keys
            .first()
            .and_then(|k| query.fields.at(k.field))
            .map(|d| d.name.as_str());
        let last_value = items.last().and_then(|s| match sort_field {
            Some("started_at") => Some(s.started_at),
            Some("ended_at") => s.ended_at,
            _ => None,
        });
        match last_value {
            Some(v) if items.len() >= query.limit && v > floor => {
                let next = sel.next.or_else(|| {
                    items.last().map(|s| CursorPos {
                        keys: vec![Value::String(v.to_string())],
                        id: s.id.to_string(),
                    })
                });
                Ok(Some(PageOut {
                    items,
                    next,
                    total: None,
                }))
            }
            _ => Ok(None),
        }
    }
}
