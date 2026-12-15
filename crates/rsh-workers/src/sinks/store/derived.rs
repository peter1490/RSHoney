//! [`StoreDerivedSink`]: derived records into rsh-store.
//!
//! A batch is written in two steps:
//!
//! 1. **Documents.** Every record's generic document ([`super::mapping::doc_of`]), with bounded
//!    concurrency. Versioned documents of one entity in the batch are coalesced to the highest
//!    version first.
//! 2. **Projections.** The typed rows ([`super::mapping::projections`]), in batch order, each
//!    an idempotent read-merge-write under optimistic concurrency (the row's revision):
//!    replaying a record changes nothing, an older record never overwrites a newer state, and
//!    what analysts set on a row (status, assignee, case) is kept.
//!
//! A retryable store error fails the batch (the committer retries it with backoff: the
//! pipeline stops reading meanwhile). A permanent refusal of a typed row (a constraint the
//! row breaks) is recorded as a `projection_failure` document and counted; the record itself
//! is already stored in its generic form, so nothing is lost.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use futures::StreamExt;
use parking_lot::Mutex;
use rsh_core::ids::{Id, kind as core};
use rsh_store::StoreError;
use rsh_store::state::model::{
    Actor, ActorLink, Alert, AlertStatus, Campaign, CampaignStatus, Feed, Honeytoken, Indicator,
    ObjectKind, ObjectRecord, Tlp, TokenState, TokenTrip, kind as model,
};
use rsh_store::state::{Cond, Entity, ListQuery, SqlValue, StateStore, StateStoreExt, Versioned};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::docs::{DocKind, DocMode, DocOutcome, DocStore};
use super::ids::{derived_id, micros};
use super::mapping::{
    ActorSpec, AlertSpec, CampaignSpec, DocPut, FeedRef, IndicatorSpec, LinkSpec, MAX_TAGS,
    ObjectSpec, Projection, TripSpec, doc_of, projections,
};
use crate::records::Derived;
use crate::sinks::{DerivedStore, SinkError, SinkPolicy};

/// Read-merge-write attempts on a row before reporting contention (retryable).
const ROW_ATTEMPTS: usize = 8;
/// Most entries in each in-memory lookup cache (cleared when full).
const CACHE_ENTRIES: usize = 50_000;

/// What the derived sink writes besides the documents.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DerivedMappingConfig {
    /// Audit actor of every state-store write.
    pub actor: String,
    /// Feed that holds observed indicators (created disabled, TLP red, when missing).
    pub observed_feed: String,
    /// Confidence of an actor row created from a cluster change.
    pub actor_confidence: f64,
    /// Typed rows (`false`: generic documents only).
    pub projections: bool,
    /// Documents written at once.
    pub concurrency: usize,
}

impl Default for DerivedMappingConfig {
    fn default() -> Self {
        Self {
            actor: "system:rsh-workers".into(),
            observed_feed: "rsh-workers-observed".into(),
            actor_confidence: 0.5,
            projections: true,
            concurrency: 16,
        }
    }
}

impl DerivedMappingConfig {
    /// Checks the values.
    pub fn validate(&self) -> Result<(), String> {
        if self.actor.is_empty() || self.actor.len() > 128 {
            return Err("actor: 1 to 128 bytes".into());
        }
        if self.observed_feed.is_empty() || self.observed_feed.len() > 128 {
            return Err("observed_feed: 1 to 128 bytes".into());
        }
        if !(0.0..=1.0).contains(&self.actor_confidence) {
            return Err("actor_confidence: 0 to 1".into());
        }
        if self.concurrency == 0 || self.concurrency > 256 {
            return Err("concurrency: 1 to 256".into());
        }
        Ok(())
    }
}

/// Counters of the derived sink.
#[derive(Debug, Default)]
pub struct DerivedSinkStats {
    /// Documents written (new or newer).
    pub docs_written: AtomicU64,
    /// Documents already there.
    pub docs_unchanged: AtomicU64,
    /// Typed rows created or changed.
    pub rows_written: AtomicU64,
    /// Typed rows already up to date.
    pub rows_unchanged: AtomicU64,
    /// Typed rows skipped (referenced row unknown, or deleted by an analyst).
    pub rows_skipped: AtomicU64,
    /// Typed rows the state store refused (recorded as `projection_failure` documents).
    pub rows_refused: AtomicU64,
}

#[derive(Default)]
struct Caches {
    observed_feed: Option<Id<model::Feed>>,
    actors: HashMap<String, Id<core::Actor>>,
    objects: HashSet<String>,
}

/// Result of one typed write.
enum RowOutcome {
    Written,
    Unchanged,
    Skipped,
}

/// Derived records into rsh-store: generic documents plus typed rows.
pub struct StoreDerivedSink {
    name: String,
    policy: SinkPolicy,
    docs: DocStore,
    state: Arc<dyn StateStore>,
    cfg: DerivedMappingConfig,
    caches: Mutex<Caches>,
    stats: Arc<DerivedSinkStats>,
}

impl std::fmt::Debug for StoreDerivedSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreDerivedSink")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl StoreDerivedSink {
    /// Over a document store and a state store.
    pub fn new(
        docs: DocStore,
        state: Arc<dyn StateStore>,
        cfg: DerivedMappingConfig,
        policy: SinkPolicy,
    ) -> Self {
        Self {
            name: "store-derived".into(),
            policy,
            docs,
            state,
            cfg,
            caches: Mutex::new(Caches::default()),
            stats: Arc::new(DerivedSinkStats::default()),
        }
    }

    /// Counters.
    pub fn stats(&self) -> Arc<DerivedSinkStats> {
        self.stats.clone()
    }

    /// The document store.
    pub fn docs(&self) -> &DocStore {
        &self.docs
    }

    /// The `actors` row of a cluster actor, if one was written.
    pub async fn actor_of(&self, cluster: &str) -> Result<Option<Id<core::Actor>>, StoreError> {
        if let Some(id) = self.caches.lock().actors.get(cluster) {
            return Ok(Some(*id));
        }
        let doc = self
            .docs
            .get(DocKind::ClusterActor, &format!("cluster-actor:{cluster}"))
            .await?;
        let id = doc
            .and_then(|d| d.record)
            .and_then(|r| r.get("actor_id").and_then(Value::as_str).map(str::to_owned))
            .and_then(|s| s.parse::<Id<core::Actor>>().ok());
        if let Some(id) = id {
            let mut c = self.caches.lock();
            if c.actors.len() >= CACHE_ENTRIES {
                c.actors.clear();
            }
            c.actors.insert(cluster.to_owned(), id);
        }
        Ok(id)
    }

    async fn write_docs(&self, batch: &[Derived]) -> Result<(), StoreError> {
        // Coalesce versioned documents to their highest version; keep the first of the rest.
        let mut puts: Vec<DocPut> = Vec::with_capacity(batch.len());
        let mut versioned: BTreeMap<(DocKind, String), usize> = BTreeMap::new();
        for d in batch {
            let Some(p) = doc_of(d) else { continue };
            if let DocMode::Versioned(v) = p.mode {
                let k = (p.kind, p.entity.clone());
                match versioned.get(&k) {
                    Some(&i) => {
                        if let Some(DocMode::Versioned(cur)) = puts.get(i).map(|x| x.mode)
                            && v > cur
                            && let Some(slot) = puts.get_mut(i)
                        {
                            *slot = p;
                        }
                    }
                    None => {
                        versioned.insert(k, puts.len());
                        puts.push(p);
                    }
                }
            } else {
                puts.push(p);
            }
        }
        let results: Vec<Result<DocOutcome, StoreError>> = futures::stream::iter(puts)
            .map(|p| async move {
                self.docs
                    .put(p.kind, &p.entity, &p.key, p.mode, p.record)
                    .await
            })
            .buffer_unordered(self.cfg.concurrency.max(1))
            .collect()
            .await;
        let mut failure = None;
        for r in results {
            match r {
                Ok(DocOutcome::Written) => {
                    self.stats.docs_written.fetch_add(1, Ordering::Relaxed);
                }
                Ok(DocOutcome::Unchanged) => {
                    self.stats.docs_unchanged.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => failure = Some(e),
            }
        }
        // Any failure fails the batch, permanent ones included (a namespace full, for
        // instance): the committer retries until an operator fixes the cause, the sink's
        // failure metric shows it, and no record is dropped.
        match failure {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    async fn project(&self, d: &Derived) -> Result<(), StoreError> {
        for (n, p) in projections(d).into_iter().enumerate() {
            let table = p.table();
            let res = match &p {
                Projection::Alert(s) => self.alert(s).await,
                Projection::Indicator(s) => self.indicator(s).await,
                Projection::TokenTrip(s) => self.trip(s).await,
                Projection::Actor(s) => self.actor(s).await.map(|(_, o)| o),
                Projection::Campaign(s) => self.campaign(s).await,
                Projection::ActorLink(s) => self.link(s).await,
                Projection::Object(s) => self.object(s).await,
            };
            match res {
                Ok(RowOutcome::Written) => {
                    self.stats.rows_written.fetch_add(1, Ordering::Relaxed);
                }
                Ok(RowOutcome::Unchanged) => {
                    self.stats.rows_unchanged.fetch_add(1, Ordering::Relaxed);
                }
                Ok(RowOutcome::Skipped) => {
                    self.stats.rows_skipped.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) if e.is_retryable() => return Err(e),
                Err(e) => {
                    self.stats.rows_refused.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(table, record = %d.record.kind(), error = %e, "typed row refused; the record is kept as a document");
                    let entity = format!("{}#{n}", d.key);
                    self.docs
                        .put(
                            DocKind::ProjectionFailure,
                            &entity,
                            &d.key,
                            DocMode::Once,
                            json!({
                                "table": table,
                                "record_kind": d.record.kind(),
                                "record_key": d.key,
                                "error": super::mapping::bounded(&e.to_string(), 1024),
                            }),
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }

    fn actor_name(&self) -> &str {
        &self.cfg.actor
    }

    async fn alert(&self, s: &AlertSpec) -> Result<RowOutcome, StoreError> {
        let first_seen = micros(s.first_seen);
        let last_seen = micros(s.last_seen);
        let Some(id) =
            derived_id::<core::Alert>(first_seen.unix_millis(), &format!("alert:{}", s.alert_id))
        else {
            return Ok(RowOutcome::Skipped);
        };
        let actor_id = match &s.actor {
            Some(a) => self.actor_of(a).await?,
            None => None,
        };
        for _ in 0..ROW_ATTEMPTS {
            match self.state.get::<Alert>(id).await? {
                None => {
                    let row = Alert {
                        id,
                        rule: s.rule.clone(),
                        severity: s.severity,
                        status: if s.closed {
                            AlertStatus::Resolved
                        } else {
                            AlertStatus::Open
                        },
                        title: s.title.clone(),
                        summary: s.summary.clone(),
                        source_ip: s.source_ip,
                        session_id: s.session_id.clone(),
                        actor_id,
                        case_id: None,
                        first_seen,
                        last_seen,
                        occurrences: s.occurrences,
                        assignee: None,
                    };
                    match self.state.create(self.actor_name(), &row).await {
                        Ok(_) => return Ok(RowOutcome::Written),
                        // Written meanwhile: merge on the next turn. Anything else (a reference
                        // gone) is a refusal.
                        Err(StoreError::Constraint(m)) => {
                            if self.state.get::<Alert>(id).await?.is_none() {
                                return Err(StoreError::Constraint(m));
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Some(cur) => {
                    let c = &cur.record;
                    let newer = last_seen > c.last_seen || s.occurrences > c.occurrences;
                    let mut n = c.clone();
                    n.first_seen = n.first_seen.min(first_seen);
                    n.last_seen = n.last_seen.max(last_seen);
                    n.occurrences = n.occurrences.max(s.occurrences);
                    if newer {
                        n.title = s.title.clone();
                        n.summary = s.summary.clone().or(n.summary);
                        n.severity = s.severity;
                    }
                    if s.closed && matches!(n.status, AlertStatus::Open | AlertStatus::Acknowledged)
                    {
                        n.status = AlertStatus::Resolved;
                    }
                    n.source_ip = n.source_ip.or(s.source_ip);
                    if n.session_id.is_none() {
                        n.session_id = s.session_id.clone();
                    }
                    n.actor_id = n.actor_id.or(actor_id);
                    if &n == c {
                        return Ok(RowOutcome::Unchanged);
                    }
                    match self
                        .state
                        .update(self.actor_name(), &n, cur.meta.revision)
                        .await
                    {
                        Ok(_) => return Ok(RowOutcome::Written),
                        Err(StoreError::Conflict { .. }) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Err(contention("alerts"))
    }

    async fn observed_feed(&self) -> Result<Id<model::Feed>, StoreError> {
        if let Some(id) = self.caches.lock().observed_feed {
            return Ok(id);
        }
        let name = self.cfg.observed_feed.clone();
        for _ in 0..ROW_ATTEMPTS {
            let found = self
                .state
                .list::<Feed>(
                    &ListQuery::new(1).when(Cond::Eq("name".into(), SqlValue::Text(name.clone()))),
                )
                .await?;
            if let Some(f) = found.items.into_iter().next() {
                self.caches.lock().observed_feed = Some(f.record.id);
                return Ok(f.record.id);
            }
            let Some(id) =
                derived_id::<model::Feed>(self.state.now().unix_millis(), &format!("feed:{name}"))
            else {
                return Err(StoreError::invalid("feed identifier"));
            };
            let row = Feed {
                id,
                name: name.clone(),
                format: "internal".into(),
                audience: "internal".into(),
                tlp: Tlp::Red,
                enabled: false,
            };
            match self.state.create(self.actor_name(), &row).await {
                Ok(_) => {
                    self.caches.lock().observed_feed = Some(id);
                    return Ok(id);
                }
                Err(StoreError::Constraint(_)) => {
                    // Created meanwhile, or soft-deleted by an analyst (then refused below).
                    let any = self
                        .state
                        .list::<Feed>(&ListQuery {
                            include_deleted: true,
                            ..ListQuery::new(1)
                                .when(Cond::Eq("name".into(), SqlValue::Text(name.clone())))
                        })
                        .await?;
                    if any.items.iter().any(|f| f.meta.deleted_at.is_some()) {
                        return Err(StoreError::Rejected(format!(
                            "feed {name} was deleted; observed indicators are kept as documents"
                        )));
                    }
                    if any.items.is_empty() {
                        return Err(StoreError::Rejected(format!("feed {name} refused")));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(contention("feeds"))
    }

    async fn indicator(&self, s: &IndicatorSpec) -> Result<RowOutcome, StoreError> {
        let feed = match &s.feed {
            FeedRef::Observed => self.observed_feed().await?,
            FeedRef::Id(f) => {
                if self.state.get::<Feed>(*f).await?.is_none() {
                    return Ok(RowOutcome::Skipped);
                }
                *f
            }
        };
        let expires_at = s.expires_at.map(micros);
        let query = ListQuery::new(1)
            .when(Cond::Eq("feed_id".into(), SqlValue::Uuid(feed.uuid())))
            .when(Cond::Eq(
                "indicator_type".into(),
                SqlValue::Text(s.indicator_type.clone()),
            ))
            .when(Cond::Eq("value".into(), SqlValue::Text(s.value.clone())));
        for _ in 0..ROW_ATTEMPTS {
            let found = self.state.list::<Indicator>(&query).await?;
            match found.items.into_iter().next() {
                None => {
                    let now = micros(self.state.now());
                    let Some(id) = derived_id::<model::Indicator>(
                        now.unix_millis(),
                        &format!("indicator:{feed}:{}:{}", s.indicator_type, s.value),
                    ) else {
                        return Ok(RowOutcome::Skipped);
                    };
                    let row = Indicator {
                        id,
                        feed_id: feed,
                        indicator_type: s.indicator_type.clone(),
                        value: s.value.clone(),
                        confidence: s.confidence,
                        first_published: now,
                        expires_at,
                        withdrawn_at: None,
                    };
                    match self.state.create(self.actor_name(), &row).await {
                        Ok(_) => return Ok(RowOutcome::Written),
                        Err(StoreError::Constraint(m)) => {
                            if self.state.list::<Indicator>(&query).await?.items.is_empty() {
                                return Err(StoreError::Constraint(m));
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Some(cur) => {
                    let mut n = cur.record.clone();
                    n.confidence = match (n.confidence, s.confidence) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                    n.expires_at = match (n.expires_at, expires_at) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                    if n == cur.record {
                        return Ok(RowOutcome::Unchanged);
                    }
                    match self
                        .state
                        .update(self.actor_name(), &n, cur.meta.revision)
                        .await
                    {
                        Ok(_) => return Ok(RowOutcome::Written),
                        Err(StoreError::Conflict { .. }) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Err(contention("published_indicators"))
    }

    async fn trip(&self, s: &TripSpec) -> Result<RowOutcome, StoreError> {
        let Some(token) = self.state.get::<Honeytoken>(s.token).await? else {
            // Not a honeytoken of this state store (another deployment, or retired and
            // purged): the trip is kept as a document only.
            return Ok(RowOutcome::Skipped);
        };
        let tripped_at = micros(s.tripped_at);
        let Some(id) =
            derived_id::<model::TokenTrip>(tripped_at.unix_millis(), &format!("trip:{}", s.key))
        else {
            return Ok(RowOutcome::Skipped);
        };
        let mut outcome = RowOutcome::Unchanged;
        if self.state.get::<TokenTrip>(id).await?.is_none() {
            let row = TokenTrip {
                id,
                token_id: s.token,
                tripped_at,
                source_ip: s.source_ip,
                event_key: s.event_key.clone(),
                detail: s.detail.clone(),
            };
            match self.state.create(self.actor_name(), &row).await {
                Ok(_) => outcome = RowOutcome::Written,
                Err(StoreError::Constraint(m)) => {
                    if self.state.get::<TokenTrip>(id).await?.is_none() {
                        return Err(StoreError::Constraint(m));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // Planted → tripped (retired tokens stay retired).
        let mut token = token;
        for _ in 0..ROW_ATTEMPTS {
            if token.record.state != TokenState::Planted {
                return Ok(outcome);
            }
            let mut n = token.record.clone();
            n.state = TokenState::Tripped;
            match self
                .state
                .update(self.actor_name(), &n, token.meta.revision)
                .await
            {
                Ok(_) => return Ok(RowOutcome::Written),
                Err(StoreError::Conflict { .. }) => {
                    match self.state.get::<Honeytoken>(s.token).await? {
                        Some(t) => token = t,
                        None => return Ok(outcome),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(contention("honeytokens"))
    }

    /// Creates or touches the actor row of a cluster actor; returns its identifier.
    async fn actor(
        &self,
        s: &ActorSpec,
    ) -> Result<(Option<Id<core::Actor>>, RowOutcome), StoreError> {
        let at = micros(s.at);
        let id = match self.actor_of(&s.cluster).await? {
            Some(id) => id,
            None => {
                let Some(new) = derived_id::<core::Actor>(
                    at.unix_millis(),
                    &format!("cluster-actor:{}", s.cluster),
                ) else {
                    return Ok((None, RowOutcome::Skipped));
                };
                let row = Actor {
                    id: new,
                    label: s.cluster.clone(),
                    summary: None,
                    confidence: self.cfg.actor_confidence,
                    first_seen: at,
                    last_seen: at,
                    tags: merge_tags(&["source:rsh-cluster".to_owned()], &s.tags),
                };
                match self.state.create(self.actor_name(), &row).await {
                    Ok(_) | Err(StoreError::Constraint(_)) => {}
                    Err(e) => return Err(e),
                }
                let entity = format!("cluster-actor:{}", s.cluster);
                self.docs
                    .put(
                        DocKind::ClusterActor,
                        &entity,
                        &entity,
                        DocMode::Once,
                        json!({ "cluster": s.cluster, "actor_id": new.to_string() }),
                    )
                    .await?;
                // The document decides (first write wins).
                match self.actor_of(&s.cluster).await? {
                    Some(id) => id,
                    None => return Err(contention("cluster_actor")),
                }
            }
        };
        for _ in 0..ROW_ATTEMPTS {
            let Some(cur) = self.state.get::<Actor>(id).await? else {
                // Deleted by an analyst: leave it deleted.
                return Ok((Some(id), RowOutcome::Skipped));
            };
            let mut n = cur.record.clone();
            n.first_seen = n.first_seen.min(at);
            n.last_seen = n.last_seen.max(at);
            n.tags = merge_tags(&n.tags, &s.tags);
            if n == cur.record {
                return Ok((Some(id), RowOutcome::Unchanged));
            }
            match self
                .state
                .update(self.actor_name(), &n, cur.meta.revision)
                .await
            {
                Ok(_) => return Ok((Some(id), RowOutcome::Written)),
                Err(StoreError::Conflict { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(contention("actors"))
    }

    async fn campaign(&self, s: &CampaignSpec) -> Result<RowOutcome, StoreError> {
        let first_seen = micros(s.first_seen);
        let last_seen = micros(s.last_seen);
        let by_name = |deleted: bool| ListQuery {
            include_deleted: deleted,
            ..ListQuery::new(1).when(Cond::Eq("name".into(), SqlValue::Text(s.name.clone())))
        };
        for _ in 0..ROW_ATTEMPTS {
            let found = self.state.list::<Campaign>(&by_name(false)).await?;
            match found.items.into_iter().next() {
                None => {
                    let Some(id) = derived_id::<core::Campaign>(
                        first_seen.unix_millis(),
                        &format!("campaign:{}", s.name),
                    ) else {
                        return Ok(RowOutcome::Skipped);
                    };
                    let row = Campaign {
                        id,
                        name: s.name.clone(),
                        status: s.status.unwrap_or(CampaignStatus::Active),
                        summary: None,
                        first_seen,
                        last_seen,
                        tags: merge_tags(&["source:rsh-cluster".to_owned()], &s.tags),
                    };
                    match self.state.create(self.actor_name(), &row).await {
                        Ok(_) => return Ok(RowOutcome::Written),
                        Err(StoreError::Constraint(_)) => {
                            let any = self.state.list::<Campaign>(&by_name(true)).await?;
                            if any.items.iter().any(|c| c.meta.deleted_at.is_some()) {
                                return Ok(RowOutcome::Skipped);
                            }
                            if any.items.is_empty() {
                                return Err(StoreError::Rejected(format!(
                                    "campaign {} refused",
                                    s.name
                                )));
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Some(cur) => {
                    let mut n = cur.record.clone();
                    let newer = last_seen >= n.last_seen;
                    n.first_seen = n.first_seen.min(first_seen);
                    n.last_seen = n.last_seen.max(last_seen);
                    n.tags = merge_tags(&n.tags, &s.tags);
                    // An analyst's `closed` stands; otherwise the latest change decides.
                    if let Some(st) = s.status
                        && newer
                        && n.status != CampaignStatus::Closed
                    {
                        n.status = st;
                    }
                    if n == cur.record {
                        return Ok(RowOutcome::Unchanged);
                    }
                    match self
                        .state
                        .update(self.actor_name(), &n, cur.meta.revision)
                        .await
                    {
                        Ok(_) => return Ok(RowOutcome::Written),
                        Err(StoreError::Conflict { .. }) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Err(contention("campaigns"))
    }

    async fn link(&self, s: &LinkSpec) -> Result<RowOutcome, StoreError> {
        let (actor, _) = self
            .actor(&ActorSpec {
                cluster: s.actor.clone(),
                at: s.at,
                tags: Vec::new(),
            })
            .await?;
        let Some(actor) = actor else {
            return Ok(RowOutcome::Skipped);
        };
        let at = micros(s.at);
        let Some(id) = derived_id::<model::ActorLink>(
            at.unix_millis(),
            &format!("link:{actor}:{}:{}:{}", s.target_kind, s.target, s.relation),
        ) else {
            return Ok(RowOutcome::Skipped);
        };
        let query = ListQuery::new(1)
            .when(Cond::Eq("actor_id".into(), SqlValue::Uuid(actor.uuid())))
            .when(Cond::Eq(
                "target_kind".into(),
                SqlValue::Text(s.target_kind.to_owned()),
            ))
            .when(Cond::Eq("target".into(), SqlValue::Text(s.target.clone())))
            .when(Cond::Eq(
                "relation".into(),
                SqlValue::Text(s.relation.clone()),
            ));
        if !self.state.list::<ActorLink>(&query).await?.items.is_empty() {
            return Ok(RowOutcome::Unchanged);
        }
        let row = ActorLink {
            id,
            actor_id: actor,
            target_kind: s.target_kind.to_owned(),
            target: s.target.clone(),
            relation: s.relation.clone(),
            confidence: s.confidence,
            evidence: json!({ "records": [s.evidence], "first_seen": at }),
        };
        match self.state.create(self.actor_name(), &row).await {
            Ok(_) => Ok(RowOutcome::Written),
            Err(StoreError::Constraint(m)) => {
                if self.state.list::<ActorLink>(&query).await?.items.is_empty() {
                    Err(StoreError::Constraint(m))
                } else {
                    Ok(RowOutcome::Unchanged)
                }
            }
            Err(e) => Err(e),
        }
    }

    async fn object(&self, s: &ObjectSpec) -> Result<RowOutcome, StoreError> {
        // Session files: a digest already recorded needs no lookup.
        let plain = s.severity.is_none() && !s.flagged && s.size.is_none();
        if plain && self.caches.lock().objects.contains(&s.sha256) {
            return Ok(RowOutcome::Unchanged);
        }
        let by_digest = |deleted: bool| ListQuery {
            include_deleted: deleted,
            ..ListQuery::new(1)
                .when(Cond::Eq(
                    "kind".into(),
                    SqlValue::Text(ObjectKind::Artifact.as_str().to_owned()),
                ))
                .when(Cond::Eq("sha256".into(), SqlValue::Text(s.sha256.clone())))
        };
        for _ in 0..ROW_ATTEMPTS {
            let found = self.state.list::<ObjectRecord>(&by_digest(false)).await?;
            let res = match found.items.into_iter().next() {
                None => {
                    let now = self.state.now();
                    let Some(id) = derived_id::<model::ObjectRecord>(
                        now.unix_millis(),
                        &format!("object:artifact:{}", s.sha256),
                    ) else {
                        return Ok(RowOutcome::Skipped);
                    };
                    let row = ObjectRecord {
                        id,
                        kind: ObjectKind::Artifact,
                        sha256: s.sha256.clone(),
                        size: s.size.unwrap_or(0),
                        session_id: s.session_id.clone(),
                        severity: s.severity,
                        flagged: s.flagged,
                        legal_hold: false,
                        source_ip: s.source_ip,
                    };
                    match self.state.create(self.actor_name(), &row).await {
                        Ok(_) => Ok(RowOutcome::Written),
                        Err(StoreError::Constraint(_)) => {
                            let any = self.state.list::<ObjectRecord>(&by_digest(true)).await?;
                            if any.items.iter().any(|o| o.meta.deleted_at.is_some()) {
                                Ok(RowOutcome::Skipped)
                            } else if any.items.is_empty() {
                                Err(StoreError::Rejected(format!("object {} refused", s.sha256)))
                            } else {
                                continue;
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
                Some(cur) => {
                    let mut n = cur.record.clone();
                    if let Some(size) = s.size {
                        n.size = n.size.max(size);
                    }
                    n.severity = n.severity.max(s.severity);
                    n.flagged |= s.flagged;
                    if n.session_id.is_none() {
                        n.session_id = s.session_id.clone();
                    }
                    n.source_ip = n.source_ip.or(s.source_ip);
                    if n == cur.record {
                        Ok(RowOutcome::Unchanged)
                    } else {
                        match self
                            .state
                            .update(self.actor_name(), &n, cur.meta.revision)
                            .await
                        {
                            Ok(_) => Ok(RowOutcome::Written),
                            Err(StoreError::Conflict { .. }) => continue,
                            Err(e) => Err(e),
                        }
                    }
                }
            };
            if res.is_ok() {
                let mut c = self.caches.lock();
                if c.objects.len() >= CACHE_ENTRIES {
                    c.objects.clear();
                }
                c.objects.insert(s.sha256.clone());
            }
            return res;
        }
        Err(contention("objects"))
    }
}

fn contention(table: &str) -> StoreError {
    StoreError::Unavailable(format!("{table}: row kept changing"))
}

/// `a` then the entries of `b` not in `a`, at most [`MAX_TAGS`].
fn merge_tags(a: &[String], b: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(a.len().min(MAX_TAGS));
    for t in a.iter().chain(b) {
        if out.len() >= MAX_TAGS {
            break;
        }
        if !out.contains(t) {
            out.push(t.clone());
        }
    }
    out
}

fn sink_error(e: StoreError) -> SinkError {
    SinkError(format!("state store: {e}"))
}

#[async_trait]
impl DerivedStore for StoreDerivedSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> SinkPolicy {
        self.policy
    }

    async fn write(&self, batch: &[Derived]) -> Result<(), SinkError> {
        self.write_docs(batch).await.map_err(sink_error)?;
        if self.cfg.projections {
            for d in batch {
                self.project(d).await.map_err(sink_error)?;
            }
        }
        Ok(())
    }
}

/// Reads back what [`StoreDerivedSink`] wrote (back office, tests).
#[derive(Clone)]
pub struct DerivedReader {
    docs: DocStore,
    state: Arc<dyn StateStore>,
}

impl std::fmt::Debug for DerivedReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedReader").finish_non_exhaustive()
    }
}

impl DerivedReader {
    /// Over the same stores as the sink.
    pub fn new(docs: DocStore, state: Arc<dyn StateStore>) -> Self {
        Self { docs, state }
    }

    /// The latest summary of a session.
    pub async fn session(
        &self,
        session_id: &str,
    ) -> Result<Option<crate::records::SessionRecord>, StoreError> {
        let d = self
            .docs
            .get(DocKind::Session, &format!("session:{session_id}"))
            .await?;
        Ok(d.and_then(|d| d.record).and_then(|r| {
            match serde_json::from_value::<crate::records::DerivedRecord>(r) {
                Ok(crate::records::DerivedRecord::Session(s)) => Some(*s),
                _ => None,
            }
        }))
    }

    /// Up to `max` records of a document kind, decoded.
    pub async fn records(
        &self,
        kind: DocKind,
        max: usize,
    ) -> Result<Vec<(String, crate::records::DerivedRecord)>, StoreError> {
        Ok(self
            .docs
            .list(kind, max)
            .await?
            .into_iter()
            .filter_map(|d| {
                let key = d.key;
                d.record
                    .and_then(|r| serde_json::from_value(r).ok())
                    .map(|r| (key, r))
            })
            .collect())
    }

    /// Every live row of a typed entity (at most `max`).
    pub async fn rows<E: Entity>(&self, max: usize) -> Result<Vec<Versioned<E>>, StoreError> {
        self.state.list_all::<E>(Vec::new(), max).await
    }

    /// The document store.
    pub fn docs(&self) -> &DocStore {
        &self.docs
    }

    /// The state store.
    pub fn state(&self) -> &Arc<dyn StateStore> {
        &self.state
    }
}
