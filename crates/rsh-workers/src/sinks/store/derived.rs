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
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use async_trait::async_trait;
use futures::StreamExt;
use parking_lot::Mutex;
use rsh_core::ids::{Id, kind as core};
use rsh_core::{ExposureClass, Severity, Timestamp};
use rsh_store::state::misses::{
    MISS_COLLECTION, MISS_TALLY_COLLECTION, MissLimits, MissSighting, purge_miss_marks,
    record_misses,
};
use rsh_store::state::model::{
    Actor, ActorLink, Alert, AlertStatus, Campaign, CampaignStatus, Feed, Honeytoken, Indicator,
    ObjectKind, ObjectRecord, Setting, Tlp, TokenState, TokenTrip, kind as model,
};
use rsh_store::state::{
    AlertDetails, ApiRecord, ChangeSet, Cond, Entity, FindingRow, ListQuery, Op, SessionRow,
    SourceLinkRow, SqlValue, StateStore, StateStoreExt, Versioned, VisitRow, api_record_id,
    api_records,
};
use rsh_store::{RetentionPolicy, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::docs::{DocKind, DocMode, DocOutcome, DocStore};
use super::ids::{derived_id, micros};
use super::mapping::{
    ActorSpec, AlertSpec, CLUSTER_REVISION_TAG, CampaignSpec, CampaignStateSpec, DocPut, FeedRef,
    IndicatorSpec, LinkSpec, MAX_IDENT, MAX_TAGS, MERGED_INTO_TAG, ObjectSpec, Projection,
    RETIRED_TAG, TripSpec, alias_note, bounded, doc_of, projections,
};
use crate::alias::{self, AliasKind, AliasNote};
use crate::records::{Derived, DerivedRecord, PlacementInfo};
use crate::sinks::{DerivedStore, SinkError, SinkPolicy};

/// Key prefix of the rows where the API lists a token's placements, `placement-of/<token
/// uuid>` in `settings` (`rsh-api`, `backend/projections.rs`).
const PLACEMENT_INDEX: &str = "placement-of/";

/// The placements of a token, as the API indexes them (no token value).
#[derive(Debug, Serialize, Deserialize)]
struct Placed {
    placements: Vec<PlacedOn>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PlacedOn {
    placement_id: String,
    decoy_id: Option<String>,
    location: String,
    method: String,
    session_id: Option<String>,
}

/// Writes into a trip's detail where its token was planted: every placement under `placed`,
/// and `planted` (decoy, location) only when there is exactly one, so that the trip never
/// guesses which copy of the value was used.
fn name_placement(detail: &mut Value, token: &str, placed: &Placed) {
    let Value::Object(map) = detail else {
        return;
    };
    map.insert("placed".into(), json!(placed));
    if map.get("planted").is_some_and(|p| !p.is_null()) || placed.truncated {
        return;
    }
    if let [one] = placed.placements.as_slice() {
        map.insert(
            "planted".into(),
            json!(PlacementInfo {
                honeytoken_id: Some(token.to_owned()),
                decoy_id: one.decoy_id.clone(),
                session_id: one.session_id.clone(),
                planted_in: Some(one.location.clone()),
                campaign: None,
            }),
        );
    }
}

/// Read-merge-write attempts on a row before reporting contention (retryable).
const ROW_ATTEMPTS: usize = 8;
/// `CloseReason::Superseded` as a row holds it.
const SUPERSEDED: &str = "superseded";
/// Most links of one campaign looked through when its membership is replaced.
const MAX_CAMPAIGN_LINKS: usize = 16_384;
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
    /// Miss records, counted from the farm's missed requests.
    pub misses: MissSettings,
}

/// Seconds between two removals of old miss marks, and how many rows one pass looks for.
const PURGE_EVERY_SECS: i64 = 600;
const PURGE_MOST: usize = 100_000;
/// Miss records removed in one transaction.
const PURGE_RECORDS_AT_ONCE: usize = 50;
/// Most products whose left-out sightings are told apart; beyond, they count as `other`.
const MAX_PRODUCTS: usize = 256;

/// Removes what is old in passes of at most `most` rows, until a pass finds less: the removal
/// keeps up with the marks written, whatever their rate. It ends, since what is old does not
/// grow while it runs.
async fn purge_backlog(
    state: &dyn StateStore,
    limits: &MissLimits,
    most: usize,
) -> Result<u64, StoreError> {
    let mut removed = 0_u64;
    loop {
        let n = purge_miss_marks(state, limits, most).await?;
        removed = removed.saturating_add(n);
        if n == 0 || n < u64::try_from(most).unwrap_or(u64::MAX) {
            return Ok(removed);
        }
    }
}

/// Removes the miss records not seen since `cutoff`, with their counters; answers how many.
/// A record that changes while it is being removed (seen again, or decided on) stays for the
/// next pass. `max` bounds the records looked at.
async fn purge_miss_records(
    state: &dyn StateStore,
    max: usize,
    cutoff: Timestamp,
) -> Result<u64, StoreError> {
    let mut tallies: HashMap<String, ApiRecord> = api_records(state, MISS_TALLY_COLLECTION, max)
        .await?
        .into_iter()
        .map(|t| (t.key.clone(), t))
        .collect();
    let seen = |r: &ApiRecord| -> Option<Timestamp> {
        serde_json::from_value(r.value.get("last_seen")?.clone()).ok()
    };
    // (collection, key, revision) of the rows of one miss.
    let mut old: Vec<Vec<(&str, String, u64)>> = Vec::new();
    for r in api_records(state, MISS_COLLECTION, max).await? {
        let tally = tallies.remove(&r.key);
        let last = tally
            .as_ref()
            .and_then(seen)
            .or_else(|| seen(&r))
            .unwrap_or(r.updated_at);
        if last < cutoff {
            let mut rows = vec![(MISS_COLLECTION, r.key, r.revision)];
            rows.extend(tally.map(|t| (MISS_TALLY_COLLECTION, t.key, t.revision)));
            old.push(rows);
        }
    }
    // Counters whose record is gone.
    old.extend(tallies.into_values().filter_map(|t| {
        (seen(&t).unwrap_or(t.updated_at) < cutoff)
            .then(|| vec![(MISS_TALLY_COLLECTION, t.key, t.revision)])
    }));
    let changes = |misses: &[Vec<(&str, String, u64)>]| {
        let mut set = ChangeSet::new("system:rsh-workers");
        for (collection, key, revision) in misses.iter().flatten() {
            set = set.op(Op::Delete {
                table: Setting::TABLE,
                id: api_record_id(collection, key),
                expected_revision: i64::try_from(*revision).unwrap_or(i64::MAX),
            });
        }
        set
    };
    let raced =
        |e: &StoreError| matches!(e, StoreError::Conflict { .. } | StoreError::NotFound { .. });
    let mut removed = 0_u64;
    let at_once = (state.limits().max_ops / 2).clamp(1, PURGE_RECORDS_AT_ONCE);
    for chunk in old.chunks(at_once) {
        match state.apply(&changes(chunk)).await {
            Ok(_) => removed = removed.saturating_add(u64::try_from(chunk.len()).unwrap_or(0)),
            // One of them changed: the others one by one.
            Err(e) if raced(&e) => {
                for one in chunk {
                    match state.apply(&changes(std::slice::from_ref(one))).await {
                        Ok(_) => removed = removed.saturating_add(1),
                        Err(e) if raced(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(removed)
}

/// The miss records (`rsh_store::state::misses`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MissSettings {
    /// Whether missed requests are counted into records (needs `projections`).
    pub enabled: bool,
    /// Bounds on the records.
    pub limits: MissLimits,
    /// Days a record is kept after it was last seen, closed ones included; 0 keeps them. The
    /// default is the events' retention.
    pub record_retention_days: u32,
}

impl Default for MissSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            limits: MissLimits::default(),
            record_retention_days: RetentionPolicy::default().events_total_days,
        }
    }
}

impl Default for DerivedMappingConfig {
    fn default() -> Self {
        Self {
            actor: "system:rsh-workers".into(),
            observed_feed: "rsh-workers-observed".into(),
            actor_confidence: 0.5,
            projections: true,
            concurrency: 16,
            misses: MissSettings::default(),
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
        if self.misses.record_retention_days > 3650 {
            return Err("misses.record_retention_days: 0 to 3650".into());
        }
        self.misses.limits.validate()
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
    /// Missed requests counted on a miss record.
    pub misses_counted: AtomicU64,
    /// Miss records created.
    pub misses_created: AtomicU64,
    /// Missed requests counted before (redelivery).
    pub misses_duplicate: AtomicU64,
    /// New shapes counted only on an overflow record: too many open misses of the profile.
    pub misses_left_out_profile: AtomicU64,
    /// The same: too many new misses of the source within an hour.
    pub misses_left_out_source: AtomicU64,
    /// The same: too many miss records.
    pub misses_left_out_records: AtomicU64,
    /// Missed requests the state store refused to count (kept as events only).
    pub misses_failed: AtomicU64,
    /// Miss records removed because they were not seen within the retention.
    pub misses_purged: AtomicU64,
    /// Left-out sightings by product (profile name), in the order of [`LEFT_OUT_LIMITS`].
    misses_left_out_products: Mutex<BTreeMap<String, [u64; 3]>>,
}

/// The limits that leave a new shape out, in the order of the counts of
/// [`DerivedSinkStats::left_out_by_product`].
pub const LEFT_OUT_LIMITS: [&str; 3] = ["profile", "source", "records"];

impl DerivedSinkStats {
    /// Sightings of new shapes counted only on an overflow record, by product: one count for
    /// each of [`LEFT_OUT_LIMITS`]. Products beyond the first 256 are under `other`.
    pub fn left_out_by_product(&self) -> Vec<(String, [u64; 3])> {
        self.misses_left_out_products
            .lock()
            .iter()
            .map(|(p, n)| (p.clone(), *n))
            .collect()
    }

    fn add_left_out(&self, product: &str, counts: [u64; 3]) {
        if counts == [0; 3] {
            return;
        }
        let mut all = self.misses_left_out_products.lock();
        let product = if all.len() < MAX_PRODUCTS || all.contains_key(product) {
            product
        } else {
            "other"
        };
        let held = all.entry(product.to_owned()).or_default();
        for (h, n) in held.iter_mut().zip(counts) {
            *h = h.saturating_add(n);
        }
    }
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
    /// When old miss marks were last removed (store seconds), and whether that is running.
    purged_at: AtomicI64,
    purging: Arc<AtomicBool>,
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
            purged_at: AtomicI64::new(i64::MIN),
            purging: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Counts the batch's missed requests. A store that does not answer is retried with the
    /// batch; one that refuses them is said so and does not stop the pipeline.
    async fn count_misses(&self, batch: &[Derived]) -> Result<(), StoreError> {
        if !self.cfg.misses.enabled {
            return Ok(());
        }
        let sightings: Vec<MissSighting> = batch
            .iter()
            .filter_map(|d| match &d.record {
                DerivedRecord::Miss(m) => Some((**m).clone()),
                _ => None,
            })
            .collect();
        if sightings.is_empty() {
            return Ok(());
        }
        // One product at a time, so that what is left out is known by product.
        let mut products: BTreeMap<String, Vec<MissSighting>> = BTreeMap::new();
        for s in sightings {
            products
                .entry(s.profile.name().to_owned())
                .or_default()
                .push(s);
        }
        for (product, sightings) in products {
            let limits = &self.cfg.misses.limits;
            match record_misses(self.state.as_ref(), &sightings, limits).await {
                Ok(r) => {
                    let s = &self.stats;
                    for (counter, n) in [
                        (&s.misses_counted, r.counted),
                        (&s.misses_created, r.created),
                        (&s.misses_duplicate, r.duplicates),
                        (&s.misses_left_out_profile, r.left_out_profile),
                        (&s.misses_left_out_source, r.left_out_source),
                        (&s.misses_left_out_records, r.left_out_records),
                    ] {
                        counter.fetch_add(n, Ordering::Relaxed);
                    }
                    s.add_left_out(
                        &product,
                        [r.left_out_profile, r.left_out_source, r.left_out_records],
                    );
                }
                Err(e) if e.is_retryable() => return Err(e),
                Err(e) => {
                    let n = u64::try_from(sightings.len()).unwrap_or(u64::MAX);
                    self.stats.misses_failed.fetch_add(n, Ordering::Relaxed);
                    tracing::error!(error = %e, requests = n, "missed requests not counted");
                }
            }
        }
        Ok(())
    }

    /// Removes old miss marks and records beside the pipeline, now and then.
    fn purge_when_due(&self) {
        if !self.cfg.misses.enabled {
            return;
        }
        let now = self.state.now().unix_millis() / 1_000;
        if now.saturating_sub(self.purged_at.load(Ordering::Relaxed)) < PURGE_EVERY_SECS
            || self.purging.swap(true, Ordering::AcqRel)
        {
            return;
        }
        self.purged_at.store(now, Ordering::Relaxed);
        let (state, limits, running) = (
            self.state.clone(),
            self.cfg.misses.limits,
            self.purging.clone(),
        );
        let days = i64::from(self.cfg.misses.record_retention_days);
        let cutoff = (days > 0)
            .then(|| {
                let now = self.state.now().unix_millis();
                Timestamp::from_unix_millis(now.saturating_sub(days.saturating_mul(86_400_000)))
            })
            .flatten();
        let stats = self.stats.clone();
        tokio::spawn(async move {
            if let Err(e) = purge_backlog(state.as_ref(), &limits, PURGE_MOST).await {
                tracing::warn!(error = %e, "old miss marks not removed: tried again later");
            }
            if let Some(cutoff) = cutoff {
                let max = usize::try_from(limits.max_records)
                    .unwrap_or(usize::MAX)
                    .saturating_add(1_000);
                match purge_miss_records(state.as_ref(), max, cutoff).await {
                    Ok(n) => {
                        stats.misses_purged.fetch_add(n, Ordering::Relaxed);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "old miss records not removed: tried again later");
                    }
                }
            }
            running.store(false, Ordering::Release);
        });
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
            if let DocMode::Versioned(v) | DocMode::Replace(v) = p.mode {
                let k = (p.kind, p.entity.clone());
                match versioned.get(&k) {
                    Some(&i) => {
                        if let Some(DocMode::Versioned(cur) | DocMode::Replace(cur)) =
                            puts.get(i).map(|x| x.mode)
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
        // Aliases before any row of the batch is written, so that they are followed.
        for note in batch.iter().filter_map(alias_note) {
            alias::store_alias(
                self.docs.inner().as_ref(),
                &note,
                self.docs.ttl(DocKind::Alias),
            )
            .await?;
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
            // An error here is the store's: the batch is tried again.
            let Some(p) = self.follow(p).await? else {
                self.stats.rows_skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let res = match &p {
                Projection::Alert(s) => self.alert(s).await,
                Projection::Indicator(s) => self.indicator(s).await,
                Projection::TokenTrip(s) => self.trip(s).await,
                Projection::Actor(s) => self.actor(s).await.map(|(_, o)| o),
                Projection::Campaign(s) => self.campaign(s).await,
                Projection::CampaignState(s) => self.campaign_state(s).await,
                Projection::CampaignAbsorbed(name) => {
                    let nobody = BTreeMap::new();
                    self.drop_campaign_links(name, &nobody, true)
                        .await
                        .map(|(removed, _)| {
                            if removed {
                                RowOutcome::Written
                            } else {
                                RowOutcome::Unchanged
                            }
                        })
                }
                Projection::ActorLink(s) => self.link(s).await,
                Projection::Alias(n) => self.alias_rows(n).await,
                Projection::Object(s) => self.object(s).await,
                Projection::Session(r) => self.session_row(r).await,
                Projection::Visit(r) => self.visit_row(r).await,
                Projection::Finding(r) => self.finding_row(r).await,
                Projection::SourceLink(l) => self.link_row(l).await,
                Projection::Credential(r) => self.once_row(r.as_ref()).await,
                Projection::Enrichment(r) => self.once_row(r.as_ref()).await,
                Projection::Quarantine(r) => self.once_row(r.as_ref()).await,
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

    /// The `alerts` row, then its `alert_details` row, then the severity of its sessions.
    async fn alert(&self, s: &AlertSpec) -> Result<RowOutcome, StoreError> {
        let first_seen = micros(s.first_seen);
        let Some(id) =
            derived_id::<core::Alert>(first_seen.unix_millis(), &format!("alert:{}", s.alert_id))
        else {
            return Ok(RowOutcome::Skipped);
        };
        // A record of a run that is not behind the latest one seen may replace the texts even
        // when it says no more (a replay in another order). Not only its first record: a
        // replay starts from the beginning, and that record says less than what is stored.
        let entity = format!("alert-revision:{id}");
        let rewrites = s.revision > 0
            && s.revision
                >= self
                    .docs
                    .get(DocKind::AlertRevision, &entity)
                    .await?
                    .and_then(|d| d.version)
                    .unwrap_or(0);
        let row = self.alert_row(s, rewrites).await?;
        let details = self.alert_details(id, s, rewrites).await?;
        if rewrites {
            self.docs
                .put(
                    DocKind::AlertRevision,
                    &entity,
                    &format!("{entity}:{}", s.revision),
                    DocMode::Versioned(s.revision),
                    json!({ "revision": s.revision }),
                )
                .await?;
        }
        self.session_severities(s).await?;
        Ok(match (row, details) {
            (RowOutcome::Unchanged, RowOutcome::Unchanged) => RowOutcome::Unchanged,
            (RowOutcome::Skipped, _) => RowOutcome::Skipped,
            _ => RowOutcome::Written,
        })
    }

    /// The `alert_details` row: the pipeline's fields merged in, the analysts' triage kept.
    async fn alert_details(
        &self,
        id: Id<core::Alert>,
        s: &AlertSpec,
        rewrites: bool,
    ) -> Result<RowOutcome, StoreError> {
        let first_seen = micros(s.first_seen);
        let last_seen = micros(s.last_seen);
        // Decoy and its exposure class (W3) from the first session's row, when written.
        let mut decoy: Option<(Option<String>, Option<ExposureClass>)> = None;
        for sid in s.sessions.iter().take(4) {
            if let Ok(sid) = sid.parse::<Id<core::Session>>()
                && let Some(r) = self.state.get::<SessionRow>(sid).await?
            {
                decoy = Some((r.record.decoy_id, r.record.exposure));
                break;
            }
        }
        let (decoy_id, decoy_exposure) = decoy.unwrap_or((None, None));
        let source_ip = s.source_ip.map(|n| n.addr());
        // The actor as the console knows it: the `actors` row the cluster maps to.
        let actor_id = match &s.actor {
            Some(a) => self.actor_of(a).await?.map(|i| i.to_string()),
            None => None,
        };
        for _ in 0..ROW_ATTEMPTS {
            match self.state.get::<AlertDetails>(id).await? {
                None => {
                    let row = AlertDetails {
                        id,
                        rule: s.rule.clone(),
                        title: s.title.clone(),
                        severity: s.severity,
                        status: if s.closed { "closed" } else { "open" }.into(),
                        raised_at: first_seen,
                        last_seen,
                        occurrences: s.occurrences,
                        sessions: s.sessions.clone(),
                        sessions_total: Some(s.sessions_total),
                        sessions_cut: Some(s.sessions_cut),
                        decoy_id: decoy_id.clone(),
                        decoys: decoy_id.iter().cloned().collect(),
                        source_ip,
                        sources: s.sources.clone(),
                        actor_id: actor_id.clone(),
                        actors: s.actors.clone(),
                        reasons: s.reasons.clone(),
                        dedup_key: s.dedup_key.clone(),
                        summary: s.summary.clone(),
                        decoy_exposure,
                        exposure_correlation: None,
                        assignee: None,
                        acknowledged_by: None,
                        acknowledged_at: None,
                        closed_by: s.closed.then(|| self.actor_name().to_owned()),
                        closed_at: s.closed.then_some(last_seen),
                        close_reason: None,
                        close_comment: None,
                        case_id: None,
                        suppressed_by: None,
                    };
                    match self.state.create(self.actor_name(), &row).await {
                        Ok(_) => return Ok(RowOutcome::Written),
                        Err(StoreError::Constraint(m)) => {
                            if self.state.get::<AlertDetails>(id).await?.is_none() {
                                return Err(StoreError::Constraint(m));
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Some(cur) => {
                    let c = &cur.record;
                    let newer = last_seen > c.last_seen
                        || s.occurrences > c.occurrences
                        || (rewrites && last_seen >= c.last_seen && s.occurrences >= c.occurrences);
                    let mut n = c.clone();
                    n.raised_at = n.raised_at.min(first_seen);
                    n.last_seen = n.last_seen.max(last_seen);
                    n.occurrences = n.occurrences.max(s.occurrences);
                    if newer {
                        n.title = s.title.clone();
                        n.summary = s.summary.clone().or(n.summary);
                        n.severity = s.severity;
                        if !s.reasons.is_empty() {
                            n.reasons = s.reasons.clone();
                        }
                    }
                    n.sessions = merge_list(&n.sessions, &s.sessions, super::mapping::MAX_LISTED);
                    // A session the list has no room for, here or before it got here, is
                    // never dropped without saying so.
                    let left_out = s.sessions.iter().any(|x| !n.sessions.contains(x));
                    // A row from before the cut was recorded, with a list long enough to have
                    // been cut, stays unknown: every reader takes that for cut.
                    let unrecorded = c.sessions_cut.is_none()
                        && c.sessions.len() >= rsh_store::jobs::UNRECORDED_CUT;
                    n.sessions_cut = if c.sessions_cut == Some(true) || s.sessions_cut || left_out {
                        Some(true)
                    } else if unrecorded {
                        None
                    } else {
                        Some(false)
                    };
                    let listed = i64::try_from(n.sessions.len()).unwrap_or(i64::MAX);
                    n.sessions_total = Some(
                        n.sessions_total
                            .unwrap_or(0)
                            .max(s.sessions_total)
                            .max(listed),
                    );
                    n.sources = merge_list(&n.sources, &s.sources, super::mapping::MAX_LISTED);
                    n.actors = merge_list(&n.actors, &s.actors, super::mapping::MAX_LISTED);
                    n.source_ip = n.source_ip.or(source_ip);
                    n.actor_id = n.actor_id.or_else(|| actor_id.clone());
                    n.dedup_key = n.dedup_key.or_else(|| s.dedup_key.clone());
                    if n.decoy_id.is_none() {
                        n.decoy_id = decoy_id.clone();
                        n.decoys = decoy_id.iter().cloned().collect();
                    }
                    n.decoy_exposure = n.decoy_exposure.or(decoy_exposure);
                    // The engine closing an alert closes it; nothing the pipeline sends reopens
                    // one an analyst closed, or undoes an acknowledgement or an assignment.
                    if s.closed && n.status != "closed" {
                        n.status = "closed".into();
                        n.closed_by = Some(self.actor_name().to_owned());
                        n.closed_at = Some(last_seen);
                    }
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
        Err(contention("alert_details"))
    }

    /// Raises the severity of an alert's sessions: the session rows already written, and a
    /// document the session row reads when it is written later.
    async fn session_severities(&self, s: &AlertSpec) -> Result<(), StoreError> {
        for sid in s.sessions.iter().take(MAX_SEVERITY_SESSIONS) {
            let Ok(id) = sid.parse::<Id<core::Session>>() else {
                continue;
            };
            self.docs
                .put(
                    DocKind::SessionSeverity,
                    &format!("session-severity:{id}"),
                    &format!("session-severity:{id}:{}", s.severity.as_str()),
                    DocMode::Versioned(severity_rank(s.severity)),
                    json!({ "severity": s.severity.as_str() }),
                )
                .await?;
            for _ in 0..ROW_ATTEMPTS {
                let Some(cur) = self.state.get::<SessionRow>(id).await? else {
                    break;
                };
                if max_severity(cur.record.severity, Some(s.severity)) == cur.record.severity {
                    break;
                }
                let mut n = cur.record.clone();
                n.severity = Some(s.severity);
                match self
                    .state
                    .update(self.actor_name(), &n, cur.meta.revision)
                    .await
                {
                    Ok(_) => break,
                    Err(StoreError::Conflict { .. }) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// The severity recorded for a session by its alerts.
    async fn recorded_severity(
        &self,
        id: Id<core::Session>,
    ) -> Result<Option<Severity>, StoreError> {
        let doc = self
            .docs
            .get(DocKind::SessionSeverity, &format!("session-severity:{id}"))
            .await?;
        Ok(doc
            .and_then(|d| d.record)
            .and_then(|r| r.get("severity").and_then(Value::as_str).map(str::to_owned))
            .and_then(|s| s.parse::<Severity>().ok()))
    }

    /// A `sessions` row: later summary versions replace earlier ones; the alert severity, the
    /// resolved actor and the capture are kept.
    async fn session_row(&self, r: &SessionRow) -> Result<RowOutcome, StoreError> {
        let recorded = self.recorded_severity(r.id).await?;
        let actor_id = match &r.actor_ref {
            Some(a) => self.actor_of(a).await?,
            None => None,
        };
        // The cluster's membership, when the summary names no actor.
        let actor_id = match actor_id {
            Some(a) => Some(a),
            None => self.session_actor(r.id).await?,
        };
        for _ in 0..ROW_ATTEMPTS {
            match self.state.get::<SessionRow>(r.id).await? {
                None => {
                    let mut n = r.clone();
                    n.severity = max_severity(n.severity, recorded);
                    n.actor_id = n.actor_id.or(actor_id);
                    match self.state.create(self.actor_name(), &n).await {
                        Ok(_) => return Ok(RowOutcome::Written),
                        Err(StoreError::Constraint(m)) => {
                            if self.state.get::<SessionRow>(r.id).await?.is_none() {
                                return Err(StoreError::Constraint(m));
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Some(cur) => {
                    let c = &cur.record;
                    let mut n = if c.version > r.version {
                        c.clone()
                    } else {
                        r.clone()
                    };
                    n.severity = max_severity(max_severity(c.severity, r.severity), recorded);
                    n.actor_id = n.actor_id.or(actor_id).or(c.actor_id);
                    n.capture_sha256 = n.capture_sha256.or_else(|| c.capture_sha256.clone());
                    n.sensor_id = n.sensor_id.or_else(|| c.sensor_id.clone());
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
        Err(contention("sessions"))
    }

    /// The actor the cluster made `session` a member of, from its `actor_links` row.
    async fn session_actor(
        &self,
        session: Id<core::Session>,
    ) -> Result<Option<Id<core::Actor>>, StoreError> {
        let query = ListQuery {
            descending: true,
            ..ListQuery::new(1)
                .when(Cond::Eq(
                    "target_kind".into(),
                    SqlValue::Text("session".into()),
                ))
                .when(Cond::Eq(
                    "target".into(),
                    SqlValue::Text(session.to_string()),
                ))
                .when(Cond::Eq("relation".into(), SqlValue::Text("member".into())))
        };
        Ok(self
            .state
            .list::<ActorLink>(&query)
            .await?
            .items
            .first()
            .map(|l| l.record.actor_id))
    }

    /// Names `actor` on the summary row of `session` (the latest membership wins). A session
    /// without a row yet takes it from the link when its row is written.
    async fn attribute_session(
        &self,
        session: &str,
        actor: Id<core::Actor>,
    ) -> Result<(), StoreError> {
        let Ok(id) = session.parse::<Id<core::Session>>() else {
            return Ok(());
        };
        for _ in 0..ROW_ATTEMPTS {
            let Some(cur) = self.state.get::<SessionRow>(id).await? else {
                return Ok(());
            };
            if cur.record.actor_id == Some(actor) {
                return Ok(());
            }
            let mut n = cur.record.clone();
            n.actor_id = Some(actor);
            match self
                .state
                .update(self.actor_name(), &n, cur.meta.revision)
                .await
            {
                Ok(_) => return Ok(()),
                Err(StoreError::Conflict { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(contention("sessions"))
    }

    /// A `visits` row: later versions replace earlier ones. It is found by the visit's key,
    /// since its identifier carries the time of the first activity known when it was created,
    /// which a later record (or a replay) need not repeat. A retraction only closes a row
    /// that is there, which keeps what it says about when.
    async fn visit_row(&self, r: &VisitRow) -> Result<RowOutcome, StoreError> {
        let retraction = r.close_reason.as_deref() == Some(SUPERSEDED);
        let by_key = ListQuery::new(1).when(Cond::Eq(
            "visit_key".into(),
            SqlValue::Text(r.visit_key.clone()),
        ));
        for _ in 0..ROW_ATTEMPTS {
            let found = self.state.list::<VisitRow>(&by_key).await?;
            match found.items.into_iter().next() {
                None if retraction => return Ok(RowOutcome::Unchanged),
                None => match self.state.create(self.actor_name(), r).await {
                    Ok(_) => return Ok(RowOutcome::Written),
                    Err(StoreError::Constraint(m)) => {
                        if self.state.list::<VisitRow>(&by_key).await?.items.is_empty() {
                            return Err(StoreError::Constraint(m));
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                Some(cur) => {
                    if cur.record.version >= r.version {
                        return Ok(RowOutcome::Unchanged);
                    }
                    let mut n = r.clone();
                    n.id = cur.record.id;
                    if retraction {
                        n.first_seen = cur.record.first_seen;
                        n.last_seen = cur.record.last_seen;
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
        Err(contention("visits"))
    }

    /// A row written once (its identifier derives from the record key): a replay finds it
    /// and changes nothing.
    async fn once_row<E: Entity>(&self, r: &E) -> Result<RowOutcome, StoreError> {
        if self.state.get_any::<E>(r.id()).await?.is_some() {
            return Ok(RowOutcome::Unchanged);
        }
        match self.state.create(self.actor_name(), r).await {
            Ok(_) => Ok(RowOutcome::Written),
            Err(StoreError::Constraint(m)) => {
                if self.state.get_any::<E>(r.id()).await?.is_some() {
                    Ok(RowOutcome::Unchanged)
                } else {
                    Err(StoreError::Constraint(m))
                }
            }
            Err(e) => Err(e),
        }
    }

    /// A `findings` row, written once.
    async fn finding_row(&self, r: &FindingRow) -> Result<RowOutcome, StoreError> {
        if self.state.get::<FindingRow>(r.id).await?.is_some() {
            return Ok(RowOutcome::Unchanged);
        }
        match self.state.create(self.actor_name(), r).await {
            Ok(_) => Ok(RowOutcome::Written),
            Err(StoreError::Constraint(m)) => {
                if self.state.get::<FindingRow>(r.id).await?.is_some() {
                    Ok(RowOutcome::Unchanged)
                } else {
                    Err(StoreError::Constraint(m))
                }
            }
            Err(e) => Err(e),
        }
    }

    /// A `source_links` row: strength and evidence follow the latest record.
    async fn link_row(&self, l: &crate::records::LinkRecord) -> Result<RowOutcome, StoreError> {
        let Some(r) = super::rows::link_row(l, self.state.now()) else {
            return Ok(RowOutcome::Skipped);
        };
        for _ in 0..ROW_ATTEMPTS {
            match self.state.get::<SourceLinkRow>(r.id).await? {
                None => match self.state.create(self.actor_name(), &r).await {
                    Ok(_) => return Ok(RowOutcome::Written),
                    Err(StoreError::Constraint(m)) => {
                        if self.state.get::<SourceLinkRow>(r.id).await?.is_none() {
                            return Err(StoreError::Constraint(m));
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                Some(cur) => {
                    let c = &cur.record;
                    if c.strength == r.strength && c.evidence == r.evidence {
                        return Ok(RowOutcome::Unchanged);
                    }
                    let mut n = r.clone();
                    n.evidence = merge_list(&r.evidence, &c.evidence, super::mapping::MAX_LISTED);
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
        Err(contention("source_links"))
    }

    /// The `alerts` row.
    async fn alert_row(&self, s: &AlertSpec, rewrites: bool) -> Result<RowOutcome, StoreError> {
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
                    let newer = last_seen > c.last_seen
                        || s.occurrences > c.occurrences
                        || (rewrites && last_seen >= c.last_seen && s.occurrences >= c.occurrences);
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

    /// The live `honeytokens` row the API registered for a minted token: same kind
    /// (descriptor) and `placement = "minter:<n>"`. `None` when there is none, or more than
    /// one (ambiguous: no trip is attributed to a guess).
    async fn minted_token(
        &self,
        kind: &str,
        placement: u32,
    ) -> Result<Option<Versioned<Honeytoken>>, StoreError> {
        if kind.is_empty() || placement == 0 {
            return Ok(None);
        }
        let q = ListQuery::new(2)
            .when(Cond::Eq("kind".into(), SqlValue::Text(kind.to_owned())))
            .when(Cond::Eq(
                "placement".into(),
                SqlValue::Text(format!("minter:{placement}")),
            ));
        let mut page = self.state.list::<Honeytoken>(&q).await?;
        Ok(if page.items.len() == 1 {
            page.items.pop()
        } else {
            None
        })
    }

    /// Where the API says `token` was planted; `None` when it lists nothing (or nothing
    /// readable, which is logged and does not hold the trip back).
    async fn placed(&self, token: Id<core::Honeytoken>) -> Result<Option<Placed>, StoreError> {
        let key = format!("{PLACEMENT_INDEX}{}", token.uuid());
        let q = ListQuery::new(1).when(Cond::Eq("key".into(), SqlValue::Text(key)));
        let Some(row) = self.state.list::<Setting>(&q).await?.items.pop() else {
            return Ok(None);
        };
        match serde_json::from_value::<Placed>(row.record.value) {
            Ok(p) if !p.placements.is_empty() => Ok(Some(p)),
            Ok(_) => Ok(None),
            Err(e) => {
                tracing::warn!(token = %token, error = %e, "placement index does not read");
                Ok(None)
            }
        }
    }

    async fn trip(&self, s: &TripSpec) -> Result<RowOutcome, StoreError> {
        let token = match s.token {
            Some(id) => self.state.get::<Honeytoken>(id).await?,
            None => self.minted_token(&s.kind, s.placement).await?,
        };
        let Some(token) = token else {
            // Not a honeytoken of this state store (another deployment, or retired and
            // purged): the trip is kept as a document only.
            return Ok(RowOutcome::Skipped);
        };
        let token_id = token.record.id;
        let tripped_at = micros(s.tripped_at);
        let Some(id) =
            derived_id::<model::TokenTrip>(tripped_at.unix_millis(), &format!("trip:{}", s.key))
        else {
            return Ok(RowOutcome::Skipped);
        };
        let mut outcome = RowOutcome::Unchanged;
        if self.state.get::<TokenTrip>(id).await?.is_none() {
            let mut detail = s.detail.clone();
            if let Some(placed) = self.placed(token_id).await? {
                name_placement(&mut detail, &token_id.to_string(), &placed);
            }
            let row = TokenTrip {
                id,
                token_id,
                tripped_at,
                source_ip: s.source_ip,
                event_key: s.event_key.clone(),
                detail,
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
                    match self.state.get::<Honeytoken>(token_id).await? {
                        Some(t) => token = t,
                        None => return Ok(outcome),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(contention("honeytokens"))
    }

    async fn resolve(&self, kind: AliasKind, id: &str) -> Result<String, StoreError> {
        alias::resolve_alias(self.docs.inner().as_ref(), kind, id).await
    }

    /// `p` with the identifiers it names replaced by those that took them in; `None` when
    /// it describes something that is no longer there. What records a merge or a split
    /// itself (the absorbed actor's row, `merged_into`, `split_from`) keeps its names.
    async fn follow(&self, p: Projection) -> Result<Option<Projection>, StoreError> {
        Ok(Some(match p {
            Projection::Actor(mut s) => {
                let records_merge = s
                    .tags
                    .iter()
                    .any(|t| t.starts_with(MERGED_INTO_TAG) || t == RETIRED_TAG);
                if !records_merge {
                    s.cluster = self.resolve(AliasKind::Actor, &s.cluster).await?;
                }
                Projection::Actor(s)
            }
            Projection::ActorLink(mut s) => {
                if s.relation != "merged_into" && s.relation != "split_from" {
                    s.actor = self.resolve(AliasKind::Actor, &s.actor).await?;
                    if s.target_kind == "campaign" {
                        s.target = self.resolve(AliasKind::Campaign, &s.target).await?;
                    }
                }
                Projection::ActorLink(s)
            }
            // `dormant` is how an absorbed campaign's own end is recorded: it stays.
            Projection::Campaign(mut s) if s.status != Some(CampaignStatus::Dormant) => {
                let name = self.resolve(AliasKind::Campaign, &s.name).await?;
                if name != s.name {
                    s.name = name;
                    s.status = None;
                }
                Projection::Campaign(s)
            }
            Projection::CampaignState(mut s) => {
                if self.resolve(AliasKind::Campaign, &s.name).await? != s.name {
                    return Ok(None);
                }
                for (actor, _) in &mut s.members {
                    *actor = self.resolve(AliasKind::Actor, actor).await?;
                }
                Projection::CampaignState(s)
            }
            // A campaign that was split out again since has its members back.
            Projection::CampaignAbsorbed(name) => {
                let kept =
                    alias::read_alias(self.docs.inner().as_ref(), AliasKind::Campaign, &name)
                        .await?;
                if kept.is_some_and(|a| a.note.to.is_none()) {
                    return Ok(None);
                }
                Projection::CampaignAbsorbed(name)
            }
            other => other,
        }))
    }

    /// Brings the rows of an identifier in line with the latest word on it: tagged
    /// `merged_into:<id>` once taken in; the tag (and, for a revived actor, the
    /// `merged_into` link and the `retired` tag) removed when it is its own again. Rows that
    /// were never written are not created.
    async fn alias_rows(&self, n: &AliasNote) -> Result<RowOutcome, StoreError> {
        let stored = alias::read_alias(self.docs.inner().as_ref(), n.kind, &n.from).await?;
        // A later change of the same identifier decides.
        if stored.is_none_or(|a| a.note != *n) {
            return Ok(RowOutcome::Unchanged);
        }
        let tag =
            n.to.as_ref()
                .map(|to| bounded(&format!("{MERGED_INTO_TAG}{to}"), MAX_IDENT));
        match n.kind {
            AliasKind::Actor => self.actor_alias_rows(&n.from, tag).await,
            AliasKind::Campaign => self.campaign_alias_rows(&n.from, tag).await,
        }
    }

    async fn actor_alias_rows(
        &self,
        cluster: &str,
        tag: Option<String>,
    ) -> Result<RowOutcome, StoreError> {
        let Some(id) = self.actor_of(cluster).await? else {
            return Ok(RowOutcome::Unchanged);
        };
        let mut outcome = RowOutcome::Unchanged;
        if tag.is_none() {
            let query = ListQuery::new(self.state.limits().max_list_rows.max(1))
                .when(Cond::Eq("actor_id".into(), SqlValue::Uuid(id.uuid())))
                .when(Cond::Eq(
                    "relation".into(),
                    SqlValue::Text("merged_into".into()),
                ));
            for l in self.state.list::<ActorLink>(&query).await?.items {
                match self
                    .state
                    .delete::<ActorLink>(self.actor_name(), l.record.id, l.meta.revision)
                    .await
                {
                    Ok(_) | Err(StoreError::NotFound { .. }) => outcome = RowOutcome::Written,
                    Err(e) => return Err(e),
                }
            }
        }
        for _ in 0..ROW_ATTEMPTS {
            let Some(cur) = self.state.get::<Actor>(id).await? else {
                return Ok(RowOutcome::Skipped);
            };
            let mut n = cur.record.clone();
            n.tags
                .retain(|t| !t.starts_with(MERGED_INTO_TAG) && (tag.is_some() || t != RETIRED_TAG));
            if let Some(tag) = &tag {
                n.tags = merge_actor_tags(std::slice::from_ref(tag), &n.tags);
            }
            if same_tags(&n.tags, &cur.record.tags) {
                return Ok(outcome);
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
        Err(contention("actors"))
    }

    async fn campaign_alias_rows(
        &self,
        name: &str,
        tag: Option<String>,
    ) -> Result<RowOutcome, StoreError> {
        let by_name =
            ListQuery::new(1).when(Cond::Eq("name".into(), SqlValue::Text(name.to_owned())));
        for _ in 0..ROW_ATTEMPTS {
            let found = self.state.list::<Campaign>(&by_name).await?;
            let Some(cur) = found.items.into_iter().next() else {
                return Ok(RowOutcome::Unchanged);
            };
            let mut n = cur.record.clone();
            n.tags.retain(|t| !t.starts_with(MERGED_INTO_TAG));
            if let Some(tag) = &tag {
                n.tags = merge_tags(std::slice::from_ref(tag), &n.tags);
                // It holds nobody now; an analyst's `closed` stands.
                if n.status != CampaignStatus::Closed {
                    n.status = CampaignStatus::Dormant;
                }
            }
            if n.status == cur.record.status && same_tags(&n.tags, &cur.record.tags) {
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
        Err(contention("campaigns"))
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
                    tags: merge_actor_tags(&["source:rsh-cluster".to_owned()], &s.tags),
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
            n.tags = merge_actor_tags(&n.tags, &s.tags);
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

    /// Makes a campaign's row and membership what `s` says: a split moves actors out of a
    /// campaign and into another with no event of their own.
    async fn campaign_state(&self, s: &CampaignStateSpec) -> Result<RowOutcome, StoreError> {
        let mut outcome = self
            .campaign(&CampaignSpec {
                name: s.name.clone(),
                status: None,
                first_seen: s.first_seen,
                last_seen: s.last_seen,
                tags: Vec::new(),
            })
            .await?;
        if matches!(outcome, RowOutcome::Skipped) {
            return Ok(outcome);
        }
        let by_name =
            ListQuery::new(1).when(Cond::Eq("name".into(), SqlValue::Text(s.name.clone())));
        let mut done = false;
        for _ in 0..ROW_ATTEMPTS {
            let found = self.state.list::<Campaign>(&by_name).await?;
            let Some(cur) = found.items.into_iter().next() else {
                return Ok(RowOutcome::Skipped);
            };
            let mut n = cur.record.clone();
            n.first_seen = micros(s.first_seen);
            n.last_seen = micros(s.last_seen);
            n.tags.retain(|t| !is_theme_tag(t));
            n.tags = merge_tags(&n.tags, &s.themes);
            // An analyst's `closed` stands.
            if n.status != CampaignStatus::Closed {
                n.status = if s.ongoing {
                    CampaignStatus::Active
                } else {
                    CampaignStatus::Dormant
                };
            }
            if n == cur.record {
                done = true;
                break;
            }
            match self
                .state
                .update(self.actor_name(), &n, cur.meta.revision)
                .await
            {
                Ok(_) => {
                    outcome = RowOutcome::Written;
                    done = true;
                    break;
                }
                Err(StoreError::Conflict { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        if !done {
            return Err(contention("campaigns"));
        }

        let mut wanted = BTreeMap::new();
        for (actor, role) in &s.members {
            // Only an actor nothing has stored yet is created: a split is no activity of
            // its actors.
            let id = match self.actor_of(actor).await? {
                Some(id) => Some(id),
                None => {
                    self.actor(&ActorSpec {
                        cluster: actor.clone(),
                        at: s.at,
                        tags: Vec::new(),
                    })
                    .await?
                    .0
                }
            };
            if let Some(id) = id {
                wanted.insert(id, (actor.as_str(), role.as_str()));
            }
        }
        let (removed, kept) = self
            .drop_campaign_links(&s.name, &wanted, s.complete)
            .await?;
        if removed {
            outcome = RowOutcome::Written;
        }
        for (actor, (cluster, role)) in wanted {
            if kept.contains(&actor) {
                continue;
            }
            let link = LinkSpec {
                actor: cluster.to_owned(),
                at: s.at,
                target_kind: "campaign",
                target: s.name.clone(),
                relation: role.to_owned(),
                confidence: 1.0,
                evidence: s.evidence.clone(),
            };
            // The row exists: the link alone is written, so that the actor's dates stay.
            let written = self.actor_link(actor, &link).await?;
            if matches!(written, RowOutcome::Written) {
                outcome = written;
            }
        }
        Ok(outcome)
    }

    /// Removes the `actor_links` of campaign `name` that `wanted` (actor → cluster identifier
    /// and role) does not account for; unless `complete`, those of actors it does not name
    /// stay. Answers whether any was removed, and the wanted actors already linked as said.
    async fn drop_campaign_links(
        &self,
        name: &str,
        wanted: &BTreeMap<Id<core::Actor>, (&str, &str)>,
        complete: bool,
    ) -> Result<(bool, HashSet<Id<core::Actor>>), StoreError> {
        let mut query = ListQuery::new(self.state.limits().max_list_rows.max(1))
            .when(Cond::Eq(
                "target_kind".into(),
                SqlValue::Text("campaign".into()),
            ))
            .when(Cond::Eq("target".into(), SqlValue::Text(name.to_owned())));
        let mut stored = Vec::new();
        loop {
            let page = self.state.list::<ActorLink>(&query).await?;
            stored.extend(page.items);
            match page.next {
                Some(next) if stored.len() < MAX_CAMPAIGN_LINKS => query.after = Some(next),
                _ => break,
            }
        }
        let (mut removed, mut kept) = (false, HashSet::new());
        for l in stored {
            let actor = l.record.actor_id;
            let stays = match wanted.get(&actor) {
                Some((_, role)) => *role == l.record.relation,
                None => !complete,
            };
            if stays {
                kept.insert(actor);
                continue;
            }
            match self
                .state
                .delete::<ActorLink>(self.actor_name(), l.record.id, l.meta.revision)
                .await
            {
                // Already gone: a replay, or another writer.
                Ok(_) | Err(StoreError::NotFound { .. }) => removed = true,
                Err(e) => return Err(e),
            }
        }
        Ok((removed, kept))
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
        self.actor_link(actor, s).await
    }

    /// The link row of `s`, on an actor row that exists.
    async fn actor_link(
        &self,
        actor: Id<core::Actor>,
        s: &LinkSpec,
    ) -> Result<RowOutcome, StoreError> {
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
            Ok(_) => {
                if s.target_kind == "session" && s.relation == "member" {
                    self.attribute_session(&s.target, actor).await?;
                }
                Ok(RowOutcome::Written)
            }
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

/// Sessions of one alert whose severity is raised.
const MAX_SEVERITY_SESSIONS: usize = 16;

/// Rank of a severity (1 informational … 5 critical).
fn severity_rank(s: Severity) -> u64 {
    match s {
        Severity::Informational => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    }
}

/// The higher of two optional severities.
fn max_severity(a: Option<Severity>, b: Option<Severity>) -> Option<Severity> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if severity_rank(y) > severity_rank(x) {
            y
        } else {
            x
        }),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Whether a campaign tag is one of its themes.
fn is_theme_tag(t: &str) -> bool {
    ["vuln:", "payload_family:", "artifact:"]
        .iter()
        .any(|p| t.starts_with(p))
}

fn contention(table: &str) -> StoreError {
    StoreError::Unavailable(format!("{table}: row kept changing"))
}

/// `a` then the entries of `b` not in `a`, at most [`MAX_TAGS`].
/// `a` then the elements of `b` it lacks, at most `max`.
fn merge_list(a: &[String], b: &[String], max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(a.len().min(max));
    for t in a.iter().chain(b) {
        if out.len() >= max {
            break;
        }
        if !out.contains(t) {
            out.push(t.clone());
        }
    }
    out
}

/// Whether two tag lists hold the same tags, in any order.
fn same_tags(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|t| b.contains(t))
}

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

/// The highest cluster revision among `cluster_revision:<n>` tags.
fn cluster_revision(tags: &[String]) -> Option<u64> {
    tags.iter()
        .filter_map(|t| t.strip_prefix(CLUSTER_REVISION_TAG))
        .filter_map(|n| n.parse::<u64>().ok())
        .max()
}

/// [`merge_tags`] for actor rows: the `cluster_revision:` tags of both are replaced by one,
/// the highest (records may arrive out of order; revisions only grow), kept first so the
/// tag cap never drops it.
fn merge_actor_tags(a: &[String], b: &[String]) -> Vec<String> {
    let plain = |v: &[String]| -> Vec<String> {
        v.iter()
            .filter(|t| !t.starts_with(CLUSTER_REVISION_TAG))
            .cloned()
            .collect()
    };
    let merged = merge_tags(&plain(a), &plain(b));
    match cluster_revision(a).max(cluster_revision(b)) {
        Some(n) => merge_tags(&[format!("{CLUSTER_REVISION_TAG}{n}")], &merged),
        None => merged,
    }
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
            self.count_misses(batch).await.map_err(sink_error)?;
        }
        Ok(())
    }

    async fn flush(&self) -> Result<(), SinkError> {
        self.purge_when_due();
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

    /// One sorted, filtered page of a typed table: the pipeline tables (`SessionRow`,
    /// `VisitRow`, `FindingRow`, `SourceLinkRow`, `AlertDetails`), the intake tables
    /// (`CredentialRow`, `EnrichmentRow`, `QuarantineRow`) or any other entity. Filters, sort
    /// and keyset paging run in the store (`rsh_store::state::query`).
    pub async fn query<E: Entity>(
        &self,
        query: &rsh_store::state::RowQuery,
    ) -> Result<rsh_store::state::SortedRecords<E>, StoreError> {
        self.state.query_records::<E>(query).await
    }

    /// An aggregate (count, distinct, min, max, top values) over the live rows of a typed
    /// table that match `filter`.
    pub async fn aggregate<E: Entity>(
        &self,
        filter: &rsh_store::state::RowFilter,
        aggregate: &rsh_store::state::RowAggregate,
    ) -> Result<rsh_store::state::AggregateValue, StoreError> {
        self.state
            .aggregate_rows(E::TABLE, filter, false, aggregate)
            .await
    }

    /// The `sessions` row of a session (typed summary as the console lists it).
    pub async fn session_row(&self, session_id: &str) -> Result<Option<SessionRow>, StoreError> {
        let Ok(id) = session_id.trim().parse::<Id<core::Session>>() else {
            return Ok(None);
        };
        Ok(self.state.get::<SessionRow>(id).await?.map(|v| v.record))
    }

    /// The protected credential records of a session (no clear secret, no sealed material),
    /// oldest first, at most `max`.
    pub async fn credentials_of_session(
        &self,
        session_id: &str,
        max: usize,
    ) -> Result<Vec<rsh_store::state::CredentialRow>, StoreError> {
        self.by_session::<rsh_store::state::CredentialRow>(session_id, "observed_at", max)
            .await
    }

    /// The late enrichment updates of a session, oldest first, at most `max`.
    pub async fn enrichment_of_session(
        &self,
        session_id: &str,
        max: usize,
    ) -> Result<Vec<rsh_store::state::EnrichmentRow>, StoreError> {
        self.by_session::<rsh_store::state::EnrichmentRow>(session_id, "enriched_at", max)
            .await
    }

    /// The quarantined events with a reason code, newest first, at most `max`.
    pub async fn quarantines_by_code(
        &self,
        code: &str,
        max: usize,
    ) -> Result<Vec<rsh_store::state::QuarantineRow>, StoreError> {
        use rsh_store::state::{RowFilter, RowQuery, RowSort};
        let mut q = RowQuery::new(self.page_size());
        q.filter = RowFilter::Cond(Cond::Eq("code".into(), SqlValue::Text(code.to_owned())));
        q.sort = vec![RowSort::new("quarantined_at", true)];
        q.id_descending = true;
        self.collect(q, max).await
    }

    fn page_size(&self) -> u32 {
        self.state.limits().max_list_rows.clamp(1, 500)
    }

    async fn by_session<E: Entity>(
        &self,
        session_id: &str,
        time_column: &str,
        max: usize,
    ) -> Result<Vec<E>, StoreError> {
        use rsh_store::state::{RowFilter, RowQuery, RowSort};
        let mut q = RowQuery::new(self.page_size());
        q.filter = RowFilter::Cond(Cond::Eq(
            "session_id".into(),
            SqlValue::Text(session_id.to_owned()),
        ));
        q.sort = vec![RowSort::new(time_column, false)];
        self.collect(q, max).await
    }

    async fn collect<E: Entity>(
        &self,
        mut q: rsh_store::state::RowQuery,
        max: usize,
    ) -> Result<Vec<E>, StoreError> {
        let mut out = Vec::new();
        loop {
            let page = self.state.query_records::<E>(&q).await?;
            for v in page.items {
                if out.len() >= max {
                    return Ok(out);
                }
                out.push(v.record);
            }
            match page.next {
                Some(n) if out.len() < max => q.after = Some(n),
                _ => return Ok(out),
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{DerivedRecord, TokenTripRecord, TripObservation};
    use crate::sinks::DerivedStore;
    use crate::sinks::store::DocRetention;
    use rsh_base::{Env, TestEnv};
    use rsh_store::actor_state::MemoryCasActorStateStore;
    use rsh_store::state::MemoryStateStore;
    use rsh_store::state::misses::{MissBasis, MissRequest};

    #[tokio::test]
    async fn the_purge_goes_on_until_nothing_old_is_left() {
        let clock = Arc::new(TestEnv::new(1_797_000_000, 7));
        let env: Arc<dyn Env> = clock.clone();
        let state = MemoryStateStore::new(env.clone());
        let limits = MissLimits::default();
        let sightings: Vec<MissSighting> = (0..5_u8)
            .map(|n| MissSighting {
                event: [n; 32],
                at: rsh_core::Timestamp::now(env.as_ref()),
                profile: "acme@1.0".parse().unwrap(),
                shape: [9; 32],
                reason: "no_route".into(),
                near_route: None,
                basis: MissBasis::Degraded,
                request: MissRequest {
                    protocol: "http".into(),
                    method: None,
                    target: None,
                    excerpt: String::new(),
                    request_sha256: None,
                    access: None,
                },
                decoy: None,
                session: None,
                source: None,
            })
            .collect();
        record_misses(&state, &sightings, &limits).await.unwrap();
        clock.advance(std::time::Duration::from_secs(5 * 86_400));
        // Passes of two rows: five marks take three.
        assert_eq!(purge_backlog(&state, &limits, 2).await.unwrap(), 5);
        assert_eq!(purge_backlog(&state, &limits, 2).await.unwrap(), 0);
    }

    fn trip(kind: &str, placement: u32, n: u32) -> Derived {
        Derived::stored(
            format!("trip-{n}"),
            DerivedRecord::TokenTrip(TokenTripRecord {
                kind: kind.into(),
                class: "api_key".into(),
                role: "secret".into(),
                placement,
                planted: None,
                observed: TripObservation {
                    decoy_id: None,
                    session_id: None,
                    source_ip: Some("192.0.2.9".into()),
                    event_key: format!("event-{n}"),
                    field: "url.query".into(),
                    at: rsh_core::Timestamp::from_unix_millis(1_797_000_000_000).unwrap(),
                },
                offset: 0,
                length: 41,
                transformations: Vec::new(),
                context: "api_key=[token]".into(),
                method: "mac".into(),
                key_standing: Some("current".into()),
            }),
        )
    }

    /// The seam the dev demo hit: the API registers each token it mints as a `honeytokens`
    /// row (kind = descriptor, placement = `minter:<n>`), and no placement directory names it.
    /// A trip on such a token must still become a `honeytoken_trips` row for that token, and
    /// the token must turn `tripped`; an unknown or ambiguous placement names no token.
    #[tokio::test]
    async fn a_trip_on_a_token_the_api_minted_is_recorded_against_it() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_797_000_000, 7));
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env.clone()));
        let docs = DocStore::new(
            Arc::new(MemoryCasActorStateStore::new(env.clone())),
            4,
            DocRetention::default(),
        );
        let sink = StoreDerivedSink::new(
            docs,
            state.clone(),
            DerivedMappingConfig::default(),
            crate::sinks::SinkPolicy::default(),
        );
        let token = |placement: &str, fp: &str| Honeytoken {
            id: Id::generate(env.as_ref()),
            kind: "illustrative-demo-api-key".into(),
            label: "demo".into(),
            decoy_id: None,
            placement: Some(placement.into()),
            fingerprint: fp.into(),
            state: TokenState::Planted,
        };
        let known = token("minter:77", "fp-77");
        state.create("test", &known).await.unwrap();
        // Two rows claiming placement 88: ambiguous.
        state
            .create("test", &token("minter:88", "fp-88a"))
            .await
            .unwrap();
        state
            .create("test", &token("minter:88", "fp-88b"))
            .await
            .unwrap();

        sink.write(&[
            trip("illustrative-demo-api-key", 77, 1),
            trip("illustrative-demo-api-key", 99, 2),
            trip("illustrative-demo-api-key", 88, 3),
            trip("another-kind", 77, 4),
        ])
        .await
        .unwrap();

        let trips = state
            .list::<TokenTrip>(&ListQuery::new(10))
            .await
            .unwrap()
            .items;
        assert_eq!(trips.len(), 1, "{trips:?}");
        assert_eq!(trips[0].record.token_id, known.id);
        assert_eq!(trips[0].record.detail["placement"], json!(77));
        let after = state.get::<Honeytoken>(known.id).await.unwrap().unwrap();
        assert_eq!(after.record.state, TokenState::Tripped);
        // Replaying the batch changes nothing.
        sink.write(&[trip("illustrative-demo-api-key", 77, 1)])
            .await
            .unwrap();
        let again = state.list::<TokenTrip>(&ListQuery::new(10)).await.unwrap();
        assert_eq!(again.items.len(), 1);
    }

    /// The API lists where a token was planted (`placement-of/<token uuid>`): the trip names
    /// the decoy and the file when there is one place, and only lists them when there are two.
    #[tokio::test]
    async fn a_trip_names_where_its_token_was_planted() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_797_000_000, 9));
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env.clone()));
        let docs = DocStore::new(
            Arc::new(MemoryCasActorStateStore::new(env.clone())),
            4,
            DocRetention::default(),
        );
        let sink = StoreDerivedSink::new(
            docs,
            state.clone(),
            DerivedMappingConfig::default(),
            crate::sinks::SinkPolicy::default(),
        );
        let placed = |ids: &[&str]| {
            json!({"placements": ids.iter().map(|d| json!({
                "placement_id": format!("plc_{d}"),
                "decoy_id": format!("dcy_{d}"),
                "location": format!("/srv/{d}/.env"),
                "method": "planted",
                "session_id": null,
            })).collect::<Vec<_>>()})
        };
        let mut rows = Vec::new();
        for (n, ids) in [(11u32, &["one"][..]), (12, &["a", "b"][..])] {
            let token = Honeytoken {
                id: Id::generate(env.as_ref()),
                kind: "illustrative-demo-api-key".into(),
                label: "demo".into(),
                decoy_id: None,
                placement: Some(format!("minter:{n}")),
                fingerprint: format!("fp-{n}"),
                state: TokenState::Planted,
            };
            state.create("test", &token).await.unwrap();
            let index = Setting {
                id: Id::generate(env.as_ref()),
                key: format!("{PLACEMENT_INDEX}{}", token.id.uuid()),
                value: placed(ids),
            };
            state.create("test", &index).await.unwrap();
            rows.push(token.id);
        }
        sink.write(&[
            trip("illustrative-demo-api-key", 11, 1),
            trip("illustrative-demo-api-key", 12, 2),
        ])
        .await
        .unwrap();
        let trips = state
            .list::<TokenTrip>(&ListQuery::new(10))
            .await
            .unwrap()
            .items;
        let of = |id| {
            trips
                .iter()
                .find(|t| t.record.token_id == id)
                .map(|t| t.record.detail.clone())
                .unwrap()
        };
        let one = of(rows[0]);
        assert_eq!(one["planted"]["decoy_id"], json!("dcy_one"));
        assert_eq!(one["planted"]["planted_in"], json!("/srv/one/.env"));
        assert_eq!(one["placed"]["placements"][0]["method"], json!("planted"));
        let two = of(rows[1]);
        assert!(two["planted"].is_null(), "never a guess: {two}");
        assert_eq!(two["placed"]["placements"].as_array().unwrap().len(), 2);
    }
}
