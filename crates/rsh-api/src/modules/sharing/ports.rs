//! Ports of the sharing module and their in-memory implementations.
//!
//! | Port | In-memory | Production implementer |
//! |---|---|---|
//! | [`PublicationEngine`] | [`MemoryPublicationEngine`] (guard rails, merge, caps; sends nothing) | `rsh-publish` (`FeedCompiler`, formats, TAXII, `DeliveryEngine`) |
//! | [`DisclosurePackager`] | [`MemoryDisclosurePackager`] (files, SHA-256 manifest, custody) | `rsh-publish` (`package::build_disclosure`) |
//! | [`DisclosureChannel`] | [`HoldingDisclosureChannel`] (keeps the package inside) | `rsh-publish` sinks (e-mail or CERT portal adapter) |
//! | [`OpsecInventory`](super::opsec::OpsecInventory) | [`FleetOpsecInventory`](super::opsec::FleetOpsecInventory) | state store behind the fleet module |

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::guard::{Accepted, FeedRules, GuardPolicy, RejectionCode, check, scanner_refusal};
use super::model::{
    AcceptedEntry, AllowEntry, Candidate, DeliveryState, Disclosure, EntryWarning, Feed,
    FeedPurpose, ManifestFile, PackageManifest, PublishedEntry, RejectedEntry, SubmitReport,
    entry_fields,
};
use super::opsec::{OpsecFilter, OpsecInventory};
use crate::ids::FeedId;
use crate::list::{Filter, ListQuery, PageOut};
use crate::modules::detection::routing::KnownScanner;
use crate::modules::shared::Stored;
use crate::store::{MemoryRepository, Repository, StoreError};

/// Delivery of an external feed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeliveryStatus {
    /// Whether delivery to the external recipient is switched on.
    pub enabled: bool,
    /// Items actually sent outside so far.
    pub sent: u64,
    /// What the engine says about it.
    pub detail: String,
}

/// The feed compiler and delivery engine (implemented by `rsh-publish`).
///
/// The engine applies the guard rails itself: whatever reaches it, it never stores or sends a
/// protected or allow-listed value.
pub trait PublicationEngine: Send + Sync + 'static {
    /// Runs the guard rails over `candidates` without changing anything.
    fn preview<'a>(
        &'a self,
        feed: &'a Feed,
        candidates: &'a [Candidate],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<SubmitReport, String>>;
    /// Runs the guard rails again and merges the accepted candidates into the feed.
    fn publish<'a>(
        &'a self,
        feed: &'a Feed,
        candidates: &'a [Candidate],
        by: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<SubmitReport, String>>;
    /// One page of a feed's entries (fields of [`entry_fields`]).
    fn entries<'a>(
        &'a self,
        feed: FeedId,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<PublishedEntry>, String>>;
    /// Number of entries of a feed.
    fn count(&self, feed: FeedId) -> BoxFuture<'_, Result<u64, String>>;
    /// Switches on delivery of an approved external feed to its recipient.
    fn enable_external<'a>(
        &'a self,
        feed: &'a Feed,
    ) -> BoxFuture<'a, Result<DeliveryStatus, String>>;
    /// Delivery state of a feed.
    fn delivery(&self, feed: FeedId) -> BoxFuture<'_, Result<DeliveryStatus, String>>;
    /// One entry and its revision.
    fn entry<'a>(
        &'a self,
        feed: FeedId,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<(u64, PublishedEntry)>, String>>;
    /// Replaces an entry if its revision is still `expected`; `None` when it changed or was
    /// withdrawn meanwhile. Returns the new revision.
    fn replace<'a>(
        &'a self,
        expected: u64,
        entry: PublishedEntry,
    ) -> BoxFuture<'a, Result<Option<u64>, String>>;
    /// Takes entries out of a feed, keeping a [`Tombstone`] of each so that consumers can be
    /// told it is revoked.
    fn withdraw<'a>(
        &'a self,
        feed: FeedId,
        keys: &'a [String],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Withdrawn, String>>;
    /// Drops every entry and tombstone of a feed (the feed is being deleted); returns how many
    /// entries there were.
    fn clear(&self, feed: FeedId) -> BoxFuture<'_, Result<u64, String>>;
    /// Every entry of a feed, or `None` when there are more than `limit`.
    fn all(
        &self,
        feed: FeedId,
        limit: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<PublishedEntry>>, String>>;
    /// The tombstones of a feed whose entries have not passed their expiry at `now`.
    fn tombstones(
        &self,
        feed: FeedId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<Tombstone>, String>>;
}

/// What a withdrawn entry was. It is kept until the entry would have expired anyway.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tombstone {
    /// The entry as it was.
    pub entry: PublishedEntry,
    /// When it was withdrawn (always after the entry's last change).
    pub withdrawn_at: Timestamp,
}

/// What a withdrawal did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Withdrawn {
    /// Keys taken out of the feed.
    pub withdrawn: Vec<String>,
    /// Keys the feed does not hold.
    pub not_found: Vec<String>,
    /// Withdrawn keys whose revocation cannot be announced over TAXII, because the tombstone
    /// store is full. The plain list no longer serves them all the same.
    pub unannounced: Vec<String>,
}

/// Most tombstones kept over all feeds.
pub const MAX_TOMBSTONES: usize = 100_000;

/// Feeds the pipeline writes (the workers' publish stage), read-only through the API.
///
/// The store back end implements it over the `feeds` and `published_indicators` tables; the
/// in-memory back end has none (the port is optional).
pub trait PipelineFeeds: Send + Sync + 'static {
    /// Every pipeline feed (bounded by the implementation).
    fn feeds(&self) -> BoxFuture<'_, Result<Vec<Feed>, String>>;
    /// The feeds consumers may read as collections: those the pipeline publishes.
    fn collections(&self) -> BoxFuture<'_, Result<Vec<Feed>, String>> {
        self.feeds()
    }
    /// One page of a pipeline feed's entries (fields of [`entry_fields`]).
    fn entries<'a>(
        &'a self,
        feed: FeedId,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<PublishedEntry>, String>>;
    /// Number of live entries of a pipeline feed.
    fn count(&self, feed: FeedId) -> BoxFuture<'_, Result<u64, String>>;
    /// Every live entry of a pipeline feed, or `None` when there are more than `limit`.
    fn all(
        &self,
        feed: FeedId,
        limit: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<PublishedEntry>>, String>>;
}

/// Most allow-list entries read per evaluation.
pub const MAX_ALLOW_ENTRIES: usize = 100_000;

/// In-memory publication engine: the guard rails of [`super::guard`], merging by canonical
/// key, caps by priority. It renders and sends nothing: no destination is configured.
pub struct MemoryPublicationEngine {
    allow: Arc<dyn Repository<AllowEntry>>,
    /// The known scanners, which no blocking feed carries.
    scanners: Option<Arc<dyn Repository<Stored<KnownScanner>>>>,
    inventory: Arc<dyn OpsecInventory>,
    policy: GuardPolicy,
    entries: Arc<dyn Repository<PublishedEntry>>,
    tombstones: Arc<dyn Repository<Tombstone>>,
    external: RwLock<BTreeMap<FeedId, DeliveryStatus>>,
    sent: AtomicU64,
}

impl MemoryPublicationEngine {
    /// An engine reading the allow-list and the opsec inventory, holding at most `capacity`
    /// entries over all feeds.
    pub fn new(
        allow: Arc<dyn Repository<AllowEntry>>,
        inventory: Arc<dyn OpsecInventory>,
        policy: GuardPolicy,
        capacity: usize,
    ) -> Self {
        Self {
            allow,
            scanners: None,
            inventory,
            policy,
            entries: Arc::new(MemoryRepository::new(capacity)),
            tombstones: Arc::new(MemoryRepository::new(MAX_TOMBSTONES)),
            external: RwLock::new(BTreeMap::new()),
            sent: AtomicU64::new(0),
        }
    }

    /// [`MemoryPublicationEngine::new`] keeping its entries in `entries` (the state store on
    /// the store back end, so that published entries survive a restart).
    pub fn with_entries(
        allow: Arc<dyn Repository<AllowEntry>>,
        inventory: Arc<dyn OpsecInventory>,
        policy: GuardPolicy,
        entries: Arc<dyn Repository<PublishedEntry>>,
    ) -> Self {
        Self {
            allow,
            scanners: None,
            inventory,
            policy,
            entries,
            tombstones: Arc::new(MemoryRepository::new(MAX_TOMBSTONES)),
            external: RwLock::new(BTreeMap::new()),
            sent: AtomicU64::new(0),
        }
    }

    /// Refuses in blocking feeds what the known scanners in `scanners` list.
    pub fn with_scanners(mut self, scanners: Arc<dyn Repository<Stored<KnownScanner>>>) -> Self {
        self.scanners = Some(scanners);
        self
    }

    /// Keeps the tombstones of withdrawn entries in `tombstones`.
    pub fn with_tombstones(mut self, tombstones: Arc<dyn Repository<Tombstone>>) -> Self {
        self.tombstones = tombstones;
        self
    }

    /// Items sent outside the organisation (always 0: this engine has no destination).
    pub fn sent_count(&self) -> u64 {
        self.sent.load(AtomicOrdering::SeqCst)
    }

    /// Every stored entry of every feed (tests).
    pub async fn all_entries(&self) -> Vec<PublishedEntry> {
        self.entries
            .scan(usize::MAX)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, v)| v.value)
            .collect()
    }

    /// Storage key of an entry: the feed and the canonical key, or the canonical key's
    /// SHA-256 when it is long (a URL), so that every key fits a store's key limit.
    fn storage_key(feed: FeedId, key: &str) -> String {
        if key.len() <= 200 {
            format!("{feed}/{key}")
        } else {
            format!(
                "{feed}/sha256:{}",
                hex::encode(Sha256::digest(key.as_bytes()))
            )
        }
    }

    /// Storage key of a tombstone: the feed, the publication it ends and the entry.
    fn tombstone_key(entry: &PublishedEntry) -> String {
        format!(
            "{}/{}/{}",
            entry.feed_id,
            entry.published_at.unix_millis(),
            hex::encode(Sha256::digest(entry.key.as_bytes()))
        )
    }

    /// Removes the tombstones whose entries are past their expiry anyway.
    async fn purge_tombstones(&self, now: Timestamp) -> Result<(), StoreError> {
        for (k, v) in self.tombstones.scan(MAX_TOMBSTONES).await? {
            if v.value.entry.expires <= now {
                match self.tombstones.delete(&k, v.revision).await {
                    Ok(()) | Err(StoreError::NotFound | StoreError::Conflict { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// Records the tombstone of `entry`; `false` when no room is left for it.
    async fn entomb(&self, entry: &PublishedEntry, now: Timestamp) -> Result<bool, StoreError> {
        let key = Self::tombstone_key(entry);
        let after_last_change = entry
            .updated_at
            .checked_add(Duration::from_millis(1))
            .unwrap_or(entry.updated_at);
        let stone = Tombstone {
            entry: entry.clone(),
            withdrawn_at: now.max(after_last_change),
        };
        for purged in [false, true] {
            match self.tombstones.insert(&key, stone.clone()).await {
                Ok(_) | Err(StoreError::AlreadyExists) => return Ok(true),
                Err(StoreError::Full) if !purged => self.purge_tombstones(now).await?,
                Err(StoreError::Full) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    fn feed_query(feed: FeedId, limit: usize) -> ListQuery {
        ListQuery::all(entry_fields(), limit).and(Filter::field_equals(
            entry_fields(),
            "feed",
            &feed.to_string(),
        ))
    }

    async fn plan(
        &self,
        feed: &Feed,
        candidates: &[Candidate],
        now: Timestamp,
    ) -> Result<(SubmitReport, Vec<Planned>), String> {
        let allow: Vec<AllowEntry> = self
            .allow
            .scan(MAX_ALLOW_ENTRIES)
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|(_, v)| v.value)
            .collect();
        // Read for a blocking feed only; a record that cannot be decoded fails the request.
        let scanners: Vec<(String, KnownScanner)> = match &self.scanners {
            Some(scanners) if feed.purpose == FeedPurpose::Blocking => scanners
                .scan(MAX_ALLOW_ENTRIES)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(id, v)| (id, v.value.spec))
                .collect(),
            _ => Vec::new(),
        };
        let opsec = OpsecFilter::new(&self.inventory.snapshot().await?);
        let rules = FeedRules {
            purpose: feed.purpose,
            kinds: feed.kinds.clone(),
            min_confidence: feed.min_confidence,
            max_ttl: Duration::from_secs(feed.max_ttl_secs),
        };
        let mut rejected = Vec::new();
        let mut warnings = Vec::new();
        // Canonical key -> (indices, merged candidate).
        let mut by_key: BTreeMap<String, (Vec<usize>, Accepted)> = BTreeMap::new();
        for (index, c) in candidates.iter().enumerate() {
            match check(c, &rules, &allow, &opsec, &self.policy, now) {
                Ok(acc) if let Some(why) = scanner_refusal(&acc.canon, &scanners, now) => {
                    rejected.push(RejectedEntry {
                        index,
                        key: Some(acc.canon.key()),
                        reason: RejectionCode::SourceClassExcluded,
                        detail: why,
                    });
                }
                Ok(acc) => {
                    warnings.extend(acc.warnings.iter().map(|w| EntryWarning {
                        index,
                        detail: w.clone(),
                    }));
                    let key = acc.canon.key();
                    match by_key.get_mut(&key) {
                        Some((idx, merged)) => {
                            idx.push(index);
                            merge(merged, &acc, &self.policy);
                        }
                        None => {
                            by_key.insert(key, (vec![index], acc));
                        }
                    }
                }
                Err(r) => rejected.push(RejectedEntry {
                    index,
                    key: r.key,
                    reason: r.code,
                    detail: r.detail,
                }),
            }
        }
        let existing_count = self.count_of(feed.id).await?;
        let mut planned = Vec::new();
        let mut fresh = Vec::new();
        for (key, (indices, acc)) in by_key {
            let current = self
                .entries
                .get(&Self::storage_key(feed.id, &key))
                .await
                .map_err(|e| e.to_string())?;
            let p = Planned {
                key,
                indices,
                acc,
                current: current.map(|v| (v.revision, v.value)),
            };
            if p.current.is_some() {
                planned.push(p);
            } else {
                fresh.push(p);
            }
        }
        let room = u64::from(feed.max_entries).saturating_sub(existing_count);
        let room = usize::try_from(room).unwrap_or(usize::MAX);
        fresh.sort_by(|a, b| priority(&a.acc, &b.acc).then_with(|| a.key.cmp(&b.key)));
        for (i, p) in fresh.into_iter().enumerate() {
            if i < room {
                planned.push(p);
            } else {
                for index in &p.indices {
                    rejected.push(RejectedEntry {
                        index: *index,
                        key: Some(p.key.clone()),
                        reason: RejectionCode::CapExceeded,
                        detail: format!(
                            "the feed holds at most {} entries; higher-priority entries filled it",
                            feed.max_entries
                        ),
                    });
                }
            }
        }
        let mut accepted: Vec<AcceptedEntry> = planned
            .iter()
            .flat_map(|p| {
                p.indices
                    .iter()
                    .enumerate()
                    .map(|(n, index)| AcceptedEntry {
                        index: *index,
                        key: p.key.clone(),
                        merged: n > 0 || p.current.is_some(),
                    })
            })
            .collect();
        accepted.sort_by_key(|a| a.index);
        rejected.sort_by_key(|r| r.index);
        let added = planned.iter().filter(|p| p.current.is_none()).count();
        let report = SubmitReport {
            feed_id: feed.id,
            accepted,
            rejected,
            warnings,
            entry_count: existing_count.saturating_add(u64::try_from(added).unwrap_or(u64::MAX)),
        };
        Ok((report, planned))
    }

    async fn count_of(&self, feed: FeedId) -> Result<u64, String> {
        let q = Self::feed_query(feed, 1);
        let page = self.entries.list(&q).await.map_err(|e| e.to_string())?;
        Ok(page.total.unwrap_or(0))
    }
}

struct Planned {
    key: String,
    indices: Vec<usize>,
    acc: Accepted,
    current: Option<(u64, PublishedEntry)>,
}

/// Priority order of the caps (as `rsh_publish::compiler::priority_cmp`): higher confidence,
/// further stage, honey credential, more sessions, more recent last sighting.
fn priority(a: &Accepted, b: &Accepted) -> Ordering {
    b.confidence
        .cmp(&a.confidence)
        .then_with(|| b.max_stage.cmp(&a.max_stage))
        .then_with(|| b.honey_credential.cmp(&a.honey_credential))
        .then_with(|| b.sessions.len().cmp(&a.sessions.len()))
        .then_with(|| b.last_seen.cmp(&a.last_seen))
}

fn merge(into: &mut Accepted, other: &Accepted, policy: &GuardPolicy) {
    into.confidence = into.confidence.max(other.confidence);
    into.first_seen = into.first_seen.min(other.first_seen);
    into.last_seen = into.last_seen.max(other.last_seen);
    into.expires = into.expires.max(other.expires);
    into.source_class = other.source_class;
    into.max_stage = into.max_stage.max(other.max_stage);
    into.honey_credential |= other.honey_credential;
    for t in &other.tags {
        if into.tags.len() < policy.max_tags {
            into.tags.insert(t.clone());
        }
    }
    into.vulns.extend(other.vulns.iter().take(64).cloned());
    into.sessions.extend(other.sessions.iter().cloned());
}

fn to_entry(
    feed: FeedId,
    key: &str,
    acc: &Accepted,
    current: Option<&PublishedEntry>,
    by: &str,
    now: Timestamp,
    policy: &GuardPolicy,
) -> PublishedEntry {
    let (algorithm, method) = match &acc.canon {
        super::guard::Canon::FileHash(a, _) => (Some(*a), None),
        super::guard::Canon::Fingerprint(m, _) => (None, Some(m.clone())),
        _ => (None, None),
    };
    let mut sessions: std::collections::BTreeSet<String> = acc.sessions.clone();
    let mut tags = acc.tags.clone();
    let mut vulns = acc.vulns.clone();
    let mut entry = PublishedEntry {
        feed_id: feed,
        key: key.to_owned(),
        kind: acc.canon.kind(),
        value: acc.canon.value(),
        algorithm,
        method,
        confidence: acc.confidence,
        first_seen: acc.first_seen,
        last_seen: acc.last_seen,
        expires: acc.expires,
        source_class: acc.source_class,
        max_stage: acc.max_stage,
        honey_credential: acc.honey_credential,
        tags: Default::default(),
        vulns: Default::default(),
        sessions: Vec::new(),
        session_count: 0,
        published_at: now,
        published_by: by.to_owned(),
        updated_at: now,
        tlp: None,
    };
    if let Some(cur) = current {
        entry.confidence = entry.confidence.max(cur.confidence);
        entry.first_seen = entry.first_seen.min(cur.first_seen);
        entry.last_seen = entry.last_seen.max(cur.last_seen);
        entry.expires = entry.expires.max(cur.expires);
        entry.max_stage = entry.max_stage.max(cur.max_stage);
        entry.honey_credential |= cur.honey_credential;
        entry.published_at = cur.published_at;
        entry.published_by = cur.published_by.clone();
        for t in &cur.tags {
            if tags.len() < policy.max_tags {
                tags.insert(t.clone());
            }
        }
        vulns.extend(cur.vulns.iter().cloned());
        sessions.extend(cur.sessions.iter().cloned());
    }
    let prior = current.map_or(0, |c| c.session_count);
    let added = u64::try_from(acc.sessions.len()).unwrap_or(u64::MAX);
    entry.session_count = prior
        .saturating_add(added)
        .max(u64::try_from(sessions.len()).unwrap_or(0));
    entry.tags = tags;
    entry.vulns = vulns.into_iter().take(64).collect();
    entry.sessions = sessions
        .into_iter()
        .take(policy.max_sessions_kept)
        .collect();
    entry
}

impl PublicationEngine for MemoryPublicationEngine {
    fn preview<'a>(
        &'a self,
        feed: &'a Feed,
        candidates: &'a [Candidate],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<SubmitReport, String>> {
        Box::pin(async move { self.plan(feed, candidates, now).await.map(|(r, _)| r) })
    }

    fn publish<'a>(
        &'a self,
        feed: &'a Feed,
        candidates: &'a [Candidate],
        by: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<SubmitReport, String>> {
        Box::pin(async move {
            // A concurrent publication to the same keys is retried from a fresh plan.
            let mut attempts = 0u8;
            'retry: loop {
                attempts = attempts.saturating_add(1);
                let (mut report, planned) = self.plan(feed, candidates, now).await?;
                for p in &planned {
                    let skey = Self::storage_key(feed.id, &p.key);
                    let mut entry = to_entry(
                        feed.id,
                        &p.key,
                        &p.acc,
                        p.current.as_ref().map(|c| &c.1),
                        by,
                        now,
                        &self.policy,
                    );
                    entry.tlp = feed.tlp;
                    let written = match &p.current {
                        Some((rev, _)) => self.entries.update(&skey, *rev, entry).await,
                        None => self.entries.insert(&skey, entry).await,
                    };
                    match written {
                        Ok(_) => {}
                        Err(StoreError::Conflict { .. } | StoreError::AlreadyExists)
                            if attempts < 3 =>
                        {
                            continue 'retry;
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                report.entry_count = self.count_of(feed.id).await?;
                return Ok(report);
            }
        })
    }

    fn entries<'a>(
        &'a self,
        feed: FeedId,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<PublishedEntry>, String>> {
        Box::pin(async move {
            let q = query.clone().and(Filter::field_equals(
                query.fields,
                "feed",
                &feed.to_string(),
            ));
            let page = self.entries.list(&q).await.map_err(|e| e.to_string())?;
            Ok(page.map(|(_, v)| v.value))
        })
    }

    fn count(&self, feed: FeedId) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async move { self.count_of(feed).await })
    }

    fn enable_external<'a>(
        &'a self,
        feed: &'a Feed,
    ) -> BoxFuture<'a, Result<DeliveryStatus, String>> {
        Box::pin(async move {
            let status = DeliveryStatus {
                enabled: true,
                sent: 0,
                detail: "approved; no destination is configured in this engine, so nothing is \
                         sent"
                    .to_owned(),
            };
            self.external.write().insert(feed.id, status.clone());
            Ok(status)
        })
    }

    fn delivery(&self, feed: FeedId) -> BoxFuture<'_, Result<DeliveryStatus, String>> {
        Box::pin(async move {
            Ok(self
                .external
                .read()
                .get(&feed)
                .cloned()
                .unwrap_or(DeliveryStatus {
                    enabled: false,
                    sent: 0,
                    detail: "not delivered outside the organisation".to_owned(),
                }))
        })
    }

    fn entry<'a>(
        &'a self,
        feed: FeedId,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<(u64, PublishedEntry)>, String>> {
        Box::pin(async move {
            Ok(self
                .entries
                .get(&Self::storage_key(feed, key))
                .await
                .map_err(|e| e.to_string())?
                .map(|v| (v.revision, v.value)))
        })
    }

    fn replace<'a>(
        &'a self,
        expected: u64,
        entry: PublishedEntry,
    ) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move {
            let key = Self::storage_key(entry.feed_id, &entry.key);
            match self.entries.update(&key, expected, entry).await {
                Ok(v) => Ok(Some(v.revision)),
                Err(StoreError::NotFound | StoreError::Conflict { .. }) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        })
    }

    fn withdraw<'a>(
        &'a self,
        feed: FeedId,
        keys: &'a [String],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Withdrawn, String>> {
        Box::pin(async move {
            let mut out = Withdrawn::default();
            for key in keys {
                let storage = Self::storage_key(feed, key);
                // A concurrent publication of the same key is read again and withdrawn too.
                let mut attempts = 0u8;
                loop {
                    attempts = attempts.saturating_add(1);
                    let Some(v) = self
                        .entries
                        .get(&storage)
                        .await
                        .map_err(|e| e.to_string())?
                    else {
                        out.not_found.push(key.clone());
                        break;
                    };
                    let announced = self
                        .entomb(&v.value, now)
                        .await
                        .map_err(|e| e.to_string())?;
                    match self.entries.delete(&storage, v.revision).await {
                        Ok(()) | Err(StoreError::NotFound) => {
                            out.withdrawn.push(key.clone());
                            if !announced {
                                out.unannounced.push(key.clone());
                            }
                            break;
                        }
                        Err(StoreError::Conflict { .. }) if attempts < 5 => {}
                        Err(e) => return Err(e.to_string()),
                    }
                }
            }
            Ok(out)
        })
    }

    fn clear(&self, feed: FeedId) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let q = Self::feed_query(feed, usize::MAX);
            let page = self.entries.list(&q).await.map_err(|e| e.to_string())?;
            let mut gone = 0u64;
            for (k, v) in page.items {
                match self.entries.delete(&k, v.revision).await {
                    Ok(()) => gone = gone.saturating_add(1),
                    Err(StoreError::NotFound) => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            let prefix = format!("{feed}/");
            for (k, v) in self
                .tombstones
                .scan(MAX_TOMBSTONES)
                .await
                .map_err(|e| e.to_string())?
            {
                if k.starts_with(&prefix) {
                    match self.tombstones.delete(&k, v.revision).await {
                        Ok(()) | Err(StoreError::NotFound) => {}
                        Err(e) => return Err(e.to_string()),
                    }
                }
            }
            Ok(gone)
        })
    }

    fn all(
        &self,
        feed: FeedId,
        limit: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<PublishedEntry>>, String>> {
        Box::pin(async move {
            let q = Self::feed_query(feed, limit);
            let page = self.entries.list(&q).await.map_err(|e| e.to_string())?;
            let total = page.total.unwrap_or(0);
            let items: Vec<PublishedEntry> = page.items.into_iter().map(|(_, v)| v.value).collect();
            if total > u64::try_from(items.len()).unwrap_or(u64::MAX) {
                return Ok(None);
            }
            Ok(Some(items))
        })
    }

    fn tombstones(
        &self,
        feed: FeedId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<Tombstone>, String>> {
        Box::pin(async move {
            let prefix = format!("{feed}/");
            Ok(self
                .tombstones
                .scan(MAX_TOMBSTONES)
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|(k, v)| k.starts_with(&prefix) && v.value.entry.expires > now)
                .map(|(_, v)| v.value)
                .collect())
        })
    }
}

/// The content of a disclosure package, validated.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DisclosureContent {
    /// Reference (the disclosure identifier).
    pub reference: String,
    /// Title.
    pub title: String,
    /// Summary.
    pub summary: String,
    /// Product.
    pub product: String,
    /// Affected builds.
    pub affected_builds: Vec<String>,
    /// Unaffected builds.
    pub unaffected_builds: Vec<String>,
    /// Protocol.
    pub protocol: String,
    /// The request, raw.
    pub request: Vec<u8>,
    /// Lab result.
    pub lab_result: String,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Distinct sources.
    pub sources: u32,
    /// Related identifiers.
    pub related: Vec<String>,
    /// Contact.
    pub contact: String,
}

/// A built package.
#[derive(Clone, Debug, PartialEq)]
pub struct BuiltPackage {
    /// Manifest.
    pub manifest: PackageManifest,
    /// Redactions applied.
    pub redactions: u32,
    /// Title as packaged.
    pub title: String,
    /// Product as packaged.
    pub product: String,
}

/// Builds disclosure packages (implemented by `rsh-publish`, `package::build_disclosure`).
pub trait DisclosurePackager: Send + Sync + 'static {
    /// Builds the package; when `opsec` is given, every text is scrubbed with it.
    fn build<'a>(
        &'a self,
        content: &'a DisclosureContent,
        opsec: Option<&'a OpsecFilter>,
        actor: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<BuiltPackage, String>>;
    /// The bytes of one file of a built package.
    fn file<'a>(
        &'a self,
        reference: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>>;
}

/// Format identifier of disclosure manifests (as `rsh_publish::package::FORMAT`).
pub const PACKAGE_FORMAT: &str = "rshoney-evidence/1";

/// Lossless text form of raw bytes: printable ASCII, tab and line feed kept, everything else
/// as `\xNN`.
pub fn lossless_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e | b'\n' | b'\t' => out.push(char::from(*b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

/// SHA-256 manifest over named files (canonical JSON of the manifest without its own digest).
pub fn manifest_of(
    reference: &str,
    created: Timestamp,
    created_by: &str,
    files: &[(String, String, Vec<u8>, bool)],
) -> PackageManifest {
    let mut m = PackageManifest {
        format: PACKAGE_FORMAT.to_owned(),
        reference: reference.to_owned(),
        created,
        created_by: created_by.to_owned(),
        files: files
            .iter()
            .map(|(name, media, bytes, redacted)| ManifestFile {
                name: name.clone(),
                media_type: media.clone(),
                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                sha256: hex::encode(Sha256::digest(bytes)),
                redacted: *redacted,
            })
            .collect(),
        manifest_sha256: String::new(),
    };
    let canonical = serde_json::to_vec(&m).unwrap_or_default();
    m.manifest_sha256 = hex::encode(Sha256::digest(canonical));
    m
}

/// Most packages kept by [`MemoryDisclosurePackager`].
pub const MAX_PACKAGES: usize = 10_000;

/// In-memory packager: `report.md`, `request.txt`, `details.json` and `custody.json`, with a
/// SHA-256 manifest.
#[derive(Default)]
pub struct MemoryDisclosurePackager {
    files: RwLock<HashMap<String, PackageFiles>>,
}

/// Named files of a package.
type PackageFiles = Vec<(String, Vec<u8>)>;

/// A package of the memory packager.
struct MemoryPackage {
    /// Name, media type, bytes and whether the filter saw them.
    files: Vec<(String, String, Vec<u8>, bool)>,
    manifest: PackageManifest,
    redactions: u32,
    /// The title and product as they read in it.
    title: String,
    product: String,
}

fn memory_package(
    c: &DisclosureContent,
    opsec: Option<&OpsecFilter>,
    actor: &str,
    now: Timestamp,
) -> MemoryPackage {
    let mut redactions = 0u32;
    // One document: what reading it may cost is counted over all its fields.
    let mut session = opsec.map(OpsecFilter::session);
    let mut t = |s: &str| match &mut session {
        Some(f) => {
            let (out, n) = f.scrub(s);
            redactions = redactions.saturating_add(n);
            out
        }
        None => s.to_owned(),
    };
    let list = |v: &[String], t: &mut dyn FnMut(&str) -> String| {
        if v.is_empty() {
            "- none listed\n".to_owned()
        } else {
            v.iter().map(|b| format!("- {}\n", t(b))).collect()
        }
    };
    let title = t(&c.title);
    let product = t(&c.product);
    let summary = t(&c.summary);
    let lab = t(&c.lab_result);
    let contact = t(&c.contact);
    let affected = list(&c.affected_builds, &mut t);
    let unaffected = list(&c.unaffected_builds, &mut t);
    let related = list(&c.related, &mut t);
    let report = format!(
        "# {title}\n\nReference: {}\nProduct: {product}\nProtocol: {}\nFirst seen: {}\n\
         Distinct sources: {}\n\n## Summary\n\n{summary}\n\n## Affected builds\n\n\
         {affected}\n## Unaffected builds\n\n{unaffected}\n## Lab result\n\n{lab}\n\n\
         ## Related identifiers\n\n{related}\n## Contact\n\n{contact}\n",
        c.reference, c.protocol, c.first_seen, c.sources,
    );
    let request_txt = t(&lossless_text(&c.request));
    let details = serde_json::json!({
        "reference": c.reference,
        "product": product,
        "protocol": c.protocol,
        "affected_builds": c.affected_builds.iter().map(|b| t(b)).collect::<Vec<_>>(),
        "unaffected_builds": c.unaffected_builds.iter().map(|b| t(b)).collect::<Vec<_>>(),
        "first_seen": c.first_seen,
        "sources": c.sources,
        "related": c.related.iter().map(|b| t(b)).collect::<Vec<_>>(),
        "request_sha256": hex::encode(Sha256::digest(&c.request)),
        "request_bytes": c.request.len(),
    });
    let custody = serde_json::json!([
        {"at": now, "actor": actor, "action": "packaged",
         "note": if opsec.is_some() { "operational-security filter applied" } else { "internals kept by request" }}
    ]);
    let redacted = opsec.is_some();
    let files: Vec<(String, String, Vec<u8>, bool)> = vec![
        (
            "report.md".into(),
            "text/markdown".into(),
            report.into_bytes(),
            redacted,
        ),
        (
            "request.txt".into(),
            "text/plain".into(),
            request_txt.into_bytes(),
            redacted,
        ),
        (
            "details.json".into(),
            "application/json".into(),
            serde_json::to_vec(&details).unwrap_or_default(),
            redacted,
        ),
        (
            "custody.json".into(),
            "application/json".into(),
            serde_json::to_vec(&custody).unwrap_or_default(),
            false,
        ),
    ];
    let manifest = manifest_of(&c.reference, now, actor, &files);
    MemoryPackage {
        files,
        manifest,
        redactions,
        title,
        product,
    }
}

impl DisclosurePackager for MemoryDisclosurePackager {
    fn build<'a>(
        &'a self,
        c: &'a DisclosureContent,
        opsec: Option<&'a OpsecFilter>,
        actor: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<BuiltPackage, String>> {
        Box::pin(async move {
            let content = c.clone();
            let filter = opsec.cloned();
            let actor = actor.to_owned();
            // Reading every field for what must not leave takes processor time.
            let built = tokio::task::spawn_blocking(move || {
                memory_package(&content, filter.as_ref(), &actor, now)
            })
            .await
            .map_err(|_| "the packager stopped".to_owned())?;
            let mut store = self.files.write();
            if store.len() >= MAX_PACKAGES && !store.contains_key(&c.reference) {
                return Err("package store at capacity".to_owned());
            }
            store.insert(
                c.reference.clone(),
                built.files.into_iter().map(|(n, _, b, _)| (n, b)).collect(),
            );
            Ok(BuiltPackage {
                manifest: built.manifest,
                redactions: built.redactions,
                title: built.title,
                product: built.product,
            })
        })
    }

    fn file<'a>(
        &'a self,
        reference: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>> {
        Box::pin(async move {
            Ok(self
                .files
                .read()
                .get(reference)
                .and_then(|fs| fs.iter().find(|(n, _)| n == name).map(|(_, b)| b.clone())))
        })
    }
}

/// What a channel did.
#[derive(Clone, Debug, PartialEq)]
pub struct DeliveryOutcome {
    /// State.
    pub state: DeliveryState,
    /// Detail.
    pub detail: String,
}

/// Hands an approved disclosure to its recipient (e-mail, CERT portal; implemented over
/// `rsh-publish` sinks).
pub trait DisclosureChannel: Send + Sync + 'static {
    /// Delivers an approved disclosure.
    fn deliver<'a>(&'a self, d: &'a Disclosure) -> BoxFuture<'a, Result<DeliveryOutcome, String>>;
}

/// The default channel: keeps every package inside the organisation and records it.
#[derive(Default)]
pub struct HoldingDisclosureChannel {
    /// Packages handed over (references), in order.
    pub held: RwLock<Vec<String>>,
}

impl DisclosureChannel for HoldingDisclosureChannel {
    fn deliver<'a>(&'a self, d: &'a Disclosure) -> BoxFuture<'a, Result<DeliveryOutcome, String>> {
        Box::pin(async move {
            let mut held = self.held.write();
            if held.len() < MAX_PACKAGES {
                held.push(d.id.to_string());
            }
            Ok(DeliveryOutcome {
                state: DeliveryState::Held,
                detail: "no disclosure channel is configured: the package stays inside the \
                         organisation"
                    .to_owned(),
            })
        })
    }
}
