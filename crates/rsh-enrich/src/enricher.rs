//! [`Enricher`]: turns an address into a [`SourceContext`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture as FBoxFuture;
use ipnet::IpNet;
use parking_lot::RwLock;
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Semaphore;

use crate::cache::{CacheStore, Coalescer, TtlCache};
use crate::context::{
    Depth, Provenance, ProviderFactRecord, ProviderState, ProviderStatus, RdnsStatus, ReverseDns,
    SourceContext, SourceKind,
};
use crate::listfmt::{
    ListFormat, ListLine, ListSource, ParseLimits, lines_holding, load_list_and_text,
};
use crate::lists::{ListClass, ListEngine, ListError, ListHit, ListMatch};
use crate::mmdb::{MmdbConfig, MmdbDatabase, MmdbError};
use crate::prefix::PrefixTable;
use crate::provider::quota::QuotaFile;
use crate::provider::{
    CallOutcome, GuardedProvider, PrivacyConfig, Provider, ProviderAnswer, ProviderError,
    ProviderHealth, ProviderPolicy, SkipReason,
};
use crate::rdns::{NameRule, NameRuleSet, RdnsConfig, Resolver, sanitize_dns_name};
use crate::refresh::{ListFetcher, ListRefresher, RefreshOutcome, RefreshReport, RefreshState};
use crate::retry::{
    RETRY_SNAPSHOT_VERSION, RetryConfig, RetryQueue, RetryRestore, RetrySnapshot, RetryStats,
};
use crate::timeutil;

/// Errors raised while building an [`Enricher`].
#[derive(Debug, thiserror::Error)]
pub enum EnrichError {
    #[error("configuration: {0}")]
    Config(String),
    #[error(transparent)]
    Mmdb(#[from] MmdbError),
    #[error(transparent)]
    List(#[from] ListError),
    #[error(transparent)]
    Provider(#[from] ProviderError),
    #[error("name rules: {0}")]
    Rules(#[from] regex::Error),
}

#[cfg(feature = "http-provider")]
/// A configured HTTP provider with its policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HttpProviderEntry {
    #[serde(flatten)]
    pub config: crate::provider::http::HttpProviderConfig,
    #[serde(default)]
    pub policy: ProviderPolicy,
}

fn default_never_send() -> Vec<ListClass> {
    vec![
        ListClass::OwnNetwork,
        ListClass::OwnTooling,
        ListClass::Internal,
    ]
}

fn default_deadline_ms() -> u64 {
    1_500
}

/// Provider settings common to all providers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProvidersConfig {
    /// Master switch: when false no provider is ever called, whatever its own policy says.
    #[serde(default)]
    pub enabled: bool,
    /// Addresses on a list of one of these classes are never sent to any provider.
    #[serde(default = "default_never_send")]
    pub never_send_classes: Vec<ListClass>,
    /// Further prefixes never sent to any provider.
    #[serde(default)]
    pub never_send: Vec<IpNet>,
    /// Send private, loopback, link-local and other non-public addresses, and addresses
    /// of translation and tunnel prefixes (see [`crate::special`]). Off by default.
    #[serde(default)]
    pub send_non_public: bool,
    /// Send addresses of the documentation ranges. Off by default: they are never real
    /// sources. Tests and demonstrations that use them as stand-ins turn this on.
    #[serde(default)]
    pub send_documentation: bool,
    /// Default deadline of [`Enricher::enrich_full`].
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    /// File that keeps what each provider with a `daily_quota` has used today, so that a
    /// restart does not use it again. One file per process. Without it the counts are lost
    /// with the process.
    #[serde(default)]
    pub quota_file: Option<PathBuf>,
    /// Generic HTTP-JSON providers.
    #[cfg(feature = "http-provider")]
    #[serde(default)]
    pub http: Vec<HttpProviderEntry>,
}

impl Default for ProvidersConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            never_send_classes: default_never_send(),
            never_send: Vec::new(),
            send_non_public: false,
            send_documentation: false,
            deadline_ms: default_deadline_ms(),
            quota_file: None,
            #[cfg(feature = "http-provider")]
            http: Vec::new(),
        }
    }
}

/// In-memory cache sizes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CacheConfig {
    /// Provider answers kept (per provider and address).
    pub provider_capacity: usize,
    /// Reverse-DNS answers kept.
    pub rdns_capacity: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            provider_capacity: 200_000,
            rdns_capacity: 200_000,
        }
    }
}

fn default_reload_secs() -> u64 {
    300
}

/// Enrichment configuration (serde: YAML or JSON).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EnrichConfig {
    #[serde(default)]
    pub databases: Vec<MmdbConfig>,
    /// How often database files are checked for changes.
    #[serde(default = "default_reload_secs")]
    pub database_reload_secs: u64,
    #[serde(default)]
    pub lists: Vec<ListSource>,
    #[serde(default)]
    pub list_limits: ParseLimits,
    #[serde(default)]
    pub name_rules: Vec<NameRule>,
    #[serde(default)]
    pub rdns: RdnsConfig,
    #[serde(default)]
    pub providers: ProvidersConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub privacy: PrivacyConfig,
    /// Retry queue for provider requests skipped by a rate limit, a quota or an open
    /// circuit.
    #[serde(default)]
    pub provider_retry: RetryConfig,
}

impl Default for EnrichConfig {
    fn default() -> Self {
        Self {
            databases: Vec::new(),
            database_reload_secs: default_reload_secs(),
            lists: Vec::new(),
            list_limits: ParseLimits::default(),
            name_rules: Vec::new(),
            rdns: RdnsConfig::default(),
            providers: ProvidersConfig::default(),
            cache: CacheConfig::default(),
            privacy: PrivacyConfig::default(),
            provider_retry: RetryConfig::default(),
        }
    }
}

/// A provider answer with its fetch time, as cached.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct CachedAnswer {
    answer: ProviderAnswer,
    #[serde(with = "time::serde::rfc3339")]
    fetched_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
enum ProviderRun {
    Answer {
        cached: CachedAnswer,
        from_cache: bool,
    },
    Skipped(SkipReason),
    Failed(ProviderError),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RdnsKey {
    ip: IpAddr,
    hint: Option<String>,
}

impl RdnsKey {
    fn store_key(&self) -> String {
        match &self.hint {
            None => format!("rsh-enrich:v1:rdns:{}", self.ip),
            Some(h) => format!("rsh-enrich:v1:rdns-hint:{}:{h}", self.ip),
        }
    }
}

type ProviderKey = (usize, IpAddr);

/// The pairs a retry pass holds. Should the pass be dropped before it has settled them
/// (its task was cancelled), they go back to the queue instead of staying in flight until
/// the process restarts.
struct HeldRetries<'a> {
    inner: &'a Inner,
    pairs: BTreeSet<(usize, IpAddr)>,
}

impl Drop for HeldRetries<'_> {
    fn drop(&mut self) {
        if self.pairs.is_empty() {
            return;
        }
        let now = self.inner.env.monotonic();
        let mut retry = self.inner.retry.lock();
        for &key in &self.pairs {
            retry.release(&self.inner.config.provider_retry, key, now);
        }
    }
}

struct Inner {
    config: EnrichConfig,
    env: Arc<dyn Env>,
    databases: Vec<Arc<MmdbDatabase>>,
    lists: RwLock<Arc<ListEngine>>,
    /// The text of the lists read from files or fetched, by name, for [`Enricher::list_lines`].
    texts: RwLock<BTreeMap<String, ListText>>,
    never_send: PrefixTable<()>,
    rules: NameRuleSet,
    resolver: Option<Arc<dyn Resolver>>,
    rdns_permits: Arc<Semaphore>,
    providers: Vec<Arc<GuardedProvider>>,
    provider_cache: TtlCache<ProviderKey, CachedAnswer>,
    rdns_cache: TtlCache<RdnsKey, Arc<ReverseDns>>,
    store: Option<Arc<dyn CacheStore>>,
    provider_inflight: Arc<Coalescer<ProviderKey, Arc<ProviderRun>>>,
    rdns_inflight: Arc<Coalescer<RdnsKey, Arc<ReverseDns>>>,
    retry: parking_lot::Mutex<RetryQueue>,
    refresher: ListRefresher,
}

/// A list as its source wrote it.
#[derive(Clone)]
struct ListText {
    format: ListFormat,
    text: Arc<str>,
}

/// Builds an [`Enricher`] from configuration plus injected components.
pub struct EnricherBuilder {
    config: EnrichConfig,
    env: Arc<dyn Env>,
    databases: Vec<Arc<MmdbDatabase>>,
    lists: Vec<crate::lists::NetList>,
    texts: BTreeMap<String, ListText>,
    engine: Option<ListEngine>,
    resolver: Option<Arc<dyn Resolver>>,
    providers: Vec<(Arc<dyn Provider>, ProviderPolicy)>,
    store: Option<Arc<dyn CacheStore>>,
}

impl EnricherBuilder {
    /// Adds an opened database (in addition to those in configuration).
    pub fn database(mut self, db: Arc<MmdbDatabase>) -> Self {
        self.databases.push(db);
        self
    }

    /// Adds a list (merged with lists from configuration into one engine).
    pub fn list(mut self, list: crate::lists::NetList) -> Self {
        self.lists.push(list);
        self
    }

    /// Uses a prebuilt list engine instead of building one from lists.
    pub fn list_engine(mut self, engine: ListEngine) -> Self {
        self.engine = Some(engine);
        self
    }

    /// Enables reverse DNS through `resolver` (subject to `rdns.enabled`).
    pub fn resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Adds a provider with its policy.
    pub fn provider(mut self, provider: Arc<dyn Provider>, policy: ProviderPolicy) -> Self {
        self.providers.push((provider, policy));
        self
    }

    /// Adds an external cache consulted before providers and reverse DNS.
    pub fn cache_store(mut self, store: Arc<dyn CacheStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Opens the databases, reads the list files and builds the HTTP providers named in the
    /// configuration. Blocking I/O.
    pub fn load_configured(mut self) -> Result<Self, EnrichError> {
        for db in &self.config.databases {
            self.databases
                .push(Arc::new(MmdbDatabase::open(db.clone())?));
        }
        for source in &self.config.lists {
            let (list, report, text) = load_list_and_text(source, &self.config.list_limits)?;
            if u64::try_from(text.len()).unwrap_or(u64::MAX) <= source.keep_lines_bytes {
                let kept = ListText {
                    format: source.format,
                    text: text.into(),
                };
                self.texts.insert(source.meta.name.clone(), kept);
            }
            if report.issue_count > 0 {
                tracing::warn!(list = %source.meta.name, issues = report.issue_count, "list has invalid lines");
            }
            self.lists.push(list);
        }
        #[cfg(feature = "http-provider")]
        for entry in &self.config.providers.http {
            let p = crate::provider::http::HttpJsonProvider::new(
                entry.config.clone(),
                &self.config.privacy,
            )?;
            self.providers.push((Arc::new(p), entry.policy.clone()));
        }
        Ok(self)
    }

    /// Builds the enricher.
    pub fn build(self) -> Result<Enricher, EnrichError> {
        let engine = match self.engine {
            Some(e) if self.lists.is_empty() => e,
            Some(_) => {
                return Err(EnrichError::Config(
                    "give either a list engine or lists, not both".into(),
                ));
            }
            None => ListEngine::build(self.lists)?,
        };
        let mut names = std::collections::HashSet::new();
        for (p, policy) in &self.providers {
            policy.validate()?;
            if !names.insert(p.name().to_owned()) {
                return Err(EnrichError::Config(format!(
                    "duplicate provider name {:?}",
                    p.name()
                )));
            }
        }
        let rules = NameRuleSet::new(self.config.name_rules.clone())?;
        let never_send = PrefixTable::build(
            self.config.providers.never_send.iter().map(|n| (*n, ())),
            |_, _| {},
        )
        .map_err(|e| EnrichError::Config(e.to_string()))?;
        let env = self.env;
        let quota_file = match &self.config.providers.quota_file {
            Some(path) => Some(Arc::new(QuotaFile::open(path).map_err(|e| {
                EnrichError::Config(format!(
                    "provider quota file {}: {e} (delete it to count from zero)",
                    path.display()
                ))
            })?)),
            None => None,
        };
        let providers = self
            .providers
            .into_iter()
            .map(|(p, policy)| {
                Arc::new(GuardedProvider::new(
                    p,
                    policy,
                    Arc::clone(&env),
                    quota_file.clone(),
                ))
            })
            .collect();
        let config = self.config;
        let refresher = ListRefresher::new(
            &config.lists,
            config.list_limits.clone(),
            timeutil::now(env.as_ref()).unix_timestamp(),
        )
        .map_err(EnrichError::Config)?;
        Ok(Enricher {
            inner: Arc::new(Inner {
                retry: parking_lot::Mutex::new(RetryQueue::default()),
                refresher,
                rdns_permits: Arc::new(Semaphore::new(config.rdns.max_concurrent.max(1))),
                provider_cache: TtlCache::new(config.cache.provider_capacity, Arc::clone(&env)),
                rdns_cache: TtlCache::new(config.cache.rdns_capacity, Arc::clone(&env)),
                config,
                env,
                databases: self.databases,
                lists: RwLock::new(Arc::new(engine)),
                texts: RwLock::new(self.texts),
                never_send,
                rules,
                resolver: self.resolver,
                providers,
                store: self.store,
                provider_inflight: Arc::new(Coalescer::new()),
                rdns_inflight: Arc::new(Coalescer::new()),
            }),
        })
    }
}

/// Enriches source addresses. Cheap to clone; share one per process.
#[derive(Clone)]
pub struct Enricher {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Enricher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enricher")
            .field("databases", &self.inner.databases.len())
            .field("providers", &self.inner.providers.len())
            .finish_non_exhaustive()
    }
}

fn match_detail(hit: &ListHit) -> String {
    match &hit.matched {
        ListMatch::Prefix { prefix } => prefix.to_string(),
        ListMatch::Asn { asn } => format!("AS{asn}"),
    }
}

impl Enricher {
    /// Starts building an enricher.
    pub fn builder(config: EnrichConfig, env: Arc<dyn Env>) -> EnricherBuilder {
        EnricherBuilder {
            config,
            env,
            databases: Vec::new(),
            lists: Vec::new(),
            texts: BTreeMap::new(),
            engine: None,
            resolver: None,
            providers: Vec::new(),
            store: None,
        }
    }

    /// The configuration.
    pub fn config(&self) -> &EnrichConfig {
        &self.inner.config
    }

    /// The current list snapshot.
    pub fn lists(&self) -> Arc<ListEngine> {
        Arc::clone(&self.inner.lists.read())
    }

    /// Replaces the list snapshot with one the caller built. The source lines kept for the
    /// old one are dropped.
    pub fn replace_lists(&self, engine: ListEngine) {
        let mut texts = self.inner.texts.write();
        *self.inner.lists.write() = Arc::new(engine);
        texts.clear();
    }

    /// The lines behind the list matches of `ip`, as the lists' sources wrote them (comments,
    /// ranges and all), at most `max` per list. Only lists read from a file or fetched, and
    /// no larger than their `keep_lines_bytes`, have them. Reads each matching list's text:
    /// for an analyst looking at one address, not for every event.
    pub fn list_lines(&self, ip: IpAddr, max: usize) -> Vec<ListLine> {
        let asn = self.enrich_fast(ip, None).network.and_then(|n| n.asn);
        let lists = self.lists();
        let texts = self.inner.texts.read().clone();
        let mut out: Vec<ListLine> = lists
            .lookup(ip, asn)
            .into_iter()
            .filter_map(|hit| {
                let kept = texts.get(&hit.list)?;
                let wanted = match hit.matched {
                    ListMatch::Asn { asn } => Some(asn),
                    ListMatch::Prefix { .. } => asn,
                };
                let found = lines_holding(
                    &kept.text,
                    kept.format,
                    &self.inner.config.list_limits,
                    ip,
                    wanted,
                    max,
                );
                Some(found.into_iter().map(move |(line, text)| ListLine {
                    list: hit.list.clone(),
                    line,
                    text,
                }))
            })
            .flatten()
            .collect();
        // By list and line; a list matched both ways names a line once.
        out.sort_by(|a, b| (&a.list, a.line).cmp(&(&b.list, b.line)));
        out.dedup();
        out
    }

    /// Health counters of each provider.
    pub fn provider_health(&self) -> Vec<ProviderHealth> {
        self.inner.providers.iter().map(|p| p.health()).collect()
    }

    /// Checks every database file and reloads those that changed. Blocking I/O.
    pub fn reload_databases(&self) -> Vec<(String, Result<bool, MmdbError>)> {
        self.inner
            .databases
            .iter()
            .map(|db| (db.config().name.clone(), db.reload_if_changed()))
            .collect()
    }

    /// Checks the database files every `database_reload_secs` and reloads those that
    /// changed. Requires a Tokio runtime.
    pub fn spawn_database_reloader(&self) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        let every = Duration::from_secs(self.inner.config.database_reload_secs.max(1));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let t = this.clone();
                if let Ok(results) = tokio::task::spawn_blocking(move || t.reload_databases()).await
                {
                    for (name, r) in results {
                        if let Err(e) = r {
                            tracing::warn!(database = %name, error = %e, "reload failed; keeping previous content");
                        }
                    }
                }
            }
        })
    }

    /// Replays the provider requests of the retry queue that are due (see [`crate::retry`]).
    /// Returns how many were started. Requires a Tokio runtime.
    pub async fn retry_provider_requests(&self) -> usize {
        let cfg = &self.inner.config.provider_retry;
        let now = self.inner.env.monotonic();
        let mut budget: Vec<u64> = self
            .inner
            .providers
            .iter()
            .map(|p| p.admissible())
            .collect();
        let due = self.inner.retry.lock().take_due(cfg, now, &mut budget);
        let n = due.len();
        let mut held = HeldRetries {
            inner: &self.inner,
            pairs: due.iter().copied().collect(),
        };
        let mut runs = Vec::with_capacity(n);
        for (idx, ip) in due {
            let gate = self.provider_permission(ip);
            let gated = gate.is_err();
            runs.push(
                self.provider_lookup(idx, ip, gate)
                    .map(move |run| (idx, ip, gated, run)),
            );
        }
        for (idx, ip, gated, run) in futures::future::join_all(runs).await {
            let refused = matches!(
                run.as_ref(),
                ProviderRun::Skipped(
                    SkipReason::RateLimited | SkipReason::QuotaExhausted | SkipReason::CircuitOpen
                )
            ) && !gated;
            held.pairs.remove(&(idx, ip));
            let mut retry = self.inner.retry.lock();
            if refused {
                // Already rescheduled when the lookup queued it again; put back otherwise.
                retry.release(cfg, (idx, ip), self.inner.env.monotonic());
            } else {
                retry.done((idx, ip), gated);
            }
        }
        n
    }

    /// Runs [`Enricher::retry_provider_requests`] every `provider_retry.interval_ms`.
    /// Requires a Tokio runtime.
    pub fn spawn_provider_retry(&self) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        let every = Duration::from_millis(self.inner.config.provider_retry.interval_ms.max(10));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let _ = this.retry_provider_requests().await;
            }
        })
    }

    /// Counters of the provider retry queue.
    pub fn provider_retry_stats(&self) -> RetryStats {
        self.inner.retry.lock().stats()
    }

    /// Provider requests waiting in the retry queue.
    pub fn pending_provider_retries(&self) -> usize {
        self.inner.retry.lock().len()
    }

    /// The provider retry queue, to be kept across a restart (see [`crate::retry`]).
    pub fn provider_retry_snapshot(&self) -> RetrySnapshot {
        let names: Vec<&str> = self.inner.providers.iter().map(|p| p.name()).collect();
        let env = self.inner.env.as_ref();
        self.inner
            .retry
            .lock()
            .snapshot(&names, env.monotonic(), unix_time(env))
    }

    /// Queues the pairs of a snapshot taken by [`Enricher::provider_retry_snapshot`], keeping
    /// those already queued. Call at start-up, before the retry task. A snapshot of another
    /// format version is refused and changes nothing.
    pub fn restore_provider_retries(
        &self,
        snapshot: &RetrySnapshot,
    ) -> Result<RetryRestore, EnrichError> {
        if snapshot.version != RETRY_SNAPSHOT_VERSION {
            return Err(EnrichError::Config(format!(
                "retry snapshot version {} (expected {RETRY_SNAPSHOT_VERSION})",
                snapshot.version
            )));
        }
        let env = self.inner.env.as_ref();
        let index = |name: &str| {
            self.inner
                .providers
                .iter()
                .position(|p| p.name() == name && p.policy().enabled)
        };
        Ok(self.inner.retry.lock().restore(
            &self.inner.config.provider_retry,
            snapshot,
            index,
            env.monotonic(),
            unix_time(env),
        ))
    }

    /// Refreshes the lists whose refresh is due, through `fetcher` (see [`crate::refresh`]),
    /// and swaps the list snapshot when any changed. Parsing and persisting run on the
    /// blocking pool. Requires a Tokio runtime.
    pub async fn refresh_lists(&self, fetcher: &dyn ListFetcher) -> Vec<RefreshReport> {
        let now = timeutil::now(self.inner.env.as_ref()).unix_timestamp();
        let due = self.inner.refresher.due(now);
        if due.is_empty() {
            return Vec::new();
        }
        let mut results = Vec::with_capacity(due.len());
        for req in &due {
            let r = fetcher.fetch(req).await;
            let r = match r {
                Ok(crate::refresh::FetchResponse::Content { body, .. })
                    if u64::try_from(body.len()).unwrap_or(u64::MAX) > req.max_bytes =>
                {
                    Err(crate::refresh::FetchError::TooLarge(req.max_bytes))
                }
                other => other,
            };
            let random = u64::from_le_bytes(rsh_base::random_array::<8>(self.inner.env.as_ref()));
            results.push((req.list.clone(), r, random));
        }
        let inner = Arc::clone(&self.inner);
        let engine = self.lists();
        let done = tokio::task::spawn_blocking(move || {
            let mut lists = engine.to_lists();
            // The text of each list that changed; `None`: it is too large to keep.
            let mut texts: Vec<(String, Option<ListText>)> = Vec::new();
            let mut reports = Vec::new();
            let mut changed = false;
            for (name, result, random) in results {
                let current = lists.iter().find(|l| l.meta.name == name);
                let (mut report, accepted) =
                    inner.refresher.complete(&name, result, current, now, random);
                if let Some(acc) = accepted {
                    if let (Some(bytes), Some(src)) = (&acc.persist, inner.refresher.source(&name))
                    {
                        let ok = crate::refresh::persist(&src.path, bytes).is_ok();
                        if !ok {
                            tracing::warn!(list = %name, "refreshed list could not be written to its path");
                        }
                        if let RefreshOutcome::Updated { persisted, .. } = &mut report.outcome {
                            *persisted = ok;
                        }
                    }
                    if let Some(src) = inner.refresher.source(&name) {
                        let kept = acc.text.map(|t| ListText {
                            format: src.format,
                            text: t.into(),
                        });
                        texts.push((name.clone(), kept));
                    }
                    match lists.iter_mut().find(|l| l.meta.name == name) {
                        Some(slot) => *slot = acc.list,
                        None => lists.push(acc.list),
                    }
                    changed = true;
                }
                reports.push(report);
            }
            let engine = if changed {
                match ListEngine::build(lists) {
                    Ok(e) => Some(e),
                    Err(e) => {
                        tracing::warn!(error = %e, "list snapshot rebuild failed; keeping the previous one");
                        None
                    }
                }
            } else {
                None
            };
            (reports, engine, texts)
        })
        .await;
        match done {
            Ok((reports, engine, changed_texts)) => {
                if let Some(e) = engine {
                    let mut texts = self.inner.texts.write();
                    *self.inner.lists.write() = Arc::new(e);
                    for (name, kept) in changed_texts {
                        match kept {
                            Some(kept) => texts.insert(name, kept),
                            None => texts.remove(&name),
                        };
                    }
                }
                for r in &reports {
                    if let RefreshOutcome::Rejected { reason } = &r.outcome {
                        tracing::warn!(list = %r.list, %reason, "refreshed list refused");
                    }
                    if let RefreshOutcome::Failed { error } = &r.outcome {
                        tracing::warn!(list = %r.list, %error, "list refresh failed");
                    }
                }
                reports
            }
            Err(_) => Vec::new(),
        }
    }

    /// Runs [`Enricher::refresh_lists`] whenever a refresh is due (checked at least every
    /// hour). Requires a Tokio runtime.
    pub fn spawn_list_refresher(
        &self,
        fetcher: Arc<dyn ListFetcher>,
    ) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let _ = this.refresh_lists(fetcher.as_ref()).await;
                let now = timeutil::now(this.inner.env.as_ref()).unix_timestamp();
                let wait = this
                    .inner
                    .refresher
                    .next_due()
                    .map_or(3_600, |t| t.saturating_sub(now).clamp(1, 3_600));
                tokio::time::sleep(Duration::from_secs(u64::try_from(wait).unwrap_or(1))).await;
            }
        })
    }

    /// The refresh state of each scheduled list (validators, schedule), to save.
    pub fn list_refresh_states(&self) -> Vec<RefreshState> {
        self.inner.refresher.states()
    }

    /// Restores refresh states saved by [`Enricher::list_refresh_states`].
    pub fn restore_list_refresh_states(&self, states: Vec<RefreshState>) {
        self.inner.refresher.restore_states(states);
    }

    /// What local databases, lists and caches know, without any network I/O. Never blocks.
    pub fn enrich_fast(&self, ip: IpAddr, rdns_hint: Option<&str>) -> SourceContext {
        let ip = ip.to_canonical();
        let now = timeutil::now(self.inner.env.as_ref());
        let mut ctx = SourceContext::new(ip, now, Depth::Fast);
        self.apply_local(&mut ctx);

        let key = RdnsKey {
            ip,
            hint: rdns_hint.and_then(sanitize_dns_name),
        };
        match self.inner.rdns_cache.get(&key) {
            Some(r) => self.apply_rdns(&mut ctx, &r),
            None => self.apply_hint_only(&mut ctx, key.hint),
        }

        let gate = self.provider_gate(&ctx);
        for (i, p) in self.inner.providers.iter().enumerate() {
            let state = match &gate {
                Err(reason) => ProviderState::Skipped {
                    reason: reason.clone(),
                },
                Ok(()) => match self.inner.provider_cache.get(&(i, ip)) {
                    Some(cached) => {
                        self.apply_answer(&mut ctx, p.name(), &cached, true);
                        continue;
                    }
                    None if self.inner.provider_inflight.is_in_flight(&(i, ip)) => {
                        ProviderState::Pending
                    }
                    None => ProviderState::NotFetched,
                },
            };
            ctx.provider_status.push(ProviderStatus {
                provider: p.name().to_owned(),
                state,
            });
        }
        ctx
    }

    /// Full enrichment with the configured default deadline.
    pub async fn enrich_full(&self, ip: IpAddr, rdns_hint: Option<&str>) -> SourceContext {
        let deadline = Duration::from_millis(self.inner.config.providers.deadline_ms);
        self.enrich_full_within(ip, rdns_hint, deadline).await
    }

    /// Local enrichment plus reverse DNS and providers, waiting at most `deadline` for them.
    /// Lookups that miss the deadline keep running and fill the cache for later calls; their
    /// status is [`ProviderState::Pending`]. Concurrent calls for one address share lookups.
    pub async fn enrich_full_within(
        &self,
        ip: IpAddr,
        rdns_hint: Option<&str>,
        deadline: Duration,
    ) -> SourceContext {
        let ip = ip.to_canonical();
        let now = timeutil::now(self.inner.env.as_ref());
        let mut ctx = SourceContext::new(ip, now, Depth::Full);
        self.apply_local(&mut ctx);
        // A configured deadline may be absurdly large; never overflow the clock.
        let start = tokio::time::Instant::now();
        let until = start
            .checked_add(deadline)
            .unwrap_or_else(|| start + Duration::from_secs(365 * 86_400));

        let hint = rdns_hint.and_then(sanitize_dns_name);
        let rdns_fut = self.rdns_lookup(ip, hint.clone());
        let gate = self.provider_gate(&ctx);
        let provider_futs: Vec<_> = (0..self.inner.providers.len())
            .map(|i| tokio::time::timeout_at(until, self.provider_lookup(i, ip, gate.clone())))
            .collect();
        let (rdns, runs) = futures::future::join(
            tokio::time::timeout_at(until, rdns_fut),
            futures::future::join_all(provider_futs),
        )
        .await;

        match rdns {
            Ok(Some(r)) => self.apply_rdns(&mut ctx, &r),
            _ => self.apply_hint_only(&mut ctx, hint),
        }
        for (p, run) in self.inner.providers.iter().zip(runs) {
            let state = match run {
                Err(_) => ProviderState::Pending,
                Ok(run) => match run.as_ref() {
                    ProviderRun::Answer { cached, from_cache } => {
                        self.apply_answer(&mut ctx, p.name(), cached, *from_cache);
                        continue;
                    }
                    ProviderRun::Skipped(reason) => ProviderState::Skipped {
                        reason: reason.clone(),
                    },
                    ProviderRun::Failed(e) => ProviderState::Failed {
                        error: e.to_string(),
                    },
                },
            };
            ctx.provider_status.push(ProviderStatus {
                provider: p.name().to_owned(),
                state,
            });
        }
        ctx
    }

    /// Starts reverse-DNS and provider lookups in the background so a later
    /// [`Enricher::enrich_fast`] finds them cached. Returns false outside a Tokio runtime.
    pub fn prefetch(&self, ip: IpAddr, rdns_hint: Option<&str>) -> bool {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let this = self.clone();
        let hint = rdns_hint.map(str::to_owned);
        handle.spawn(async move {
            let _ = this
                .enrich_full_within(ip, hint.as_deref(), Duration::from_secs(600))
                .await;
        });
        true
    }

    /// Whether `ip` may be sent to providers, and if not, why.
    pub fn provider_permission(&self, ip: IpAddr) -> Result<(), SkipReason> {
        let now = timeutil::now(self.inner.env.as_ref());
        let mut ctx = SourceContext::new(ip.to_canonical(), now, Depth::Fast);
        self.apply_local(&mut ctx);
        self.provider_gate(&ctx)
    }

    fn provider_gate(&self, ctx: &SourceContext) -> Result<(), SkipReason> {
        let cfg = &self.inner.config.providers;
        // Deny-lists first: they are the safety property, so they win over every other reason.
        if let Some(hit) = ctx
            .list_hits
            .iter()
            .find(|h| cfg.never_send_classes.contains(&h.class))
        {
            return Err(SkipReason::DenyListed {
                list: hit.list.clone(),
            });
        }
        if let Some(m) = self.inner.never_send.longest_match(ctx.ip) {
            return Err(SkipReason::DenyListed {
                list: format!("never_send:{}", m.prefix),
            });
        }
        if !cfg.send_non_public && crate::special::non_public_range(ctx.ip).is_some() {
            return Err(SkipReason::NonPublic);
        }
        if !cfg.enabled {
            return Err(SkipReason::Disabled);
        }
        // Translation, tunnel and documentation ranges: not internal, but not to be told.
        if !cfg.send_non_public
            && crate::special::withheld_range(ctx.ip, cfg.send_documentation).is_some()
        {
            return Err(SkipReason::NonPublic);
        }
        Ok(())
    }

    fn apply_local(&self, ctx: &mut SourceContext) {
        let now = ctx.enriched_at;
        let ip = ctx.ip;
        if let Some(range) = crate::special::non_public_range(ip) {
            let prov = Provenance::new(SourceKind::Builtin, "special-purpose-ranges", None, now);
            ctx.add_class(ListClass::Internal, prov, range.to_string());
        }

        let mut asn = None;
        for db in &self.inner.databases {
            let record = match db.lookup(ip) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                Err(e) => {
                    tracing::debug!(database = %db.config().name, error = %e, "lookup failed");
                    continue;
                }
            };
            let info = db.info();
            let prov =
                Provenance::new(SourceKind::Database, &info.name, Some(info.build_time), now);
            if let Some(g) = record.geo {
                let geo = ctx.geo.get_or_insert_with(Default::default);
                let mut fields: Vec<&str> = Vec::new();
                macro_rules! merge {
                    ($($f:ident),*) => {$(
                        if geo.$f.is_none() && g.$f.is_some() {
                            geo.$f = g.$f.clone();
                            fields.push(concat!("geo.", stringify!($f)));
                        }
                    )*};
                }
                merge!(
                    country_iso,
                    country_name,
                    region_iso,
                    region_name,
                    city,
                    latitude,
                    longitude,
                    accuracy_radius_km
                );
                for f in fields {
                    ctx.set_provenance(f, &prov);
                }
            }
            if let Some(o) = record.owner {
                let owner = ctx.network.get_or_insert_with(Default::default);
                let mut fields: Vec<&str> = Vec::new();
                if owner.asn.is_none() && o.asn.is_some() {
                    owner.asn = o.asn;
                    fields.push("network.asn");
                }
                if owner.organisation.is_none() && o.organisation.is_some() {
                    owner.organisation = o.organisation;
                    fields.push("network.organisation");
                }
                if owner.prefix.is_none() && o.prefix.is_some() {
                    owner.prefix = o.prefix;
                    fields.push("network.prefix");
                }
                asn = owner.asn;
                for f in fields {
                    ctx.set_provenance(f, &prov);
                }
            }
            for (class, path) in record.classes {
                ctx.add_class(class, prov.clone(), path);
            }
        }

        let hits = self.lists().lookup(ip, asn);
        for h in &hits {
            if h.class == ListClass::Allow {
                ctx.allow_list.push(h.clone());
            } else {
                let prov = Provenance::new(SourceKind::List, &h.list, h.updated_at, now);
                ctx.add_class(h.class, prov, match_detail(h));
            }
        }
        if let Some(first) = ctx.allow_list.first() {
            let prov = Provenance::new(SourceKind::List, &first.list, first.updated_at, now);
            ctx.set_provenance("allow_list", &prov);
        }
        ctx.list_hits = hits;
    }

    fn apply_rdns(&self, ctx: &mut SourceContext, r: &ReverseDns) {
        let now = ctx.enriched_at;
        if r.name.is_some() {
            let kind = if r.from_hint {
                SourceKind::Hint
            } else {
                SourceKind::ReverseDns
            };
            let prov = Provenance::new(kind, "reverse-dns", r.resolved_at, now);
            ctx.set_provenance("reverse_dns.name", &prov);
        }
        for hit in self.inner.rules.apply(r) {
            let prov = Provenance::new(SourceKind::NameRule, &hit.rule, r.resolved_at, now);
            let detail = match &hit.label {
                Some(l) => format!("{} ({l})", hit.name),
                None => hit.name.clone(),
            };
            ctx.add_class(hit.class, prov, detail);
        }
        ctx.reverse_dns = Some(r.clone());
    }

    fn apply_hint_only(&self, ctx: &mut SourceContext, hint: Option<String>) {
        let Some(name) = hint else {
            return;
        };
        let r = ReverseDns {
            name: Some(name),
            forward_confirmed: false,
            other_names: Vec::new(),
            rejected_names: Vec::new(),
            status: RdnsStatus::NotLookedUp,
            from_hint: true,
            resolved_at: None,
        };
        self.apply_rdns(ctx, &r);
    }

    fn apply_answer(
        &self,
        ctx: &mut SourceContext,
        name: &str,
        cached: &CachedAnswer,
        from_cache: bool,
    ) {
        let now = ctx.enriched_at;
        let prov = Provenance::new(SourceKind::Provider, name, Some(cached.fetched_at), now);
        let state = match &cached.answer {
            ProviderAnswer::Found { facts } => {
                for class in &facts.classes {
                    ctx.add_class(*class, prov.clone(), format!("asserted by {name}"));
                }
                ctx.set_provenance(&format!("provider_facts.{name}"), &prov);
                ctx.provider_facts.push(ProviderFactRecord {
                    provider: name.to_owned(),
                    facts: facts.clone(),
                    provenance: prov,
                    from_cache,
                });
                ProviderState::Found {
                    from_cache,
                    fetched_at: cached.fetched_at,
                }
            }
            ProviderAnswer::NotFound => ProviderState::NotFound {
                from_cache,
                fetched_at: cached.fetched_at,
            },
        };
        ctx.provider_status.push(ProviderStatus {
            provider: name.to_owned(),
            state,
        });
    }

    fn rdns_lookup(
        &self,
        ip: IpAddr,
        hint: Option<String>,
    ) -> FBoxFuture<'static, Option<Arc<ReverseDns>>> {
        let inner = &self.inner;
        let Some(resolver) = inner.resolver.clone() else {
            return futures::future::ready(None).boxed();
        };
        if !inner.config.rdns.enabled {
            return futures::future::ready(None).boxed();
        }
        let key = RdnsKey { ip, hint };
        if let Some(r) = inner.rdns_cache.get(&key) {
            return futures::future::ready(Some(r)).boxed();
        }
        let task_inner = Arc::clone(inner);
        let task_key = key.clone();
        inner
            .rdns_inflight
            .run(key, move || async move {
                let inner = task_inner;
                let key = task_key;
                let store_key = key.store_key();
                if let Some(r) = inner.store_get::<ReverseDns>(&store_key).await {
                    let ttl = remaining(
                        inner.config.rdns.ttl_for(r.status),
                        r.resolved_at,
                        inner.env.as_ref(),
                    );
                    let r = Arc::new(r);
                    inner.rdns_cache.insert(key, Arc::clone(&r), ttl);
                    return r;
                }
                let _permit = Arc::clone(&inner.rdns_permits).acquire_owned().await.ok();
                let r = crate::rdns::resolve(
                    resolver.as_ref(),
                    &inner.config.rdns,
                    inner.env.as_ref(),
                    key.ip,
                    key.hint.as_deref(),
                )
                .await;
                let ttl = inner.config.rdns.ttl_for(r.status);
                inner.store_put(&store_key, &r, ttl).await;
                let r = Arc::new(r);
                inner.rdns_cache.insert(key, Arc::clone(&r), ttl);
                r
            })
            .boxed()
    }

    fn provider_lookup(
        &self,
        idx: usize,
        ip: IpAddr,
        gate: Result<(), SkipReason>,
    ) -> FBoxFuture<'static, Arc<ProviderRun>> {
        if let Err(reason) = gate {
            return futures::future::ready(Arc::new(ProviderRun::Skipped(reason))).boxed();
        }
        let inner = &self.inner;
        if let Some(cached) = inner.provider_cache.get(&(idx, ip)) {
            return futures::future::ready(Arc::new(ProviderRun::Answer {
                cached,
                from_cache: true,
            }))
            .boxed();
        }
        let task_inner = Arc::clone(inner);
        inner
            .provider_inflight
            .run((idx, ip), move || async move {
                task_inner.fetch_provider(idx, ip).await
            })
            .map(|r| {
                r.unwrap_or_else(|| {
                    Arc::new(ProviderRun::Failed(ProviderError::Transport(
                        "lookup task did not complete".into(),
                    )))
                })
            })
            .boxed()
    }
}

/// Wall-clock time since the Unix epoch (zero before it).
fn unix_time(env: &dyn Env) -> Duration {
    env.now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// Lifetime left of a cached fact fetched at `at`.
fn remaining(ttl: Duration, at: Option<OffsetDateTime>, env: &dyn Env) -> Duration {
    let age = at
        .and_then(|t| timeutil::age_secs(timeutil::now(env), t))
        .unwrap_or(0);
    ttl.saturating_sub(Duration::from_secs(age))
}

impl Inner {
    async fn store_get<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        let store = self.store.as_ref()?;
        match store.get(key).await {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).ok(),
            Ok(None) => None,
            Err(e) => {
                tracing::debug!(error = %e, "external cache read failed");
                None
            }
        }
    }

    async fn store_put<T: Serialize>(&self, key: &str, value: &T, ttl: Duration) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        if ttl.is_zero() {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec(value)
            && let Err(e) = store.put(key, bytes, ttl).await
        {
            tracing::debug!(error = %e, "external cache write failed");
        }
    }

    async fn fetch_provider(&self, idx: usize, ip: IpAddr) -> Arc<ProviderRun> {
        let Some(p) = self.providers.get(idx) else {
            return Arc::new(ProviderRun::Failed(ProviderError::Config(
                "unknown provider".into(),
            )));
        };
        let store_key = format!("rsh-enrich:v1:provider:{}:{ip}", p.name());
        if let Some(cached) = self.store_get::<CachedAnswer>(&store_key).await {
            let ttl = remaining(
                p.policy().ttl_for(&cached.answer),
                Some(cached.fetched_at),
                self.env.as_ref(),
            );
            if !ttl.is_zero() {
                self.provider_cache.insert((idx, ip), cached.clone(), ttl);
                return Arc::new(ProviderRun::Answer {
                    cached,
                    from_cache: true,
                });
            }
        }
        match p.call(ip).await {
            CallOutcome::Answer(answer) => {
                let ttl = p.policy().ttl_for(&answer);
                let cached = CachedAnswer {
                    answer,
                    fetched_at: timeutil::now(self.env.as_ref()),
                };
                self.provider_cache.insert((idx, ip), cached.clone(), ttl);
                self.store_put(&store_key, &cached, ttl).await;
                Arc::new(ProviderRun::Answer {
                    cached,
                    from_cache: false,
                })
            }
            CallOutcome::Skipped(reason) => {
                self.queue_retry(idx, ip, &reason);
                Arc::new(ProviderRun::Skipped(reason))
            }
            CallOutcome::Failed(e) => Arc::new(ProviderRun::Failed(e)),
        }
    }

    /// Queues a request skipped by a rate limit, a quota or an open circuit for a later
    /// retry.
    fn queue_retry(&self, idx: usize, ip: IpAddr, reason: &SkipReason) {
        let Some(p) = self.providers.get(idx) else {
            return;
        };
        let now = self.env.monotonic();
        let wait = match reason {
            SkipReason::RateLimited => {
                let rate = p.policy().rate_per_sec;
                if rate.is_finite() && rate > 0.0 {
                    Duration::try_from_secs_f64(1.0 / rate).unwrap_or(Duration::from_secs(3_600))
                } else {
                    Duration::from_secs(3_600)
                }
            }
            SkipReason::QuotaExhausted => {
                let secs = rsh_base::unix_seconds(self.env.as_ref());
                Duration::from_secs(86_400u64.saturating_sub(secs % 86_400).max(1))
            }
            // Until the circuit lets one call through; `min_delay_ms` applies while that
            // call is out.
            SkipReason::CircuitOpen => p.circuit_wait().unwrap_or_default(),
            _ => return,
        };
        self.retry.lock().skipped(
            &self.config.provider_retry,
            (idx, ip),
            now,
            now.saturating_add(wait),
        );
    }
}
