//! The organisation's exposure, as the alert stage sees it (docs/06 §4.4).
//!
//! rsh-api keeps one document per vulnerability in the actor-state store, namespace
//! [`ESTATE_NAMESPACE`], key the upper-case identifier: whether some asset runs an affected
//! product, how many run an affected version, how many of those face the internet. A flaw its
//! inventory cannot answer for has **no** document, which is not the same as "we do not run
//! it". The stage reads the documents of the flaws an item's documents name and writes what
//! it found under `rshoney.estate`:
//!
//! * `correlation`: `run`, `not_run` or `unknown`;
//! * `product_run`: present only when known (`true` when any flaw's product is run, `false`
//!   only when every flaw named has a document saying so);
//! * `exposed_assets`, `internet_facing_assets`: present only with `product_run`, the largest
//!   count among the flaws whose product is run (0 when none is).
//!
//! An answer is cached for `cache_ttl_secs`, so a changed import reaches the alerts that late.
//! A store that does not answer within `timeout_ms` makes the flaw unknown and is not asked
//! again for a few seconds, so an outage cannot hold the pipeline.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_core::ports::ActorStateStore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Namespace of the exposure documents (written by rsh-api).
pub const ESTATE_NAMESPACE: &str = "estate_exposure";

/// Flaws of one document that are looked up; a document naming more is answered as unknown
/// unless one of those looked up is run.
const MAX_PER_DOCUMENT: usize = 16;
/// Flaws looked up for one item.
const MAX_PER_ITEM: usize = 64;
/// Longest identifier looked up, characters.
const MAX_ID: usize = 128;
/// How long a failed read is remembered, and how long the store is left alone after it.
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// The store of the exposure documents, handed to the alert stage through
/// [`crate::stage::Services`]. The binary inserts rsh-store's keyed documents when the store
/// is in use.
#[derive(Clone)]
pub struct EstateExposureStore(pub Arc<dyn ActorStateStore>);

impl std::fmt::Debug for EstateExposureStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EstateExposureStore")
            .finish_non_exhaustive()
    }
}

/// `stages.alert.exposure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExposureConfig {
    /// Read the exposure documents (needs an [`EstateExposureStore`]). When off, or without a
    /// store, every flaw is unknown.
    pub enabled: bool,
    /// How long an answer is used before it is read again, seconds.
    pub cache_ttl_secs: u64,
    /// Answers kept per lane.
    pub max_cached: usize,
    /// Deadline of one read, milliseconds.
    pub timeout_ms: u64,
}

impl Default for ExposureConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache_ttl_secs: 30,
            max_cached: 4096,
            timeout_ms: 250,
        }
    }
}

impl ExposureConfig {
    /// Checks the values.
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.cache_ttl_secs > 86_400 {
            return Err("exposure.cache_ttl_secs must be at most 86400".into());
        }
        if self.max_cached == 0 || self.max_cached > 100_000 {
            return Err("exposure.max_cached must be between 1 and 100000".into());
        }
        if self.timeout_ms == 0 || self.timeout_ms > 60_000 {
            return Err("exposure.timeout_ms must be between 1 and 60000".into());
        }
        Ok(())
    }
}

/// What rsh-api wrote for one flaw (the fields this stage uses).
#[derive(Clone, Copy, Debug, Deserialize)]
struct Estate {
    product_run: bool,
    #[serde(default)]
    exposed_assets: u64,
    #[serde(default)]
    internet_facing_assets: u64,
}

/// What a lookup could not do, for the stage's counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ExposureTally {
    /// Reads that failed or timed out.
    pub failed: u64,
    /// Documents that were not in the expected form.
    pub invalid: u64,
}

struct Cached {
    until: Duration,
    answer: Option<Estate>,
}

/// One lane's reader of the exposure documents.
pub(super) struct ExposureLookup {
    store: Option<Arc<dyn ActorStateStore>>,
    env: Arc<dyn Env>,
    cfg: ExposureConfig,
    cache: HashMap<String, Cached>,
    /// The store is not asked before this (monotonic).
    quiet_until: Duration,
}

/// The identifier as rsh-api keys it, or `None` for one that could name no document.
fn key_of(id: &str) -> Option<String> {
    let id = id.trim();
    (!id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|b| b.is_ascii_graphic()))
        .then(|| id.to_ascii_uppercase())
}

/// The flaws a document names (`rshoney.attribution.vuln`, a string or a list), and whether
/// some of them are left out of the answer.
fn flaws_of(doc: &Value) -> (BTreeSet<String>, bool) {
    let vuln = doc
        .get("rshoney")
        .and_then(|r| r.get("attribution"))
        .and_then(|a| a.get("vuln"));
    let named: Vec<&str> = match vuln {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let mut out = BTreeSet::new();
    let mut cut = false;
    for id in named {
        match key_of(id) {
            Some(k) if out.len() < MAX_PER_DOCUMENT || out.contains(&k) => {
                out.insert(k);
            }
            _ => cut = true,
        }
    }
    (out, cut)
}

/// `rshoney.estate` for a document naming `flaws`, given what is known of each.
fn block(flaws: &BTreeSet<String>, cut: bool, known: &BTreeMap<String, Estate>) -> Value {
    let run: Vec<&Estate> = flaws
        .iter()
        .filter_map(|f| known.get(f))
        .filter(|e| e.product_run)
        .collect();
    let all_answered = !cut && flaws.iter().all(|f| known.contains_key(f));
    let mut m = Map::new();
    let product_run = if !run.is_empty() {
        Some(true)
    } else if all_answered {
        Some(false)
    } else {
        None
    };
    m.insert(
        "correlation".into(),
        Value::from(match product_run {
            Some(true) => "run",
            Some(false) => "not_run",
            None => "unknown",
        }),
    );
    if let Some(p) = product_run {
        m.insert("product_run".into(), Value::Bool(p));
        let most = |f: fn(&Estate) -> u64| run.iter().map(|e| f(e)).max().unwrap_or(0);
        m.insert("exposed_assets".into(), most(|e| e.exposed_assets).into());
        m.insert(
            "internet_facing_assets".into(),
            most(|e| e.internet_facing_assets).into(),
        );
    }
    Value::Object(m)
}

impl ExposureLookup {
    pub(super) fn new(
        store: Option<EstateExposureStore>,
        env: Arc<dyn Env>,
        cfg: ExposureConfig,
    ) -> Self {
        Self {
            store: store.filter(|_| cfg.enabled).map(|s| s.0),
            env,
            cfg,
            cache: HashMap::new(),
            quiet_until: Duration::ZERO,
        }
    }

    /// Writes `rshoney.estate` into every document that names a flaw.
    pub(super) async fn annotate(&mut self, docs: &mut [(Option<i64>, Value)]) -> ExposureTally {
        let mut tally = ExposureTally::default();
        let named: Vec<(usize, BTreeSet<String>, bool)> = docs
            .iter()
            .enumerate()
            .map(|(i, (_, d))| {
                let (f, cut) = flaws_of(d);
                (i, f, cut)
            })
            .filter(|(_, f, cut)| !f.is_empty() || *cut)
            .collect();
        if named.is_empty() {
            return tally;
        }
        let mut known: BTreeMap<String, Estate> = BTreeMap::new();
        let wanted: BTreeSet<&String> = named.iter().flat_map(|(_, f, _)| f).collect();
        for id in wanted.into_iter().take(MAX_PER_ITEM) {
            if let Some(e) = self.answer(id, &mut tally).await {
                known.insert(id.clone(), e);
            }
        }
        for (i, flaws, cut) in named {
            let Some(r) = docs
                .get_mut(i)
                .and_then(|(_, d)| d.get_mut("rshoney"))
                .and_then(Value::as_object_mut)
            else {
                continue;
            };
            r.insert("estate".into(), block(&flaws, cut, &known));
        }
        tally
    }

    /// What is known of one flaw, from the cache or the store.
    async fn answer(&mut self, id: &str, tally: &mut ExposureTally) -> Option<Estate> {
        let store = self.store.clone()?;
        let now = self.env.monotonic();
        if let Some(c) = self.cache.get(id)
            && now < c.until
        {
            return c.answer;
        }
        if now < self.quiet_until {
            return None;
        }
        let ttl = Duration::from_secs(self.cfg.cache_ttl_secs);
        let read = tokio::time::timeout(
            Duration::from_millis(self.cfg.timeout_ms),
            store.get(ESTATE_NAMESPACE, id),
        )
        .await;
        let (answer, keep) = match read {
            Ok(Ok(Some(bytes))) => match serde_json::from_slice::<Estate>(&bytes) {
                Ok(e) => (Some(e), ttl),
                Err(_) => {
                    tally.invalid = tally.invalid.saturating_add(1);
                    (None, ttl)
                }
            },
            Ok(Ok(None)) => (None, ttl),
            Ok(Err(e)) => {
                tally.failed = tally.failed.saturating_add(1);
                tracing::warn!(error = %e, "exposure not read: unknown until it is");
                self.quiet_until = now.saturating_add(RETRY_AFTER);
                (None, ttl.min(RETRY_AFTER))
            }
            Err(_) => {
                tally.failed = tally.failed.saturating_add(1);
                tracing::warn!("exposure read timed out: unknown until it answers");
                self.quiet_until = now.saturating_add(RETRY_AFTER);
                (None, ttl.min(RETRY_AFTER))
            }
        };
        if self.cache.len() >= self.cfg.max_cached && !self.cache.contains_key(id) {
            self.cache.retain(|_, c| now < c.until);
            if self.cache.len() >= self.cfg.max_cached {
                self.cache.clear();
            }
        }
        self.cache.insert(
            id.to_owned(),
            Cached {
                until: now.saturating_add(keep),
                answer,
            },
        );
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rsh_base::TestEnv;
    use rsh_store::actor_state::MemoryCasActorStateStore;
    use serde_json::json;

    fn doc(vuln: Value) -> (Option<i64>, Value) {
        (None, json!({"rshoney": {"attribution": {"vuln": vuln}}}))
    }

    async fn put(store: &Arc<dyn ActorStateStore>, id: &str, v: Value) {
        store
            .put(
                ESTATE_NAMESPACE,
                id,
                serde_json::to_vec(&v).unwrap().into(),
                None,
            )
            .await
            .unwrap();
    }

    fn lookup(store: &Arc<dyn ActorStateStore>, env: &Arc<TestEnv>) -> ExposureLookup {
        ExposureLookup::new(
            Some(EstateExposureStore(store.clone())),
            env.clone(),
            ExposureConfig::default(),
        )
    }

    fn store(env: &Arc<TestEnv>) -> Arc<dyn ActorStateStore> {
        Arc::new(MemoryCasActorStateStore::new(env.clone()))
    }

    #[tokio::test]
    async fn run_not_run_and_unknown_are_told_apart() {
        let env = Arc::new(TestEnv::new(1_800_000_000, 1));
        let s = store(&env);
        put(
            &s,
            "CVE-2026-1",
            json!({"product_run": true, "exposed_assets": 14, "internet_facing_assets": 2,
                   "as_of": "2026-12-23T00:00:00Z"}),
        )
        .await;
        put(
            &s,
            "CVE-2026-2",
            json!({"product_run": false, "exposed_assets": 0, "internet_facing_assets": 0}),
        )
        .await;
        put(&s, "CVE-2026-9", json!("not a record")).await;
        let mut l = lookup(&s, &env);
        let mut docs = vec![
            doc(json!(["cve-2026-1"])),
            doc(json!(["CVE-2026-2"])),
            doc(json!(["CVE-2026-3"])),
            // Run for one: run. Not run for one and unknown for the other: unknown.
            doc(json!(["CVE-2026-2", "CVE-2026-1"])),
            doc(json!(["CVE-2026-2", "CVE-2026-3"])),
            doc(json!("CVE-2026-9")),
            (None, json!({"rshoney": {"decoy": {}}})),
        ];
        let t = l.annotate(&mut docs).await;
        assert_eq!(
            t,
            ExposureTally {
                failed: 0,
                invalid: 1
            }
        );
        let estate = |i: usize| docs[i].1["rshoney"]["estate"].clone();
        assert_eq!(
            estate(0),
            json!({"correlation": "run", "product_run": true, "exposed_assets": 14,
                   "internet_facing_assets": 2})
        );
        assert_eq!(
            estate(1),
            json!({"correlation": "not_run", "product_run": false, "exposed_assets": 0,
                   "internet_facing_assets": 0})
        );
        assert_eq!(estate(2), json!({"correlation": "unknown"}));
        assert_eq!(estate(3)["correlation"], "run");
        assert_eq!(estate(4), json!({"correlation": "unknown"}));
        assert_eq!(estate(5), json!({"correlation": "unknown"}));
        assert!(docs[6].1["rshoney"].get("estate").is_none());
    }

    #[tokio::test]
    async fn too_many_flaws_are_never_answered_as_not_run() {
        let env = Arc::new(TestEnv::new(1_800_000_000, 1));
        let s = store(&env);
        let many: Vec<String> = (0..40).map(|n| format!("CVE-2026-{n:04}")).collect();
        for id in &many {
            put(&s, id, json!({"product_run": false})).await;
        }
        let mut l = lookup(&s, &env);
        let mut docs = vec![doc(json!(many))];
        l.annotate(&mut docs).await;
        assert_eq!(docs[0].1["rshoney"]["estate"]["correlation"], "unknown");
    }

    #[tokio::test]
    async fn an_answer_is_kept_for_its_time_and_then_read_again() {
        let env = Arc::new(TestEnv::new(1_800_000_000, 1));
        let s = store(&env);
        let mut l = lookup(&s, &env);
        async fn ask(l: &mut ExposureLookup) -> Value {
            let mut docs = vec![doc(json!(["CVE-2026-1"]))];
            l.annotate(&mut docs).await;
            docs[0].1["rshoney"]["estate"]["correlation"].clone()
        }
        assert_eq!(ask(&mut l).await, "unknown");
        put(&s, "CVE-2026-1", json!({"product_run": true})).await;
        assert_eq!(ask(&mut l).await, "unknown", "cached");
        env.advance(Duration::from_secs(31));
        assert_eq!(ask(&mut l).await, "run");
    }

    /// A store that fails every read, counting them.
    #[derive(Default)]
    struct Down(std::sync::atomic::AtomicU64);

    impl ActorStateStore for Down {
        fn get<'a>(
            &'a self,
            _ns: &'a str,
            _key: &'a str,
        ) -> rsh_base::BoxFuture<'a, Result<Option<bytes::Bytes>, rsh_core::ports::PortError>>
        {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Err(rsh_core::ports::PortError::Unavailable("down".into())) })
        }
        fn put<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: bytes::Bytes,
            _: Option<Duration>,
        ) -> rsh_base::BoxFuture<'a, Result<(), rsh_core::ports::PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn delete<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
        ) -> rsh_base::BoxFuture<'a, Result<bool, rsh_core::ports::PortError>> {
            Box::pin(async { Ok(false) })
        }
        fn keys<'a>(
            &'a self,
            _: &'a str,
            _: usize,
        ) -> rsh_base::BoxFuture<'a, Result<Vec<String>, rsh_core::ports::PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn a_store_that_fails_is_left_alone_for_a_while() {
        let env = Arc::new(TestEnv::new(1_800_000_000, 1));
        let down = Arc::new(Down::default());
        let s: Arc<dyn ActorStateStore> = down.clone();
        let mut l = lookup(&s, &env);
        let reads = || down.0.load(std::sync::atomic::Ordering::SeqCst);
        for n in 0..10 {
            let mut docs = vec![doc(json!([format!("CVE-2026-{n}")]))];
            let t = l.annotate(&mut docs).await;
            assert_eq!(docs[0].1["rshoney"]["estate"]["correlation"], "unknown");
            assert_eq!(t.failed, u64::from(n == 0));
        }
        assert_eq!(reads(), 1);
        env.advance(RETRY_AFTER);
        let mut docs = vec![doc(json!(["CVE-2026-0"]))];
        l.annotate(&mut docs).await;
        assert_eq!(reads(), 2);
    }

    #[tokio::test]
    async fn without_a_store_every_flaw_is_unknown() {
        let env = Arc::new(TestEnv::new(1_800_000_000, 1));
        let mut l = ExposureLookup::new(None, env.clone(), ExposureConfig::default());
        let mut docs = vec![doc(json!(["CVE-2026-1"]))];
        assert_eq!(l.annotate(&mut docs).await, ExposureTally::default());
        assert_eq!(docs[0].1["rshoney"]["estate"]["correlation"], "unknown");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn any_vuln_value_is_annotated_without_panic(
            ids in proptest::collection::vec(".{0,200}", 0..40),
            record in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let env = Arc::new(TestEnv::new(1_800_000_000, 1));
            let s = store(&env);
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(async {
                    s.put(ESTATE_NAMESPACE, "A", record.into(), None).await.unwrap();
                    let mut l = lookup(&s, &env);
                    let mut docs = vec![doc(json!(ids)), doc(json!("a")), doc(json!(7))];
                    l.annotate(&mut docs).await;
                });
        }
    }
}
