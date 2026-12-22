//! Per-actor and per-source quotas, and parallel replenishment.

mod common;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{kind, kind_config, pool_config};
use rsh_base::{BoxFuture, TestEnv};
use rsh_twin::driver::{DriverCapabilities, ServiceEndpoint, TwinHealth};
use rsh_twin::{
    ContainmentProbe, DestroyReason, KindMetrics, MemoryDriver, PoolConfig, QuotaConfig,
    RecordingObserver, Requester, StaticProbe, TwinDriver, TwinError, TwinId, TwinPool, TwinSpec,
};
use tokio::sync::Semaphore;

/// A [`MemoryDriver`] whose preparations wait at a gate, counting how many wait at once.
struct Gated {
    inner: MemoryDriver,
    gate: Semaphore,
    /// Destroys wait here; open unless a test closes it.
    removal: Semaphore,
    holding_back: std::sync::atomic::AtomicBool,
    /// The next preparation and the next destruction panic.
    broken: std::sync::atomic::AtomicBool,
    stuck: std::sync::atomic::AtomicBool,
    waiting: AtomicUsize,
    most: AtomicUsize,
}

impl Gated {
    fn new(open: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryDriver::new(),
            gate: Semaphore::new(if open { Semaphore::MAX_PERMITS } else { 0 }),
            removal: Semaphore::new(0),
            holding_back: false.into(),
            broken: false.into(),
            stuck: false.into(),
            waiting: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        })
    }
}

impl TwinDriver for Gated {
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn capabilities(&self, spec: &TwinSpec) -> DriverCapabilities {
        self.inner.capabilities(spec)
    }
    fn prepare<'a>(
        &'a self,
        id: &'a TwinId,
        spec: &'a TwinSpec,
    ) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            let now = self.waiting.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            if let Ok(permit) = self.gate.acquire().await {
                permit.forget();
            }
            self.waiting.fetch_sub(1, Ordering::SeqCst);
            assert!(
                !self.broken.swap(false, Ordering::SeqCst),
                "made to panic: a bug in a driver"
            );
            self.inner.prepare(id, spec).await
        })
    }
    fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.start(id)
    }
    fn health<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<TwinHealth, TwinError>> {
        self.inner.health(id)
    }
    fn endpoints<'a>(
        &'a self,
        id: &'a TwinId,
    ) -> BoxFuture<'a, Result<Vec<ServiceEndpoint>, TwinError>> {
        self.inner.endpoints(id)
    }
    fn pause<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.pause(id)
    }
    fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.resume(id)
    }
    fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            if self.holding_back.load(Ordering::SeqCst)
                && let Ok(permit) = self.removal.acquire().await
            {
                permit.forget();
            }
            assert!(
                !self.stuck.swap(false, Ordering::SeqCst),
                "made to panic: a bug in a driver"
            );
            self.inner.destroy(id).await
        })
    }
    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        self.inner.sweep()
    }
}

struct Rig {
    pool: TwinPool,
    driver: Arc<Gated>,
    env: Arc<TestEnv>,
}

fn rig(config: PoolConfig, open: bool) -> Rig {
    let driver = Gated::new(open);
    let env = Arc::new(TestEnv::default());
    let pool = TwinPool::new(
        config,
        driver.clone(),
        env.clone(),
        Arc::new(RecordingObserver::default()),
        vec![Arc::new(StaticProbe::healthy("c")) as Arc<dyn ContainmentProbe>],
    )
    .expect("pool");
    Rig { pool, driver, env }
}

async fn warm(quotas: QuotaConfig, warm: usize) -> Rig {
    let mut config = pool_config(vec![kind_config("web", warm, warm)], warm);
    config.quotas = quotas;
    let r = rig(config, true);
    r.pool.maintain().await;
    r
}

fn actor(a: &str) -> Requester {
    Requester::new(Some(a.into()), None)
}

fn source(ip: &str) -> Requester {
    Requester::new(None, Some(ip.parse::<IpAddr>().expect("ip")))
}

async fn refused(r: &Rig, session: &str, who: &Requester) -> String {
    match r.pool.acquire_for(&kind("web"), session, who).await {
        Err(TwinError::NoCapacity { reason, .. }) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn an_actor_holds_no_more_than_its_quota() {
    let quotas = QuotaConfig {
        max_twins_per_actor: Some(2),
        ..QuotaConfig::default()
    };
    let r = warm(quotas, 4).await;
    let web = kind("web");
    let a = actor("a");
    let first = r.pool.acquire_for(&web, "s1", &a).await.expect("first");
    r.pool.acquire_for(&web, "s2", &a).await.expect("second");
    assert!(refused(&r, "s3", &a).await.contains("quota"));
    // The same session asking again is the same twin, not a third.
    let again = r.pool.acquire_for(&web, "s1", &a).await.expect("same");
    assert_eq!(again.twin_id(), first.twin_id());
    r.pool
        .acquire_for(&web, "s4", &actor("b"))
        .await
        .expect("another actor");
    r.pool.end_session("s1", DestroyReason::SessionEnded).await;
    r.pool.maintain().await;
    r.pool.acquire_for(&web, "s3", &a).await.expect("freed");

    // A caller that names nobody does not get around the quota.
    assert!(matches!(
        r.pool.acquire(&web, "s5").await,
        Err(TwinError::NoCapacity { reason, .. }) if reason.contains("names no actor")
    ));
    assert!(
        refused(&r, "s5", &source("192.0.2.1"))
            .await
            .contains("actor")
    );
    assert!(refused(&r, "s5", &actor("")).await.contains("1..="));
    assert!(
        refused(&r, "s5", &actor(&"x".repeat(200)))
            .await
            .contains("1..=")
    );
}

#[tokio::test]
async fn sources_are_counted_by_prefix_and_mapped_addresses_as_ipv4() {
    let quotas = QuotaConfig {
        max_twins_per_source: Some(1),
        source_prefix_v4: 24,
        ..QuotaConfig::default()
    };
    let r = warm(quotas, 4).await;
    let web = kind("web");
    r.pool
        .acquire_for(&web, "s1", &source("192.0.2.1"))
        .await
        .expect("first");
    for same in ["192.0.2.200", "::ffff:192.0.2.7"] {
        assert!(refused(&r, "s2", &source(same)).await.contains("192.0.2.0"));
    }
    r.pool
        .acquire_for(&web, "s3", &source("198.51.100.1"))
        .await
        .expect("another prefix");
    r.pool
        .acquire_for(&web, "s4", &source("2001:db8:1::1"))
        .await
        .expect("an IPv6 source");
    assert!(
        refused(&r, "s5", &source("2001:db8:1::ffff"))
            .await
            .contains("quota")
    );
}

#[tokio::test]
async fn grants_are_limited_per_window() {
    let quotas = QuotaConfig {
        max_grants_per_actor: Some(2),
        window_ms: 60_000,
        ..QuotaConfig::default()
    };
    let r = warm(quotas, 2).await;
    let web = kind("web");
    let a = actor("a");
    for s in ["s1", "s2"] {
        r.pool.acquire_for(&web, s, &a).await.expect("grant");
        r.pool.end_session(s, DestroyReason::SessionEnded).await;
        r.pool.maintain().await;
    }
    assert!(refused(&r, "s3", &a).await.contains("last 60000 ms"));
    r.env.advance(Duration::from_millis(59_999));
    r.pool.maintain().await;
    assert!(refused(&r, "s3", &a).await.contains("quota"));
    r.env.advance(Duration::from_millis(1));
    r.pool.maintain().await;
    r.pool
        .acquire_for(&web, "s3", &a)
        .await
        .expect("window over");
}

#[tokio::test]
async fn a_full_quota_table_refuses_and_does_not_forget() {
    let quotas = QuotaConfig {
        max_grants_per_actor: Some(5),
        max_tracked: 2,
        window_ms: 60_000,
        ..QuotaConfig::default()
    };
    let r = warm(quotas, 4).await;
    let web = kind("web");
    for who in ["a", "b"] {
        r.pool
            .acquire_for(&web, who, &actor(who))
            .await
            .expect("grant");
    }
    assert!(refused(&r, "c", &actor("c")).await.contains("table full"));
    r.pool
        .acquire_for(&web, "a2", &actor("a"))
        .await
        .expect("a tracked actor still counts");
    r.env.advance(Duration::from_millis(60_000));
    r.pool.maintain().await;
    r.pool
        .acquire_for(&web, "c", &actor("c"))
        .await
        .expect("room again");
}

/// Twins being created for an actor count: simultaneous requests cannot all slip under.
#[tokio::test]
async fn simultaneous_on_demand_requests_do_not_overshoot() {
    let mut kc = kind_config("web", 0, 8);
    kc.on_demand = true;
    let mut config = pool_config(vec![kc], 8);
    config.quotas.max_twins_per_actor = Some(2);
    let r = rig(config, false);
    r.pool.maintain().await;
    let requests: Vec<_> = (0..6)
        .map(|i| {
            let pool = r.pool.clone();
            tokio::spawn(async move {
                pool.acquire_for(&kind("web"), &format!("s{i}"), &actor("a"))
                    .await
                    .is_ok()
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    r.driver.gate.add_permits(100);
    let mut granted = 0;
    for request in requests {
        granted += usize::from(request.await.expect("task"));
    }
    assert_eq!(granted, 2);
    assert_eq!(r.driver.inner.live_twins().len(), 2);
}

fn one_per_actor() -> Rig {
    let mut kc = kind_config("web", 0, 8);
    kc.on_demand = true;
    let mut config = pool_config(vec![kc], 8);
    config.quotas.max_twins_per_actor = Some(1);
    rig(config, false)
}

fn web(r: &Rig) -> KindMetrics {
    r.pool.metrics().kinds[&kind("web")]
}

async fn until(what: impl Fn() -> bool) {
    for _ in 0..200 {
        if what() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("it did not happen");
}

/// Nobody took the twin that was made: it goes to the warm pool, and the place is free again.
#[tokio::test]
async fn a_twin_finished_for_nobody_is_not_held() {
    let r = one_per_actor();
    r.pool.maintain().await;
    {
        // Polled by hand, so that it is given up between the end of the creation and its
        // own next step.
        let (web_kind, a) = (kind("web"), actor("a"));
        let mut request = std::pin::pin!(r.pool.acquire_for(&web_kind, "s1", &a));
        let first = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(request.as_mut(), cx).is_ready())
        });
        assert!(!first.await);
        r.driver.gate.add_permits(100);
        until(|| web(&r).preparing == 0 && !r.driver.inner.live_twins().is_empty()).await;
    }
    // Twice: the twin made, and another place once that one is gone.
    for s in ["s2", "s3"] {
        r.pool
            .acquire_for(&kind("web"), s, &actor("a"))
            .await
            .unwrap_or_else(|e| panic!("{s}: the place is still held: {e}"));
        r.pool.end_session(s, DestroyReason::SessionEnded).await;
    }
    // One left in the warm pool for nobody does not count against the one who asked for it.
    r.pool
        .acquire_for(&kind("web"), "s4", &actor("b"))
        .await
        .expect("another actor");
}

/// A driver that panics half-way: the creation has failed, and its place is free again.
#[tokio::test]
async fn a_driver_that_panics_does_not_keep_the_place() {
    let r = one_per_actor();
    r.driver.gate.add_permits(100);
    r.pool.maintain().await;
    r.driver.broken.store(true, Ordering::SeqCst);
    r.driver.stuck.store(true, Ordering::SeqCst);
    assert!(refused(&r, "s1", &actor("a")).await.contains("panicked"));
    until(|| web(&r).preparing + web(&r).destroying == 0).await;
    r.pool
        .acquire_for(&kind("web"), "s1", &actor("a"))
        .await
        .expect("the place is still held");
    // Nor does one that panics when a session's twin is to be removed.
    r.driver.stuck.store(true, Ordering::SeqCst);
    r.pool.end_session("s1", DestroyReason::SessionEnded).await;
    assert!(r.driver.inner.live_twins().is_empty(), "still running");
}

/// A session's twin that is being removed is no longer held.
#[tokio::test]
async fn a_twin_being_removed_is_not_held() {
    let r = one_per_actor();
    r.driver.gate.add_permits(100);
    r.pool.maintain().await;
    let a = actor("a");
    r.pool
        .acquire_for(&kind("web"), "s1", &a)
        .await
        .expect("first");
    r.driver.holding_back.store(true, Ordering::SeqCst);
    let pool = r.pool.clone();
    let ending =
        tokio::spawn(async move { pool.end_session("s1", DestroyReason::SessionEnded).await });
    until(|| web(&r).assigned == 0).await;
    r.pool
        .acquire_for(&kind("web"), "s2", &a)
        .await
        .expect("the place is still held");
    r.driver.removal.add_permits(100);
    ending.await.expect("task");
}

/// A caller that gives up does not free its place while the twin is still being made.
#[tokio::test]
async fn creations_that_were_given_up_still_count() {
    let r = one_per_actor();
    r.pool.maintain().await;
    for i in 0..8 {
        let pool = r.pool.clone();
        let request = tokio::spawn(async move {
            pool.acquire_for(&kind("web"), &format!("s{i}"), &actor("a"))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        request.abort();
        let _ = request.await;
        assert_eq!(web(&r).preparing, 1, "after request {i}");
    }
    assert!(refused(&r, "s8", &actor("a")).await.contains("quota"));
    // Made, and nobody's: it goes to the warm pool and the place is free.
    r.driver.gate.add_permits(100);
    until(|| web(&r).warm == 1).await;
    r.pool
        .acquire_for(&kind("web"), "s9", &actor("a"))
        .await
        .expect("a place again");
}

/// A creation for a session that has ended counts until what it made is removed.
#[tokio::test]
async fn an_abandoned_creation_counts_until_it_is_removed() {
    let r = one_per_actor();
    r.pool.maintain().await;
    r.driver.holding_back.store(true, Ordering::SeqCst);
    let pool = r.pool.clone();
    let first =
        tokio::spawn(async move { pool.acquire_for(&kind("web"), "s0", &actor("a")).await });
    until(|| r.driver.waiting.load(Ordering::SeqCst) == 1).await;
    assert_eq!(
        r.pool.end_session("s0", DestroyReason::SessionEnded).await,
        1
    );
    let refused_still = async |stage: &str| {
        for i in 1..8 {
            let why = refused(&r, &format!("{stage}-{i}"), &actor("a")).await;
            assert!(why.contains("quota"), "{stage} {i}: {why}");
        }
    };
    refused_still("being made").await;
    // The preparation is over; the removal is not.
    r.driver.gate.add_permits(1);
    until(|| web(&r).destroying == 1).await;
    refused_still("being removed").await;
    r.driver.removal.add_permits(100);
    assert!(first.await.expect("task").is_err());
    until(|| web(&r).destroying == 0).await;
    r.driver.gate.add_permits(100);
    r.pool
        .acquire_for(&kind("web"), "s8", &actor("a"))
        .await
        .expect("a place again");
}

#[tokio::test]
async fn replenishment_creates_in_parallel_up_to_its_bound() {
    let mut config = pool_config(vec![kind_config("web", 7, 7)], 7);
    config.replenish_parallelism = 3;
    let r = rig(config, false);
    let pool = r.pool.clone();
    let round = tokio::spawn(async move { pool.maintain().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.driver.waiting.load(Ordering::SeqCst), 3, "at the bound");
    // One through: exactly one more starts.
    r.driver.gate.add_permits(1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.driver.waiting.load(Ordering::SeqCst), 3);
    r.driver.gate.add_permits(100);
    let report = round.await.expect("round");
    assert_eq!(report.created, 7);
    assert_eq!(r.driver.most.load(Ordering::SeqCst), 3);
    assert_eq!(r.driver.inner.live_twins().len(), 7);
}

/// The total cap holds while creations run in parallel, also with a second replenisher.
#[tokio::test]
async fn parallel_replenishment_respects_the_total_cap() {
    let mut config = pool_config(vec![kind_config("web", 4, 4), kind_config("db", 4, 4)], 5);
    config.replenish_parallelism = 8;
    let r = rig(config, false);
    let (first, second) = (r.pool.clone(), r.pool.clone());
    let a = tokio::spawn(async move { first.maintain().await.created });
    let b = tokio::spawn(async move { second.replenish().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(r.driver.waiting.load(Ordering::SeqCst) <= 5);
    r.driver.gate.add_permits(100);
    let created = a.await.expect("a") + b.await.expect("b");
    assert_eq!(created, 5);
    assert_eq!(r.driver.inner.live_twins().len(), 5);
}
