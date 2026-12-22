//! The pool when things go wrong half-way: driver calls that hang, callers that give up,
//! a freeze in the middle of a creation, leftovers that cannot be listed.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, TestEnv};
use rsh_twin::driver::{DriverCapabilities, ServiceEndpoint, TwinDriver, TwinHealth};
use rsh_twin::{
    ContainmentProbe, DestroyReason, KindSize, MemoryDriver, PoolConfig, PoolMode, ProbeStatus,
    RecordingObserver, StaticProbe, TwinError, TwinId, TwinLease, TwinPool, TwinSpec,
};
use tokio::sync::{Barrier, Semaphore};

/// Holds calls until the test lets them through.
struct Gate {
    open: AtomicBool,
    permits: Semaphore,
    waiting: AtomicUsize,
}

impl Default for Gate {
    fn default() -> Self {
        Self {
            open: AtomicBool::new(true),
            permits: Semaphore::new(0),
            waiting: AtomicUsize::new(0),
        }
    }
}

impl Gate {
    fn close(&self) {
        self.open.store(false, Ordering::SeqCst);
    }

    /// Lets `n` waiting (or future) calls through.
    fn let_through(&self, n: usize) {
        self.permits.add_permits(n);
    }

    async fn pass(&self) {
        if self.open.load(Ordering::SeqCst) {
            return;
        }
        self.waiting.fetch_add(1, Ordering::SeqCst);
        self.permits.acquire().await.expect("gate").forget();
        self.waiting.fetch_sub(1, Ordering::SeqCst);
    }

    async fn reached(&self) {
        until("a call at the gate", || {
            self.waiting.load(Ordering::SeqCst) > 0
        })
        .await;
    }
}

#[derive(Default)]
struct Faulty {
    inner: MemoryDriver,
    prepare: Gate,
    destroy: Gate,
    /// When set, every pause waits until this many are in flight together.
    pause_together: Mutex<Option<Arc<Barrier>>>,
    pause: Gate,
    started: Mutex<Vec<TwinId>>,
    /// `Some`: what `owned_twins` answers (`Err`: listing fails).
    owned: Mutex<Option<Result<Vec<TwinId>, String>>>,
}

impl TwinDriver for Faulty {
    fn name(&self) -> &'static str {
        "memory"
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
            self.prepare.pass().await;
            self.inner.prepare(id, spec).await
        })
    }

    fn start<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.started.lock().push(id.clone());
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
        Box::pin(async move {
            let barrier = self.pause_together.lock().clone();
            if let Some(barrier) = barrier {
                barrier.wait().await;
            }
            self.pause.pass().await;
            self.inner.pause(id).await
        })
    }

    fn resume<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        self.inner.resume(id)
    }

    fn destroy<'a>(&'a self, id: &'a TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
        Box::pin(async move {
            self.destroy.pass().await;
            self.inner.destroy(id).await
        })
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
        self.inner.sweep()
    }

    fn owned_twins(&self) -> BoxFuture<'_, Result<Option<Vec<TwinId>>, TwinError>> {
        let answer = self.owned.lock().clone();
        Box::pin(async move {
            match answer {
                None => Ok(None),
                Some(Ok(ids)) => Ok(Some(ids)),
                Some(Err(detail)) => Err(TwinError::NotReady(detail)),
            }
        })
    }
}

/// A probe that can be held in the middle of a check.
struct SlowProbe {
    status: StaticProbe,
    gate: Gate,
}

impl ContainmentProbe for SlowProbe {
    fn name(&self) -> &str {
        "containment"
    }

    fn check(&self) -> BoxFuture<'_, ProbeStatus> {
        Box::pin(async move {
            self.gate.pass().await;
            self.status.check().await
        })
    }
}

struct Rig {
    env: Arc<TestEnv>,
    pool: TwinPool,
    driver: Arc<Faulty>,
    probe: Arc<SlowProbe>,
}

fn rig(mut config: PoolConfig) -> Rig {
    config.probe_timeout_ms = 30_000;
    let driver = Arc::new(Faulty::default());
    let probe = Arc::new(SlowProbe {
        status: StaticProbe::healthy("containment"),
        gate: Gate::default(),
    });
    let env = Arc::new(TestEnv::default());
    let pool = TwinPool::new(
        config,
        driver.clone(),
        env.clone(),
        Arc::new(RecordingObserver::default()),
        vec![probe.clone() as Arc<dyn ContainmentProbe>],
    )
    .expect("pool");
    Rig {
        env,
        pool,
        driver,
        probe,
    }
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

fn maintain_in_background(pool: &TwinPool) -> tokio::task::JoinHandle<()> {
    let pool = pool.clone();
    tokio::spawn(async move {
        pool.maintain().await;
    })
}

#[tokio::test]
async fn a_freeze_stops_a_twin_that_is_still_being_created() {
    for unfreeze_meanwhile in [false, true] {
        let r = rig(pool_config(vec![kind_config("web", 1, 2)], 2));
        r.driver.prepare.close();
        let round = maintain_in_background(&r.pool);
        r.driver.prepare.reached().await;
        r.pool.freeze("operator").await;
        if unfreeze_meanwhile {
            r.pool.unfreeze().await.expect("unfreeze");
        }
        r.driver.prepare.let_through(1);
        round.await.unwrap();
        assert!(
            r.driver.started.lock().is_empty(),
            "a twin was started after the freeze"
        );
        until("the twin to be destroyed", || {
            r.driver.inner.live_twins().is_empty()
        })
        .await;
        assert_eq!(r.pool.metrics().total_twins, 0);
    }
}

#[tokio::test]
async fn an_on_demand_caller_that_gives_up_leaves_nothing_behind() {
    let mut kind_cfg = kind_config("web", 0, 1);
    kind_cfg.on_demand = true;
    let r = rig(pool_config(vec![kind_cfg], 1));
    r.pool.maintain().await;
    r.driver.prepare.close();
    let pool = r.pool.clone();
    let caller = tokio::spawn(async move { pool.acquire(&kind("web"), "gone").await });
    r.driver.prepare.reached().await;
    caller.abort();
    let _ = caller.await;
    r.driver.prepare.let_through(1);
    until("the twin to become ready", || {
        r.pool.metrics().kinds[&kind("web")].warm == 1
    })
    .await;
    // Not held for the caller that left: with a warm target of 0 it is drained.
    let report = r.pool.maintain().await;
    assert_eq!(report.drained, 1);
    assert!(r.driver.inner.live_twins().is_empty());
    assert_eq!(r.pool.metrics().total_twins, 0);
}

#[tokio::test]
async fn a_session_end_finishes_even_if_its_caller_is_cancelled() {
    let r = rig(pool_config(vec![kind_config("web", 2, 2)], 2));
    r.pool.maintain().await;
    let lease = r.pool.acquire(&kind("web"), "s1").await.unwrap();
    r.driver.destroy.close();
    let pool = r.pool.clone();
    let caller = tokio::spawn(async move { pool.revoke_session("s1").await });
    r.driver.destroy.reached().await;
    caller.abort();
    let _ = caller.await;
    assert!(lease.is_revoked());
    r.driver.destroy.let_through(1);
    until("the twin to be destroyed", || {
        !r.driver.inner.live_twins().contains(lease.twin_id())
    })
    .await;
    until("the pool to forget it", || {
        r.pool.metrics().total_twins == 1
    })
    .await;
}

#[tokio::test]
async fn a_freeze_pauses_all_twins_at_once_and_finishes_without_its_caller() {
    let r = rig(pool_config(vec![kind_config("web", 4, 4)], 4));
    r.pool.maintain().await;
    // Every pause waits for the other three: one after the other they would time out.
    *r.driver.pause_together.lock() = Some(Arc::new(Barrier::new(4)));
    r.driver.pause.close();
    let pool = r.pool.clone();
    let caller = tokio::spawn(async move { pool.freeze("operator").await });
    until("all four pauses", || {
        r.driver.pause.waiting.load(Ordering::SeqCst) == 4
    })
    .await;
    caller.abort();
    let _ = caller.await;
    r.driver.pause.let_through(4);
    until("all twins paused", || {
        r.driver
            .inner
            .live_twins()
            .iter()
            .all(|id| r.driver.inner.is_paused(id))
    })
    .await;
    assert_eq!(r.driver.inner.live_twins().len(), 4);
}

#[tokio::test]
async fn a_twin_that_cannot_be_destroyed_is_paused() {
    let r = rig(pool_config(vec![kind_config("web", 2, 2)], 2));
    r.pool.maintain().await;
    let lease = r.pool.acquire(&kind("web"), "s1").await.unwrap();
    r.driver.inner.set_destroy_failure(true);
    r.pool.end_session("s1", DestroyReason::SessionEnded).await;
    assert!(matches!(r.pool.mode(), PoolMode::Frozen { .. }));
    assert!(r.driver.inner.is_paused(lease.twin_id()), "the zombie runs");
    // And a later freeze request pauses it again if it was resumed behind our back.
    r.driver.inner.resume(lease.twin_id()).await.unwrap();
    r.pool.freeze("again").await;
    assert_eq!(r.pool.metrics().kinds[&kind("web")].zombie, 1);
}

#[tokio::test]
async fn an_unfreeze_does_not_override_a_freeze_that_overlaps_it() {
    let r = rig(pool_config(vec![kind_config("web", 1, 2)], 2));
    r.pool.maintain().await;
    r.pool.freeze("first").await;
    r.probe.gate.close();
    let pool = r.pool.clone();
    let unfreeze = tokio::spawn(async move { pool.unfreeze().await });
    r.probe.gate.reached().await;
    r.pool.freeze("kill switch").await;
    r.probe.gate.let_through(10);
    let outcome = unfreeze.await.unwrap();
    assert!(matches!(outcome, Err(TwinError::Frozen(_))), "{outcome:?}");
    assert!(matches!(r.pool.mode(), PoolMode::Frozen { .. }));
    // Undisturbed, it works.
    r.pool.unfreeze().await.expect("unfreeze");
    assert_eq!(r.pool.mode(), PoolMode::Running);
}

#[tokio::test]
async fn nothing_is_created_while_leftovers_cannot_be_listed() {
    let mut on_demand = kind_config("web", 0, 2);
    on_demand.on_demand = true;
    let r = rig(pool_config(vec![on_demand, kind_config("db", 1, 2)], 4));
    *r.driver.owned.lock() = Some(Err("daemon unreachable".into()));
    let report = r.pool.maintain().await;
    assert_eq!(report.created, 0);
    assert_eq!(r.pool.replenish().await, 0);
    let refused = r.pool.acquire(&kind("web"), "s1").await;
    assert!(
        matches!(refused, Err(TwinError::NoCapacity { .. })),
        "{refused:?}"
    );
    assert!(r.driver.inner.live_twins().is_empty());

    *r.driver.owned.lock() = Some(Ok(Vec::new()));
    assert_eq!(r.pool.maintain().await.created, 1);
    r.pool.acquire(&kind("web"), "s1").await.expect("on demand");
}

#[tokio::test]
async fn an_orphan_is_destroyed_before_anything_is_created() {
    let r = rig(pool_config(vec![kind_config("web", 1, 2)], 2));
    let orphan = TwinId::parse("twn00000000000000aa").unwrap();
    *r.driver.owned.lock() = Some(Ok(vec![orphan.clone()]));
    r.driver.destroy.close();
    let round = maintain_in_background(&r.pool);
    r.driver.destroy.reached().await;
    assert!(
        r.driver.inner.live_twins().is_empty(),
        "created beside an orphan"
    );
    r.driver.destroy.let_through(1);
    round.await.unwrap();
    assert_eq!(r.driver.inner.live_twins().len(), 1);
}

#[tokio::test]
async fn shutdown_waits_for_the_twin_still_being_created() {
    let r = rig(pool_config(vec![kind_config("web", 1, 2)], 2));
    r.driver.prepare.close();
    let round = maintain_in_background(&r.pool);
    r.driver.prepare.reached().await;
    let pool = r.pool.clone();
    let shutdown = tokio::spawn(async move { pool.shutdown().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !shutdown.is_finished(),
        "shutdown returned with a twin half made"
    );
    r.driver.prepare.let_through(1);
    shutdown.await.unwrap();
    assert!(r.driver.inner.live_twins().is_empty());
    assert!(r.driver.started.lock().is_empty());
    assert_eq!(r.pool.metrics().total_twins, 0);
    round.await.unwrap();
}

#[tokio::test]
async fn resize_respects_the_limits_it_is_given() {
    let r = rig(pool_config(vec![kind_config("web", 1, 2)], 3));
    r.pool.maintain().await;
    let lease = r.pool.acquire(&kind("web"), "s1").await.unwrap();
    for bad in [
        KindSize {
            warm: 0,
            max_twins: 0,
        },
        KindSize {
            warm: 3,
            max_twins: 2,
        },
    ] {
        assert!(r.pool.resize(&kind("web"), bad).await.is_err());
    }
    assert!(
        r.pool
            .resize(
                &kind("nope"),
                KindSize {
                    warm: 0,
                    max_twins: 1
                }
            )
            .await
            .is_err()
    );
    // Growing never passes the pool-wide cap.
    r.pool
        .resize(
            &kind("web"),
            KindSize {
                warm: 10,
                max_twins: 10,
            },
        )
        .await
        .unwrap();
    r.pool.maintain().await;
    assert_eq!(r.pool.metrics().total_twins, 3);
    // Shrinking never ends the leased twin, and creates nothing for the kind meanwhile.
    let report = r
        .pool
        .resize(
            &kind("web"),
            KindSize {
                warm: 0,
                max_twins: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(report.drained, 2);
    r.pool.maintain().await;
    assert_eq!(r.driver.inner.live_twins(), [lease.twin_id().clone()]);
    assert!(!lease.is_revoked());
}

/// One kind of on-demand twins, none warm.
fn on_demand_only(max: usize) -> PoolConfig {
    let mut k = kind_config("web", 0, max);
    k.on_demand = true;
    pool_config(vec![k], max)
}

/// Runs `acquire` in its own task.
fn acquire_in_background(
    pool: &TwinPool,
    session: &'static str,
) -> tokio::task::JoinHandle<Result<TwinLease, TwinError>> {
    let pool = pool.clone();
    tokio::spawn(async move { pool.acquire(&kind("web"), session).await })
}

#[tokio::test]
async fn two_requests_of_one_session_share_one_creation() {
    let r = rig(on_demand_only(2));
    r.pool.maintain().await;
    r.driver.prepare.close();
    let first = acquire_in_background(&r.pool, "s1");
    r.driver.prepare.reached().await;
    let second = acquire_in_background(&r.pool, "s1");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        r.driver.prepare.waiting.load(Ordering::SeqCst),
        1,
        "a second twin is being made for the same session"
    );
    r.driver.prepare.let_through(2);
    let a = first.await.unwrap().expect("first");
    let b = second.await.unwrap().expect("second");
    assert_eq!(a.twin_id(), b.twin_id());
    assert_eq!(r.pool.metrics().counters.sessions_granted, 1);
    assert_eq!(r.pool.revoke_session("s1").await, 1);
    assert!(a.is_revoked() && b.is_revoked());
    assert!(r.driver.inner.live_twins().is_empty());
}

#[tokio::test]
async fn a_revoke_during_a_creation_ends_it_for_good() {
    let r = rig(on_demand_only(1));
    r.pool.maintain().await;
    r.driver.prepare.close();
    let caller = acquire_in_background(&r.pool, "s1");
    r.driver.prepare.reached().await;
    assert_eq!(
        r.pool.revoke_session("s1").await,
        1,
        "the twin in the making"
    );
    r.driver.prepare.let_through(1);
    let outcome = caller.await.unwrap();
    assert!(
        matches!(outcome, Err(TwinError::SessionRevoked(_))),
        "{outcome:?}"
    );
    until("the twin to be destroyed", || {
        r.pool.metrics().total_twins == 0
    })
    .await;
    assert!(r.driver.inner.live_twins().is_empty());
    assert!(
        r.driver.started.lock().is_empty(),
        "started after the revoke"
    );
    // Never again, also when there is room; other sessions are served.
    r.driver.prepare.let_through(8);
    assert!(matches!(
        r.pool.acquire(&kind("web"), "s1").await,
        Err(TwinError::SessionRevoked(_))
    ));
    r.pool.acquire(&kind("web"), "s2").await.expect("another");
}

#[tokio::test]
async fn a_revoked_session_gets_no_warm_twin_either() {
    let r = rig(pool_config(vec![kind_config("web", 1, 2)], 2));
    r.pool.maintain().await;
    assert_eq!(r.pool.revoke_session("s1").await, 0);
    assert!(matches!(
        r.pool.acquire(&kind("web"), "s1").await,
        Err(TwinError::SessionRevoked(_))
    ));
    assert_eq!(r.pool.metrics().kinds[&kind("web")].warm, 1);
    r.pool.acquire(&kind("web"), "s2").await.expect("another");
}

/// The revoked sessions remembered are bounded; one more than fits stops the pool for good.
#[tokio::test]
async fn a_revocation_that_does_not_fit_freezes_the_pool() {
    let r = rig(on_demand_only(1));
    r.pool.maintain().await;
    for i in 0..65_536 {
        r.pool.revoke_session(&format!("r{i}")).await;
    }
    r.pool.revoke_session("r0").await;
    assert_eq!(
        r.pool.mode(),
        PoolMode::Running,
        "full, but nothing is lost"
    );
    let lease = r.pool.acquire(&kind("web"), "live").await.expect("lease");
    r.pool.revoke_session("one more").await;
    assert!(matches!(r.pool.mode(), PoolMode::Frozen { .. }));
    assert!(lease.is_revoked());
    assert!(r.pool.unfreeze().await.is_err());
    assert!(r.pool.acquire(&kind("web"), "one more").await.is_err());
}

#[tokio::test]
async fn a_session_that_ends_during_a_creation_is_handed_nothing() {
    let r = rig(on_demand_only(1));
    r.pool.maintain().await;
    r.driver.prepare.close();
    let caller = acquire_in_background(&r.pool, "s1");
    r.driver.prepare.reached().await;
    assert_eq!(
        r.pool.end_session("s1", DestroyReason::SessionEnded).await,
        1
    );
    r.driver.prepare.let_through(1);
    assert!(caller.await.unwrap().is_err());
    until("the twin to be destroyed", || {
        r.pool.metrics().total_twins == 0
    })
    .await;
    assert!(r.driver.inner.live_twins().is_empty());
    // An ended session is not a revoked one.
    r.driver.prepare.let_through(1);
    r.pool.acquire(&kind("web"), "s1").await.expect("again");
}

#[tokio::test]
async fn probes_going_stale_during_a_creation_do_not_keep_its_slot() {
    let r = rig(on_demand_only(1));
    r.pool.maintain().await;
    r.driver.prepare.close();
    let caller = acquire_in_background(&r.pool, "s1");
    r.driver.prepare.reached().await;
    r.env.advance(Duration::from_millis(31_000));
    r.driver.prepare.let_through(1);
    let outcome = caller.await.unwrap();
    assert!(
        matches!(outcome, Err(TwinError::NotReady(_))),
        "{outcome:?}"
    );
    // The twin is nobody's: the next round drains it (warm target 0) and the only slot is
    // free for the next session.
    assert_eq!(r.pool.maintain().await.drained, 1);
    r.driver.prepare.let_through(1);
    r.pool.acquire(&kind("web"), "s2").await.expect("the slot");
}

#[tokio::test]
async fn session_limits_are_enforced_while_a_creation_is_slow() {
    let r = rig(pool_config(vec![kind_config("web", 1, 3)], 3));
    r.pool.maintain().await;
    let lease = r.pool.acquire(&kind("web"), "s1").await.expect("lease");
    r.driver.prepare.close();
    let round = maintain_in_background(&r.pool);
    r.driver.prepare.reached().await;
    r.env.advance(Duration::from_secs(400));
    until("the expired lease to be revoked", || lease.is_revoked()).await;
    until("its twin to be destroyed", || {
        !r.driver.inner.live_twins().contains(lease.twin_id())
    })
    .await;
    assert!(!round.is_finished(), "the creation was still under way");
    r.driver.prepare.let_through(8);
    round.await.unwrap();
}

#[tokio::test]
async fn a_failing_probe_is_seen_while_a_creation_is_slow() {
    let r = rig(pool_config(vec![kind_config("web", 1, 3)], 3));
    r.pool.maintain().await;
    let lease = r.pool.acquire(&kind("web"), "s1").await.expect("lease");
    r.driver.prepare.close();
    let round = maintain_in_background(&r.pool);
    r.driver.prepare.reached().await;
    r.probe.status.fail("egress reached the host");
    until("the freeze", || {
        matches!(r.pool.mode(), PoolMode::Frozen { .. })
    })
    .await;
    assert!(lease.is_revoked());
    assert!(!round.is_finished(), "the creation was still under way");
    r.driver.prepare.let_through(8);
    round.await.unwrap();
}

#[tokio::test]
async fn a_maintenance_loop_that_stops_takes_the_leases_with_it() {
    let mut config = pool_config(vec![kind_config("web", 1, 2)], 2);
    config.probe_max_age_ms = 200;
    let r = rig(config);
    // A loop that runs: time passes on both clocks and nothing happens to the lease.
    let stop = tokio_util::sync::CancellationToken::new();
    let looping = tokio::spawn({
        let (pool, stop) = (r.pool.clone(), stop.clone());
        async move { pool.run(Duration::from_millis(10), stop).await }
    });
    until("a warm twin", || {
        r.pool.metrics().kinds[&kind("web")].warm == 1
    })
    .await;
    let lease = r.pool.acquire(&kind("web"), "s1").await.expect("lease");
    for _ in 0..20 {
        r.env.advance(Duration::from_millis(25));
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!lease.is_revoked(), "{:?}", r.pool.mode());
    // The loop dies without a shutdown.
    looping.abort();
    let _ = looping.await;
    r.env.advance(Duration::from_secs(1));
    until("the watchdog", || lease.is_revoked()).await;
    assert!(
        matches!(r.pool.mode(), PoolMode::Frozen { ref reason } if reason.contains("stalled")),
        "{:?}",
        r.pool.mode()
    );
    until("the twin to be paused", || {
        r.driver.inner.is_paused(lease.twin_id())
    })
    .await;
}
