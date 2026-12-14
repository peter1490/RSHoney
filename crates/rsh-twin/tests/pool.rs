//! Pool behaviour with the in-memory driver: warm pools, pinning, limits, fail-closed freeze,
//! destroy-and-replace, health, capacity and qualification.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::BoxFuture;
use rsh_twin::{
    ContainmentProbe, DestroyReason, ExploitStage, HealthSubject, LimitKind, MemoryDriver,
    PoolConfig, PoolMode, ProbeStatus, QualificationPolicy, RefusalReason, SessionFacts, TwinError,
    TwinEvent, TwinPool,
};

#[tokio::test]
async fn refuses_sessions_until_containment_is_confirmed() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    let err = h
        .pool
        .acquire(&kind("web"), "s1")
        .await
        .expect_err("refused");
    assert!(matches!(err, TwinError::NotReady(_)), "{err}");
    assert!(
        h.driver.live_twins().is_empty(),
        "nothing created before probes pass"
    );
    let report = h.pool.maintain().await;
    assert!(report.probes_ok);
    assert_eq!(report.created, 1);
    assert_eq!(h.pool.mode(), PoolMode::Running);
    h.pool.acquire(&kind("web"), "s1").await.expect("granted");
}

#[tokio::test]
async fn warm_pool_is_filled_and_replaced_after_each_session() {
    let h = harness(pool_config(vec![kind_config("web", 2, 3)], 4));
    h.pool.maintain().await;
    let m = h.pool.metrics();
    assert_eq!(m.kinds[&kind("web")].warm, 2);

    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    assert_eq!(lease.session_id(), "s1");
    assert!(lease.endpoint("http").is_some());
    let m = h.pool.metrics();
    assert_eq!(
        (m.kinds[&kind("web")].warm, m.kinds[&kind("web")].assigned),
        (1, 1)
    );

    // Creation ahead of demand: the next round refills the warm pool.
    h.pool.maintain().await;
    let m = h.pool.metrics();
    assert_eq!(
        (m.kinds[&kind("web")].warm, m.kinds[&kind("web")].assigned),
        (2, 1)
    );

    // Destroy and replace.
    assert_eq!(
        h.pool.end_session("s1", DestroyReason::SessionEnded).await,
        1
    );
    assert!(lease.is_revoked());
    assert!(!h.driver.live_twins().contains(lease.twin_id()));
    h.pool.maintain().await;
    let m = h.pool.metrics();
    assert_eq!(
        (m.kinds[&kind("web")].warm, m.kinds[&kind("web")].assigned),
        (2, 0)
    );
    assert_eq!(m.counters.twins_destroyed, 1);
    assert_eq!(m.counters.sessions_granted, 1);
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::TwinDestroyed { reason: DestroyReason::SessionEnded, session_id: Some(s), .. } if s == "s1"
        )),
        1
    );
    assert_eq!(
        h.obs.count(|e| matches!(e, TwinEvent::TwinAssigned { .. })),
        1
    );
    // A twin is never handed to a second session.
    let again = h.pool.acquire(&kind("web"), "s2").await.expect("lease");
    assert_ne!(again.twin_id(), lease.twin_id());
}

#[tokio::test]
async fn sessions_are_pinned_to_their_twin() {
    let h = harness(pool_config(vec![kind_config("web", 2, 2)], 4));
    h.pool.maintain().await;
    let a = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    let b = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    assert_eq!(a.twin_id(), b.twin_id());
    let c = h.pool.acquire(&kind("web"), "s2").await.expect("lease");
    assert_ne!(a.twin_id(), c.twin_id());
    assert_eq!(h.pool.metrics().counters.sessions_granted, 2);
}

#[tokio::test]
async fn capacity_limits_refuse_sessions() {
    let h = harness(pool_config(
        vec![kind_config("web", 2, 2), kind_config("mail", 1, 1)],
        3,
    ));
    h.pool.maintain().await;
    assert_eq!(h.pool.metrics().total_twins, 3);
    h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    h.pool.acquire(&kind("web"), "s2").await.expect("lease");
    let err = h.pool.acquire(&kind("web"), "s3").await.expect_err("full");
    assert!(matches!(err, TwinError::NoCapacity { .. }), "{err}");
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::LimitHit {
                limit: LimitKind::Capacity,
                ..
            }
        )),
        1
    );
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::SessionRefused {
                refusal: RefusalReason::NoCapacity,
                ..
            }
        )),
        1
    );
    // Per-kind and global caps: nothing more is created.
    h.pool.maintain().await;
    assert_eq!(h.pool.metrics().total_twins, 3);
    assert!(matches!(
        h.pool.acquire(&kind("ftp"), "s4").await,
        Err(TwinError::UnknownKind(_))
    ));
}

#[tokio::test]
async fn session_time_limit_destroys_the_twin() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    for _ in 0..5 {
        h.env.advance(Duration::from_secs(50));
        lease.touch();
        h.pool.maintain().await;
    }
    assert!(!lease.is_revoked(), "active session within 300 s");
    h.env.advance(Duration::from_secs(50));
    lease.touch();
    let report = h.pool.maintain().await;
    assert_eq!(report.limit_hits, 1);
    assert!(lease.is_revoked());
    assert!(!h.driver.live_twins().contains(lease.twin_id()));
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::LimitHit {
                limit: LimitKind::SessionTime,
                ..
            }
        )),
        1
    );
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::TwinDestroyed {
                reason: DestroyReason::SessionTimeLimit,
                ..
            }
        )),
        1
    );
}

#[tokio::test]
async fn session_idle_limit_destroys_the_twin() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    h.env.advance(Duration::from_secs(59));
    h.pool.maintain().await;
    assert!(!lease.is_revoked());
    h.env.advance(Duration::from_secs(2));
    h.pool.maintain().await;
    assert!(lease.is_revoked());
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::LimitHit {
                limit: LimitKind::SessionIdle,
                ..
            }
        )),
        1
    );
}

#[tokio::test]
async fn failing_probe_freezes_the_pool_until_an_operator_unfreezes() {
    let h = harness(pool_config(vec![kind_config("web", 2, 3)], 4));
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");

    h.probe.fail("recorder down");
    let report = h.pool.maintain().await;
    assert!(report.frozen);
    assert!(matches!(h.pool.mode(), PoolMode::Frozen { .. }));
    assert!(lease.is_revoked(), "active sessions are revoked");
    let live = h.driver.live_twins();
    assert_eq!(live.len(), 2);
    assert!(
        live.iter().all(|id| h.driver.is_paused(id)),
        "twins kept paused"
    );
    let err = h
        .pool
        .acquire(&kind("web"), "s2")
        .await
        .expect_err("frozen");
    assert!(matches!(err, TwinError::Frozen(_)), "{err}");

    // Healthy probes alone do not unfreeze.
    h.probe.set(ProbeStatus::Healthy);
    h.pool.maintain().await;
    assert!(matches!(h.pool.mode(), PoolMode::Frozen { .. }));

    h.pool.unfreeze().await.expect("unfreeze");
    assert_eq!(h.pool.mode(), PoolMode::Running);
    assert!(h.driver.live_twins().is_empty(), "paused twins destroyed");
    h.pool.maintain().await;
    assert_eq!(h.driver.live_twins().len(), 2);
    h.pool.acquire(&kind("web"), "s2").await.expect("lease");
    assert_eq!(
        h.obs.count(|e| matches!(e, TwinEvent::PoolFrozen { .. })),
        1
    );
    assert_eq!(h.obs.count(|e| matches!(e, TwinEvent::PoolUnfrozen)), 1);
    assert!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::HealthFailure {
                subject: HealthSubject::Probe { .. },
                ..
            }
        )) >= 1
    );
}

#[tokio::test]
async fn unfreeze_refuses_while_probes_fail() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    h.pool.maintain().await;
    h.pool.freeze("manual kill switch").await;
    h.probe.fail("still broken");
    assert!(matches!(h.pool.unfreeze().await, Err(TwinError::Frozen(_))));
    assert!(matches!(h.pool.mode(), PoolMode::Frozen { .. }));
}

#[tokio::test]
async fn stale_containment_check_refuses_sessions() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    h.pool.maintain().await;
    h.env.advance(Duration::from_secs(31));
    let err = h.pool.acquire(&kind("web"), "s1").await.expect_err("stale");
    assert!(matches!(err, TwinError::NotReady(_)), "{err}");
    h.pool.maintain().await;
    h.pool
        .acquire(&kind("web"), "s1")
        .await
        .expect("fresh again");
}

struct HangingProbe;

impl ContainmentProbe for HangingProbe {
    fn name(&self) -> &str {
        "hangs"
    }
    fn check(&self) -> BoxFuture<'_, ProbeStatus> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            ProbeStatus::Healthy
        })
    }
}

#[tokio::test(start_paused = true)]
async fn slow_probe_counts_as_failure() {
    let driver = Arc::new(MemoryDriver::new());
    let pool = TwinPool::new(
        pool_config(vec![kind_config("web", 1, 2)], 4),
        driver.clone(),
        Arc::new(rsh_base::TestEnv::default()),
        Arc::new(rsh_twin::NullObserver),
        vec![Arc::new(HangingProbe)],
    )
    .expect("pool");
    let report = pool.maintain().await;
    assert!(report.frozen);
    assert!(driver.live_twins().is_empty());
}

#[tokio::test]
async fn pool_without_probe_is_rejected_by_default() {
    let config = pool_config(vec![kind_config("web", 1, 2)], 4);
    let err = TwinPool::new(
        config.clone(),
        Arc::new(MemoryDriver::new()),
        Arc::new(rsh_base::TestEnv::default()),
        Arc::new(rsh_twin::NullObserver),
        vec![],
    )
    .expect_err("no probe");
    assert!(matches!(err, TwinError::Config(_)));
    let allowed = PoolConfig {
        allow_without_probes: true,
        ..config
    };
    let pool = TwinPool::new(
        allowed,
        Arc::new(MemoryDriver::new()),
        Arc::new(rsh_base::TestEnv::default()),
        Arc::new(rsh_twin::NullObserver),
        vec![],
    )
    .expect("allowed explicitly");
    pool.maintain().await;
    pool.acquire(&kind("web"), "s").await.expect("lease");
}

#[tokio::test]
async fn destroy_failure_is_a_containment_failure() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    h.driver.set_destroy_failure(true);
    h.pool.end_session("s1", DestroyReason::SessionEnded).await;
    assert!(matches!(h.pool.mode(), PoolMode::Frozen { .. }));
    assert_eq!(h.pool.metrics().kinds[&kind("web")].zombie, 1);
    assert!(h.driver.live_twins().contains(lease.twin_id()));
    assert!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::HealthFailure {
                subject: HealthSubject::Destroy { .. },
                ..
            }
        )) >= 1
    );
    // Unfreezing is impossible while a twin cannot be destroyed.
    assert!(h.pool.unfreeze().await.is_err());
    h.driver.set_destroy_failure(false);
    h.pool.unfreeze().await.expect("unfreeze");
    assert!(h.driver.live_twins().is_empty());
    assert_eq!(h.pool.metrics().kinds[&kind("web")].zombie, 0);
}

#[tokio::test]
async fn twin_that_cannot_be_paused_is_destroyed_on_freeze() {
    let h = harness(pool_config(vec![kind_config("web", 2, 2)], 4));
    h.pool.maintain().await;
    h.driver.set_pause_failure(true);
    h.pool.freeze("escape indicator").await;
    assert!(h.driver.live_twins().is_empty());
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::TwinDestroyed {
                reason: DestroyReason::Frozen,
                ..
            }
        )),
        2
    );
}

#[tokio::test]
async fn unhealthy_twins_are_destroyed_and_replaced() {
    let h = harness(pool_config(vec![kind_config("web", 2, 3)], 4));
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    h.driver.set_unhealthy(lease.twin_id(), true);
    let report = h.pool.maintain().await;
    assert_eq!(report.unhealthy, 1);
    assert!(lease.is_revoked());
    assert!(!h.driver.live_twins().contains(lease.twin_id()));
    assert_eq!(h.pool.metrics().kinds[&kind("web")].warm, 2);
    // The session can get a fresh twin.
    let again = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    assert_ne!(again.twin_id(), lease.twin_id());
}

#[tokio::test]
async fn failed_creation_is_cleaned_up_and_retried() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    h.driver.fail_next_starts(1);
    let report = h.pool.maintain().await;
    assert_eq!(report.created, 0);
    assert!(h.driver.live_twins().is_empty(), "partial twin destroyed");
    assert_eq!(
        h.obs
            .count(|e| matches!(e, TwinEvent::TwinCreateFailed { .. })),
        1
    );
    assert_eq!(h.pool.metrics().counters.twin_create_failures, 1);
    let report = h.pool.maintain().await;
    assert_eq!(report.created, 1);
}

#[tokio::test]
async fn on_demand_creation_when_no_warm_twin() {
    let mut k = kind_config("web", 0, 1);
    k.on_demand = true;
    let h = harness(pool_config(vec![k], 2));
    h.pool.maintain().await;
    assert!(h.driver.live_twins().is_empty());
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("on demand");
    assert_eq!(h.driver.live_twins(), vec![lease.twin_id().clone()]);
    assert!(h.pool.acquire(&kind("web"), "s2").await.is_err());
}

#[tokio::test]
async fn warm_twins_are_recycled_by_age() {
    let mut k = kind_config("web", 1, 2);
    k.max_warm_age_ms = Some(10_000);
    let h = harness(pool_config(vec![k], 2));
    h.pool.maintain().await;
    let first = h.driver.live_twins();
    h.env.advance(Duration::from_secs(11));
    let report = h.pool.maintain().await;
    assert_eq!(report.recycled, 1);
    let second = h.driver.live_twins();
    assert_eq!(second.len(), 1);
    assert_ne!(first, second);
}

#[tokio::test]
async fn qualification_gates_acquisition() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    h.pool.maintain().await;
    let scanner = SessionFacts {
        session_id: "scan".into(),
        exploit_stage: ExploitStage::Detect,
        ..Default::default()
    };
    let err = h
        .pool
        .qualify_and_acquire(&QualificationPolicy::recommended(), &scanner, &kind("web"))
        .await
        .expect_err("denied");
    assert!(
        matches!(err, TwinError::NotQualified { rule: None, .. }),
        "{err}"
    );
    let exploit = SessionFacts {
        session_id: "expl".into(),
        exploit_stage: ExploitStage::Trigger,
        ..Default::default()
    };
    h.pool
        .qualify_and_acquire(&QualificationPolicy::recommended(), &exploit, &kind("web"))
        .await
        .expect("granted");
    assert_eq!(
        h.obs
            .count(|e| matches!(e, TwinEvent::QualificationDecided { .. })),
        2
    );
    assert_eq!(
        h.obs.count(|e| matches!(
            e,
            TwinEvent::SessionRefused {
                refusal: RefusalReason::NotQualified { .. },
                ..
            }
        )),
        1
    );
    // Default policy denies everything.
    assert!(
        h.pool
            .qualify_and_acquire(&QualificationPolicy::default(), &exploit, &kind("web"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn revoke_and_shutdown() {
    let h = harness(pool_config(vec![kind_config("web", 2, 3)], 4));
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    assert_eq!(h.pool.revoke_session("s1").await, 1);
    assert!(lease.is_revoked());
    h.pool.shutdown().await;
    assert!(h.driver.live_twins().is_empty());
    assert_eq!(h.pool.mode(), PoolMode::ShutDown);
    assert!(h.pool.acquire(&kind("web"), "s2").await.is_err());
    // Shutdown is final.
    h.pool.maintain().await;
    assert!(h.driver.live_twins().is_empty());
}

#[tokio::test]
async fn run_loop_maintains_and_shuts_down() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
    let stop = tokio_util::sync::CancellationToken::new();
    let pool = h.pool.clone();
    let task = tokio::spawn({
        let stop = stop.clone();
        async move { pool.run(Duration::from_millis(20), stop).await }
    });
    for _ in 0..100 {
        if h.pool.metrics().kinds[&kind("web")].warm == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.pool.metrics().kinds[&kind("web")].warm, 1);
    stop.cancel();
    task.await.expect("join");
    assert!(h.driver.live_twins().is_empty());
}

#[test]
fn pool_config_from_yaml() {
    let yaml = r#"
max_total_twins: 8
kinds:
  - warm: 2
    max_twins: 4
    session_time_limit_ms: 1800000
    session_idle_limit_ms: 300000
    spec:
      kind: nginx-alpine
      services: [{ name: http, port: 80 }]
      limits: { cpu_millis: 500, memory_mib: 256, disk_mib: 64, bandwidth_kbit: 2048, max_pids: 64 }
      network:
        dns_servers: [10.66.0.53]
      backend:
        driver: docker
        image: nginx:alpine
        tmpfs: [{ path: /var/cache/nginx, size_mib: 16 }]
        cap_add: [CHOWN, SETUID, SETGID, NET_BIND_SERVICE]
"#;
    let config: PoolConfig = serde_yaml_ng::from_str(yaml).expect("parse");
    config.validate().expect("valid");
    assert_eq!(config.probe_max_age_ms, 30_000);
    let typo = yaml.replace("max_total_twins", "max_totl_twins");
    assert!(serde_yaml_ng::from_str::<PoolConfig>(&typo).is_err());
    let bad = yaml.replace("warm: 2", "warm: 5");
    let config: PoolConfig = serde_yaml_ng::from_str(&bad).expect("parse");
    assert!(config.validate().is_err(), "warm > max_twins");
}

#[test]
fn metrics_and_events_serialise() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let h = harness(pool_config(vec![kind_config("web", 1, 2)], 4));
        h.pool.maintain().await;
        let json = serde_json::to_string(&h.pool.metrics()).expect("json");
        assert!(json.contains("\"mode\":\"running\""), "{json}");
        for record in h.obs.events() {
            let s = serde_json::to_string(&record).expect("event json");
            let back: rsh_twin::TwinEventRecord = serde_json::from_str(&s).expect("round trip");
            assert_eq!(back, record);
        }
    });
}
