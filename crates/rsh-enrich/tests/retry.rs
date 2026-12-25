//! The queue of provider requests skipped by a rate limit or a daily quota.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::ip;
use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_enrich::{
    EnrichConfig, Enricher, EnricherBuilder, MockProvider, PendingRetry, ProviderAnswer,
    ProviderError, ProviderPolicy, ProvidersConfig, RETRY_SNAPSHOT_VERSION, RetryRestore,
    RetrySnapshot,
};

fn config() -> EnrichConfig {
    EnrichConfig {
        providers: ProvidersConfig {
            enabled: true,
            // The documentation addresses stand in for public sources here.
            send_documentation: true,
            ..ProvidersConfig::default()
        },
        ..EnrichConfig::default()
    }
}

/// One call, then one more every 100 seconds.
fn slow() -> ProviderPolicy {
    ProviderPolicy {
        enabled: true,
        burst: 1,
        rate_per_sec: 0.01,
        ..ProviderPolicy::default()
    }
}

#[tokio::test]
async fn further_lookups_of_a_queued_address_are_not_retries() {
    let env = Arc::new(TestEnv::default());
    let mock = Arc::new(MockProvider::new("rep"));
    mock.set_default(Ok(ProviderAnswer::NotFound));
    let e = Enricher::builder(config(), env.clone())
        .provider(mock.clone(), slow())
        .build()
        .expect("build");
    e.enrich_full(ip("203.0.113.1"), None).await;
    // A burst of sessions from a second address while the bucket is empty.
    for _ in 0..20 {
        e.enrich_full(ip("203.0.113.2"), None).await;
    }
    let stats = e.provider_retry_stats();
    assert_eq!((stats.queued, stats.gave_up), (1, 0), "{stats:?}");
    env.advance(Duration::from_secs(101));
    assert_eq!(e.retry_provider_requests().await, 1);
    assert_eq!(mock.calls(), 2);
    assert_eq!(e.pending_provider_retries(), 0);
}

/// Midnight UTC, 2026-12-14, plus `secs`.
fn env_at(secs: u64) -> Arc<TestEnv> {
    Arc::new(TestEnv::new(1_797_206_400 + secs, 3))
}

fn mock(name: &str) -> Arc<MockProvider> {
    let m = Arc::new(MockProvider::new(name));
    m.set_default(Ok(ProviderAnswer::NotFound));
    m
}

fn builder(env: &Arc<TestEnv>) -> EnricherBuilder {
    Enricher::builder(config(), env.clone())
}

fn one(env: &Arc<TestEnv>, m: &Arc<MockProvider>, policy: ProviderPolicy) -> Enricher {
    builder(env)
        .provider(m.clone(), policy)
        .build()
        .expect("build")
}

fn addr(i: usize) -> std::net::IpAddr {
    ip(&format!("203.0.{}.{}", 113 + i / 250, i % 250 + 1))
}

async fn look_up(e: &Enricher, range: std::ops::Range<usize>) {
    for i in range {
        e.enrich_full(addr(i), None).await;
    }
}

#[tokio::test]
async fn a_backlog_is_paced_by_the_provider_and_nothing_is_lost() {
    let env = env_at(3_600);
    let m = mock("rep");
    let e = one(&env, &m, slow());
    look_up(&e, 0..31).await;
    assert_eq!(e.pending_provider_retries(), 30);
    // Far more are due than the rate allows: one goes per token, the others wait.
    for pass in 1..=30 {
        env.advance(Duration::from_secs(100));
        assert_eq!(e.retry_provider_requests().await, 1, "pass {pass}");
        assert_eq!(e.retry_provider_requests().await, 0, "no token left");
    }
    let stats = e.provider_retry_stats();
    assert_eq!(
        (stats.queued, stats.gave_up, stats.retried),
        (0, 0, 30),
        "{stats:?}"
    );
    assert_eq!(m.calls(), 31);
}

#[tokio::test]
async fn a_used_up_quota_waits_for_the_next_utc_day() {
    // Ten minutes before midnight.
    let env = env_at(86_400 - 600);
    let m = mock("rep");
    let e = one(
        &env,
        &m,
        ProviderPolicy {
            enabled: true,
            burst: 100,
            rate_per_sec: 100.0,
            daily_quota: Some(1),
            ..ProviderPolicy::default()
        },
    );
    look_up(&e, 0..2).await;
    assert_eq!((m.calls(), e.pending_provider_retries()), (1, 1));
    env.advance(Duration::from_secs(599));
    assert_eq!(e.retry_provider_requests().await, 0);
    env.advance(Duration::from_secs(2));
    assert_eq!(e.retry_provider_requests().await, 1);
    assert_eq!((m.calls(), e.pending_provider_retries()), (2, 0));
}

#[tokio::test]
async fn an_open_circuit_keeps_the_queue() {
    let env = env_at(3_600);
    let m = mock("rep");
    let e = one(
        &env,
        &m,
        ProviderPolicy {
            breaker_failures: 1,
            breaker_cooldown_secs: 1_000,
            ..slow()
        },
    );
    // Two addresses are queued by the rate limit; then a failure opens the circuit.
    look_up(&e, 0..3).await;
    assert_eq!((m.calls(), e.pending_provider_retries()), (1, 2));
    env.advance(Duration::from_secs(100));
    m.set_default(Err(ProviderError::Timeout));
    look_up(&e, 3..4).await;
    m.set_default(Ok(ProviderAnswer::NotFound));
    env.advance(Duration::from_secs(500));
    assert_eq!(e.retry_provider_requests().await, 0, "circuit open");
    assert_eq!(e.pending_provider_retries(), 2);
    env.advance(Duration::from_secs(501));
    assert_eq!(e.retry_provider_requests().await, 1, "the half-open probe");
    env.advance(Duration::from_secs(100));
    assert_eq!(e.retry_provider_requests().await, 1);
    assert_eq!(e.provider_retry_stats().gave_up, 0);
    assert_eq!((m.calls(), e.pending_provider_retries()), (4, 0));
}

#[tokio::test]
async fn the_queue_is_bounded_and_old_pairs_are_dropped() {
    let env = env_at(3_600);
    let m = mock("rep");
    let mut cfg = config();
    cfg.provider_retry.capacity = 3;
    cfg.provider_retry.max_age_secs = 1_000;
    let e = Enricher::builder(cfg, env.clone())
        .provider(m.clone(), slow())
        .build()
        .expect("build");
    look_up(&e, 0..11).await;
    let stats = e.provider_retry_stats();
    assert_eq!((stats.queued, stats.dropped), (3, 7), "{stats:?}");
    env.advance(Duration::from_secs(1_001));
    assert_eq!(e.retry_provider_requests().await, 0);
    let stats = e.provider_retry_stats();
    assert_eq!((stats.queued, stats.gave_up), (0, 3), "{stats:?}");
    assert_eq!(m.calls(), 1);
}

#[tokio::test]
async fn a_pair_deny_listed_meanwhile_is_not_sent() {
    let env = env_at(3_600);
    let m = mock("rep");
    let e = one(&env, &m, slow());
    look_up(&e, 0..2).await;
    let snapshot = e.provider_retry_snapshot();
    let mut cfg = config();
    cfg.providers.never_send = vec!["203.0.113.0/24".parse().expect("net")];
    let after = Enricher::builder(cfg, env.clone())
        .provider(m.clone(), slow())
        .build()
        .expect("build");
    after.restore_provider_retries(&snapshot).expect("restore");
    env.advance(Duration::from_secs(200));
    after.retry_provider_requests().await;
    assert_eq!(m.calls(), 1);
    let stats = after.provider_retry_stats();
    assert_eq!((stats.queued, stats.gave_up), (0, 1), "{stats:?}");
}

#[tokio::test]
async fn the_queue_survives_a_restart() {
    let env = env_at(3_600);
    let (a, b) = (mock("alpha"), mock("beta"));
    let day = ProviderPolicy {
        enabled: true,
        burst: 100,
        rate_per_sec: 100.0,
        daily_quota: Some(1),
        ..ProviderPolicy::default()
    };
    let e = builder(&env)
        .provider(a.clone(), slow())
        .provider(b.clone(), day.clone())
        .build()
        .expect("build");
    look_up(&e, 0..2).await;
    // Both providers skipped the second address.
    assert_eq!(e.pending_provider_retries(), 2);
    let snapshot = e.provider_retry_snapshot();
    let json = serde_json::to_string(&snapshot).expect("json");
    drop(e);

    // The new process: another clock origin, other provider order, one provider more.
    let env = env_at(3_600 + 40);
    let (a, b, c) = (mock("alpha"), mock("beta"), mock("gamma"));
    let e = builder(&env)
        .provider(c.clone(), slow())
        .provider(b.clone(), day)
        .provider(a.clone(), slow())
        .build()
        .expect("build");
    let back: RetrySnapshot = serde_json::from_str(&json).expect("parse");
    assert_eq!(back, snapshot);
    let report = e.restore_provider_retries(&back).expect("restore");
    assert_eq!(
        report,
        RetryRestore {
            restored: 2,
            ..RetryRestore::default()
        }
    );
    // Times are wall-clock: 40 of the 100 seconds of the rate wait have passed.
    env.advance(Duration::from_secs(59));
    assert_eq!(e.retry_provider_requests().await, 0);
    env.advance(Duration::from_secs(2));
    assert_eq!(e.retry_provider_requests().await, 1);
    assert_eq!((a.seen(), b.calls(), c.calls()), (vec![addr(1)], 0, 0));
    // The quota entry still waits for the next day, although the new process has its quota.
    assert_eq!(e.pending_provider_retries(), 1);
    env.advance(Duration::from_secs(86_400 - 3_600 - 101));
    assert_eq!(e.retry_provider_requests().await, 1);
    assert_eq!(b.seen(), vec![addr(1)]);

    // Restoring again queues it again; restoring twice does not double it.
    let again = e.restore_provider_retries(&back).expect("restore");
    assert_eq!(again.restored, 2);
    let twice = e.restore_provider_retries(&back).expect("restore");
    assert_eq!((twice.restored, twice.duplicate), (0, 2));
    assert_eq!(e.pending_provider_retries(), 2);
}

#[tokio::test]
async fn a_snapshot_taken_during_a_retry_keeps_the_pair() {
    let env = env_at(3_600);
    let (gated, gate) = MockProvider::gated("rep");
    let m = Arc::new(gated);
    let mut cfg = config();
    cfg.providers.deadline_ms = 1;
    let e = Enricher::builder(cfg, env.clone())
        .provider(m.clone(), slow())
        .build()
        .expect("build");
    look_up(&e, 0..2).await;
    env.advance(Duration::from_secs(101));
    let running = tokio::spawn({
        let e = e.clone();
        async move { e.retry_provider_requests().await }
    });
    while m.calls() < 2 {
        tokio::task::yield_now().await;
    }
    let snapshot = e.provider_retry_snapshot();
    assert_eq!(snapshot.pending.len(), 1);
    gate.close();
    assert_eq!(running.await.expect("join"), 1);
    assert_eq!(e.pending_provider_retries(), 0);
}

#[tokio::test]
async fn restore_reports_what_it_left_out() {
    let env = env_at(3_600);
    let now_ms = (1_797_206_400 + 3_600) * 1_000;
    let entry = |provider: &str, i: usize, first: u64| PendingRetry {
        provider: provider.to_owned(),
        ip: addr(i),
        attempts: u32::MAX,
        first_skipped_ms: first,
        not_before_ms: u64::MAX,
    };
    let snapshot = RetrySnapshot {
        version: RETRY_SNAPSHOT_VERSION,
        pending: vec![
            entry("rep", 0, now_ms),
            entry("rep", 1, 0),
            entry("removed", 2, now_ms),
            entry("off", 3, now_ms),
            entry("rep", 0, now_ms),
            // A first skip in the future (the clock went back).
            entry("rep", 4, u64::MAX),
            entry("rep", 5, now_ms),
        ],
    };
    let mut cfg = config();
    cfg.provider_retry.capacity = 2;
    cfg.provider_retry.max_age_secs = 500;
    let e = Enricher::builder(cfg, env.clone())
        .provider(mock("rep"), slow())
        .provider(mock("off"), ProviderPolicy::default())
        .build()
        .expect("build");
    let wrong = RetrySnapshot {
        version: RETRY_SNAPSHOT_VERSION + 1,
        ..snapshot.clone()
    };
    assert!(e.restore_provider_retries(&wrong).is_err());
    assert_eq!(e.pending_provider_retries(), 0);
    let report = e.restore_provider_retries(&snapshot).expect("restore");
    assert_eq!(
        report,
        RetryRestore {
            restored: 2,
            expired: 1,
            unknown_provider: 2,
            duplicate: 1,
            refused: 1,
        }
    );
    // An absurd wait is cut to the age at which the pair is dropped anyway.
    env.advance(Duration::from_secs(500));
    assert_eq!(e.retry_provider_requests().await, 1);

    let mut cfg = config();
    cfg.provider_retry.enabled = false;
    let off = Enricher::builder(cfg, env)
        .provider(mock("rep"), slow())
        .build()
        .expect("build");
    let report = off.restore_provider_retries(&snapshot).expect("restore");
    assert_eq!((report.restored, report.refused), (0, 7));
}

fn any_pending() -> impl Strategy<Value = PendingRetry> {
    (
        prop_oneof![Just("rep".to_owned()), ".{0,12}"],
        any::<[u8; 4]>(),
        any::<u32>(),
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(|(provider, ip, attempts, first, not_before)| PendingRetry {
            provider,
            ip: std::net::IpAddr::from(ip),
            attempts,
            first_skipped_ms: first,
            not_before_ms: not_before,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn any_snapshot_is_bounded_and_round_trips(
        pending in proptest::collection::vec(any_pending(), 0..40),
        advance in 0u64..200_000,
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let env = env_at(3_600);
            let mut cfg = config();
            cfg.provider_retry.capacity = 8;
            let e = Enricher::builder(cfg, env.clone())
                .provider(mock("rep"), slow())
                .build()
                .expect("build");
            let snapshot = RetrySnapshot { version: RETRY_SNAPSHOT_VERSION, pending };
            let r = e.restore_provider_retries(&snapshot).expect("restore");
            prop_assert!(r.restored <= 8);
            prop_assert_eq!(
                r.restored + r.expired + r.unknown_provider + r.duplicate + r.refused,
                snapshot.pending.len()
            );
            let taken = e.provider_retry_snapshot();
            prop_assert_eq!(taken.pending.len(), r.restored);
            let json = serde_json::to_string(&taken).expect("json");
            prop_assert_eq!(&serde_json::from_str::<RetrySnapshot>(&json).expect("parse"), &taken);
            env.advance(Duration::from_secs(advance));
            e.retry_provider_requests().await;
            prop_assert!(e.pending_provider_retries() <= 8);
            Ok(())
        })?;
    }
}

#[tokio::test]
async fn a_cancelled_retry_pass_gives_its_pairs_back() {
    let env = env_at(3_600);
    let (gated, gate) = MockProvider::gated("rep");
    let m = Arc::new(gated);
    let mut cfg = config();
    cfg.providers.deadline_ms = 1;
    let e = Enricher::builder(cfg, env.clone())
        .provider(m.clone(), slow())
        .build()
        .expect("build");
    // The gate stays shut: the first lookup waits past the deadline, the second is queued.
    look_up(&e, 0..2).await;
    assert_eq!(e.pending_provider_retries(), 1);
    env.advance(Duration::from_secs(101));
    let running = tokio::spawn({
        let e = e.clone();
        async move { e.retry_provider_requests().await }
    });
    while m.calls() < 2 {
        tokio::task::yield_now().await;
    }
    running.abort();
    assert!(running.await.expect_err("aborted").is_cancelled());
    assert_eq!(e.pending_provider_retries(), 1);
    // The lookups already started end by themselves.
    gate.add_permits(10);
    while m.in_flight() > 0 {
        tokio::task::yield_now().await;
    }
    env.advance(Duration::from_secs(101));
    assert_eq!(
        e.retry_provider_requests().await,
        1,
        "the pair is not stuck"
    );
    assert_eq!(e.pending_provider_retries(), 0);
}

#[tokio::test]
async fn a_circuit_that_opens_during_a_pass_keeps_the_pairs_it_refused() {
    let env = env_at(3_600);
    let m = mock("rep");
    let e = one(
        &env,
        &m,
        ProviderPolicy {
            burst: 2,
            breaker_failures: 1,
            breaker_cooldown_secs: 1_000,
            ..slow()
        },
    );
    look_up(&e, 0..4).await;
    assert_eq!((m.calls(), e.pending_provider_retries()), (2, 2));
    env.advance(Duration::from_secs(200));
    m.set_default(Err(ProviderError::Timeout));
    // Both are admissible when the pass starts; the first failure opens the circuit.
    assert_eq!(e.retry_provider_requests().await, 2);
    assert_eq!(m.calls(), 3);
    assert_eq!(e.pending_provider_retries(), 1, "the refused one waits");
    m.set_default(Ok(ProviderAnswer::NotFound));
    env.advance(Duration::from_secs(1_001));
    assert_eq!(e.retry_provider_requests().await, 1);
    assert_eq!((m.calls(), e.pending_provider_retries()), (4, 0));
    assert_eq!(e.provider_retry_stats().gave_up, 0);
}

#[tokio::test]
async fn a_restored_pair_keeps_its_age() {
    let env = env_at(3_600);
    let mut cfg = config();
    cfg.provider_retry.max_age_secs = 1_000;
    let e = Enricher::builder(cfg.clone(), env.clone())
        .provider(mock("rep"), slow())
        .build()
        .expect("build");
    look_up(&e, 0..2).await;
    env.advance(Duration::from_secs(900));
    let snapshot = e.provider_retry_snapshot();

    // Restarted at the same wall-clock time.
    let env = env_at(3_600 + 900);
    let m = mock("rep");
    let after = Enricher::builder(cfg, env.clone())
        .provider(m.clone(), slow())
        .build()
        .expect("build");
    let report = after.restore_provider_retries(&snapshot).expect("restore");
    assert_eq!(report.restored, 1);
    assert_eq!(
        after.provider_retry_snapshot().pending[0].first_skipped_ms,
        snapshot.pending[0].first_skipped_ms
    );
    // 900 seconds before the restart and 101 after it are more than the 1,000 allowed.
    env.advance(Duration::from_secs(101));
    assert_eq!(after.retry_provider_requests().await, 0);
    assert_eq!(m.calls(), 0);
    assert_eq!(after.provider_retry_stats().gave_up, 1);
}

#[tokio::test]
async fn lookups_skipped_by_an_open_circuit_are_queued() {
    let env = env_at(3_600);
    let m = mock("rep");
    let e = one(
        &env,
        &m,
        ProviderPolicy {
            enabled: true,
            burst: 100,
            rate_per_sec: 100.0,
            breaker_failures: 1,
            breaker_cooldown_secs: 1_000,
            ..ProviderPolicy::default()
        },
    );
    m.set_default(Err(ProviderError::Timeout));
    look_up(&e, 0..1).await;
    // The circuit is open: nothing is sent, and the addresses wait for it.
    look_up(&e, 1..4).await;
    assert_eq!((m.calls(), e.pending_provider_retries()), (1, 3));
    env.advance(Duration::from_secs(999));
    assert_eq!(e.retry_provider_requests().await, 0);
    env.advance(Duration::from_secs(1));
    m.set_default(Ok(ProviderAnswer::NotFound));
    // One probe, then the rest.
    assert_eq!(e.retry_provider_requests().await, 1);
    env.advance(Duration::from_secs(1));
    assert_eq!(e.retry_provider_requests().await, 2);
    let stats = e.provider_retry_stats();
    assert_eq!((stats.queued, stats.gave_up), (0, 0), "{stats:?}");
    assert_eq!(m.calls(), 4);
}

fn with_quota_file(path: &std::path::Path, env: &Arc<TestEnv>, m: &Arc<MockProvider>) -> Enricher {
    let mut cfg = config();
    cfg.providers.quota_file = Some(path.to_owned());
    Enricher::builder(cfg, env.clone())
        .provider(
            m.clone(),
            ProviderPolicy {
                enabled: true,
                burst: 100,
                rate_per_sec: 100.0,
                daily_quota: Some(3),
                ..ProviderPolicy::default()
            },
        )
        .build()
        .expect("build")
}

#[tokio::test]
async fn the_quota_used_today_survives_a_restart() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("quota.json");
    let env = env_at(3_600);
    let m = mock("rep");
    let e = with_quota_file(&path, &env, &m);
    look_up(&e, 0..2).await;
    drop(e);
    // The next process has one call left today.
    let e = with_quota_file(&path, &env, &m);
    assert_eq!(e.provider_health()[0].quota_used_today, 2);
    look_up(&e, 10..13).await;
    assert_eq!(m.calls(), 3);
    assert_eq!(e.pending_provider_retries(), 2);
    drop(e);
    let e = with_quota_file(&path, &env, &m);
    look_up(&e, 20..21).await;
    assert_eq!(m.calls(), 3, "used up");
    drop(e);
    // And a new day is a new quota.
    env.advance(Duration::from_secs(86_400));
    let e = with_quota_file(&path, &env, &m);
    look_up(&e, 30..31).await;
    assert_eq!(m.calls(), 4);
    assert_eq!(e.provider_health()[0].quota_used_today, 1);
}

#[tokio::test]
async fn the_quota_is_counted_before_the_request_is_sent() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("quota.json");
    let env = env_at(3_600);
    let (m, gate) = MockProvider::gated("rep");
    let m = Arc::new(m);
    m.set_default(Ok(ProviderAnswer::NotFound));
    let e = with_quota_file(&path, &env, &m);
    e.prefetch(addr(0), None);
    for _ in 0..200 {
        if m.in_flight() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(m.in_flight(), 1);
    // The process dies here: what it sent is on record.
    let written = std::fs::read_to_string(&path).expect("quota file");
    assert!(written.contains("\"used\":1"), "{written}");
    gate.add_permits(1);
}

#[tokio::test]
async fn a_broken_quota_file_stops_the_start() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("quota.json");
    std::fs::write(&path, "not json").expect("write");
    let mut cfg = config();
    cfg.providers.quota_file = Some(path);
    let built = Enricher::builder(cfg, env_at(0)).build();
    assert!(built.is_err());
}
