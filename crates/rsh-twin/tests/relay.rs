//! Relay behaviour: stream mode and exchange mode, tap, limits, teardown, revocation.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_twin::{
    DestroyReason, Direction, ExchangeLimits, LimitKind, RecordingObserver, RecordingTap,
    RelayContext, RelayEnd, RelayError, RelayLimits, RelayMode, ResponseBoundary, TwinEvent,
    TwinId, exchange, exchange_with_lease, relay_stream, relay_to_lease,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn limits() -> RelayLimits {
    RelayLimits {
        max_duration_ms: 60_000,
        idle_timeout_ms: 10_000,
        max_bytes_to_twin: 1 << 20,
        max_bytes_from_twin: 1 << 20,
        chunk_size: 4096,
        connect_timeout_ms: 2_000,
        shutdown_timeout_ms: 500,
        bandwidth_bytes_per_sec: None,
    }
}

fn exchange_limits() -> ExchangeLimits {
    ExchangeLimits {
        max_request_bytes: 64 * 1024,
        max_response_bytes: 1 << 20,
        connect_timeout_ms: 2_000,
        write_timeout_ms: 2_000,
        first_byte_timeout_ms: 2_000,
        quiet_ms: 200,
        total_timeout_ms: 10_000,
        chunk_size: 4096,
        half_close_after_request: false,
    }
}

fn ctx(tap: Arc<RecordingTap>, obs: Arc<RecordingObserver>) -> RelayContext {
    RelayContext {
        session_id: "ses_relay".into(),
        twin_id: TwinId::parse("twn0000000000000001").expect("id"),
        service: "http".into(),
        env: Arc::new(TestEnv::default()),
        tap,
        observer: obs,
        cancel: CancellationToken::new(),
        activity: None,
    }
}

/// A twin that upper-cases what it reads, until EOF, then closes.
fn upper_twin(mut io: DuplexStream) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let mut seen = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match io.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = &buf[..n];
                    seen.extend_from_slice(chunk);
                    if io.write_all(&chunk.to_ascii_uppercase()).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = io.shutdown().await;
        seen
    })
}

#[tokio::test]
async fn stream_relay_copies_both_ways_and_taps_every_chunk() {
    let (mut attacker, attacker_side) = duplex(64 * 1024);
    let (twin_side, twin) = duplex(64 * 1024);
    let twin_task = upper_twin(twin);
    let tap = Arc::new(RecordingTap::new(1 << 20));
    let obs = Arc::new(RecordingObserver::default());
    let c = ctx(tap.clone(), obs.clone());
    let relay =
        tokio::spawn(async move { relay_stream(attacker_side, twin_side, &c, &limits()).await });

    attacker.write_all(b"hello ").await.expect("write");
    let mut got = [0u8; 6];
    attacker.read_exact(&mut got).await.expect("read");
    assert_eq!(&got, b"HELLO ");
    attacker.write_all(b"twin").await.expect("write");
    attacker.shutdown().await.expect("half close");
    let mut rest = Vec::new();
    attacker.read_to_end(&mut rest).await.expect("read rest");
    assert_eq!(rest, b"TWIN");

    let summary = relay.await.expect("join").expect("relay");
    assert_eq!(summary.end, RelayEnd::Closed);
    assert_eq!(summary.mode, RelayMode::Stream);
    assert_eq!(summary.bytes_to_twin, 10);
    assert_eq!(summary.bytes_from_twin, 10);
    assert_eq!(twin_task.await.expect("twin"), b"hello twin");
    assert_eq!(tap.bytes(Direction::ToTwin), b"hello twin");
    assert_eq!(tap.bytes(Direction::FromTwin), b"HELLO TWIN");
    let to_twin: Vec<_> = tap
        .chunks()
        .into_iter()
        .filter(|c| c.direction == Direction::ToTwin)
        .collect();
    assert_eq!(to_twin[0].offset, 0);
    assert_eq!(to_twin[1].offset, 6);
    assert_eq!(
        obs.count(|e| matches!(e, TwinEvent::RelayFinished { .. })),
        1
    );
}

#[tokio::test]
async fn byte_limit_cuts_and_ends_the_relay() {
    let (mut attacker, attacker_side) = duplex(64 * 1024);
    let (twin_side, mut twin) = duplex(64 * 1024);
    let tap = Arc::new(RecordingTap::new(1 << 20));
    let obs = Arc::new(RecordingObserver::default());
    let c = ctx(tap.clone(), obs.clone());
    let mut l = limits();
    l.max_bytes_to_twin = 4;
    let relay = tokio::spawn(async move { relay_stream(attacker_side, twin_side, &c, &l).await });
    attacker.write_all(b"0123456789").await.expect("write");
    let summary = relay.await.expect("join").expect("relay");
    assert_eq!(
        summary.end,
        RelayEnd::Limit {
            limit: LimitKind::BytesToTwin
        }
    );
    let mut got = Vec::new();
    twin.read_to_end(&mut got).await.expect("twin read");
    assert_eq!(got, b"0123", "only the allowed prefix is forwarded");
    let chunks = tap.chunks();
    assert_eq!(chunks[0].data, b"0123456789", "tap keeps the raw bytes");
    assert_eq!(chunks[0].forwarded, 4);
    assert_eq!(
        obs.count(|e| matches!(
            e,
            TwinEvent::LimitHit {
                limit: LimitKind::BytesToTwin,
                ..
            }
        )),
        1
    );
    // The attacker side is torn down.
    let mut rest = Vec::new();
    attacker.read_to_end(&mut rest).await.expect("eof");
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_ends_a_silent_relay() {
    let (_attacker, attacker_side) = duplex(1024);
    let (twin_side, _twin) = duplex(1024);
    let c = ctx(
        Arc::new(RecordingTap::new(0)),
        Arc::new(RecordingObserver::default()),
    );
    let summary = relay_stream(attacker_side, twin_side, &c, &limits())
        .await
        .expect("relay");
    assert_eq!(
        summary.end,
        RelayEnd::Limit {
            limit: LimitKind::RelayIdle
        }
    );
}

#[tokio::test(start_paused = true)]
async fn idle_timer_is_reset_by_traffic_and_duration_limit_applies() {
    let (mut attacker, attacker_side) = duplex(64 * 1024);
    let (twin_side, twin) = duplex(64 * 1024);
    let _twin_task = upper_twin(twin);
    let c = ctx(
        Arc::new(RecordingTap::new(1 << 20)),
        Arc::new(RecordingObserver::new(0)),
    );
    let mut l = limits();
    l.idle_timeout_ms = 1_000;
    l.max_duration_ms = 5_000;
    let relay = tokio::spawn(async move { relay_stream(attacker_side, twin_side, &c, &l).await });
    // Traffic every 600 ms keeps the relay alive past the idle timeout until the duration cap.
    let writer = tokio::spawn(async move {
        let mut buf = [0u8; 1];
        for _ in 0..20 {
            if attacker.write_all(b"x").await.is_err()
                || attacker.read_exact(&mut buf).await.is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
    });
    let summary = relay.await.expect("join").expect("relay");
    assert_eq!(
        summary.end,
        RelayEnd::Limit {
            limit: LimitKind::RelayDuration
        }
    );
    assert!(summary.bytes_to_twin >= 8);
    writer.abort();
}

#[tokio::test]
async fn revocation_stops_the_relay() {
    let (_attacker, attacker_side) = duplex(1024);
    let (twin_side, _twin) = duplex(1024);
    let c = ctx(
        Arc::new(RecordingTap::new(0)),
        Arc::new(RecordingObserver::default()),
    );
    let cancel = c.cancel.clone();
    let relay =
        tokio::spawn(async move { relay_stream(attacker_side, twin_side, &c, &limits()).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    cancel.cancel();
    let summary = relay.await.expect("join").expect("relay");
    assert_eq!(summary.end, RelayEnd::Cancelled);

    let c = ctx(
        Arc::new(RecordingTap::new(0)),
        Arc::new(RecordingObserver::default()),
    );
    c.cancel.cancel();
    let (_a, a) = duplex(16);
    let (t, _b) = duplex(16);
    assert!(matches!(
        relay_stream(a, t, &c, &limits()).await,
        Err(RelayError::Revoked)
    ));
}

#[tokio::test(start_paused = true)]
async fn bandwidth_cap_slows_the_copy() {
    let (mut attacker, attacker_side) = duplex(64 * 1024);
    let (twin_side, mut twin) = duplex(64 * 1024);
    let c = ctx(
        Arc::new(RecordingTap::new(1 << 20)),
        Arc::new(RecordingObserver::default()),
    );
    let mut l = limits();
    l.bandwidth_bytes_per_sec = Some(1_000);
    l.chunk_size = 500;
    l.idle_timeout_ms = 60_000;
    let start = tokio::time::Instant::now();
    let relay = tokio::spawn(async move { relay_stream(attacker_side, twin_side, &c, &l).await });
    attacker.write_all(&[7u8; 5_000]).await.expect("write");
    attacker.shutdown().await.expect("close");
    let mut got = Vec::new();
    twin.read_to_end(&mut got).await.expect("read");
    let elapsed = start.elapsed();
    assert_eq!(got.len(), 5_000);
    assert!(elapsed >= Duration::from_millis(4_500), "{elapsed:?}");
    drop(twin);
    let _ = relay.await;
}

#[tokio::test]
async fn invalid_limits_are_rejected() {
    let c = ctx(
        Arc::new(RecordingTap::new(0)),
        Arc::new(RecordingObserver::default()),
    );
    let (_a, a) = duplex(16);
    let (t, _b) = duplex(16);
    let mut l = limits();
    l.chunk_size = 1;
    assert!(matches!(
        relay_stream(a, t, &c, &l).await,
        Err(RelayError::Limits(_))
    ));
}

/// A twin that reads one request, then sends `response` in two writes.
fn responding_twin(mut io: DuplexStream, response: Vec<u8>, close: bool) {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let _ = io.read(&mut buf).await;
        let mid = response.len() / 2;
        let _ = io.write_all(&response[..mid]).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = io.write_all(&response[mid..]).await;
        if close {
            let _ = io.shutdown().await;
        } else {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

#[tokio::test]
async fn exchange_returns_the_response_until_close() {
    let (ours, theirs) = duplex(64 * 1024);
    responding_twin(theirs, RESPONSE.to_vec(), true);
    let tap = Arc::new(RecordingTap::new(1 << 20));
    let obs = Arc::new(RecordingObserver::default());
    let c = ctx(tap.clone(), obs.clone());
    let out = exchange(
        ours,
        b"GET / HTTP/1.1\r\n\r\n",
        &c,
        &exchange_limits(),
        None,
    )
    .await
    .expect("exchange");
    assert_eq!(&out.response[..], RESPONSE);
    assert_eq!(out.summary.end, RelayEnd::Closed);
    assert_eq!(out.summary.mode, RelayMode::Exchange);
    assert_eq!(out.summary.bytes_to_twin, 18);
    assert_eq!(out.summary.bytes_from_twin, RESPONSE.len() as u64);
    assert!(out.first_byte_after.is_some());
    assert_eq!(tap.bytes(Direction::ToTwin), b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(tap.bytes(Direction::FromTwin), RESPONSE);
    assert_eq!(
        obs.count(|e| matches!(e, TwinEvent::RelayFinished { .. })),
        1
    );
}

#[tokio::test]
async fn exchange_ends_on_quiet_or_boundary() {
    let (ours, theirs) = duplex(64 * 1024);
    responding_twin(theirs, RESPONSE.to_vec(), false);
    let c = ctx(
        Arc::new(RecordingTap::new(1 << 20)),
        Arc::new(RecordingObserver::default()),
    );
    let out = exchange(ours, b"GET /", &c, &exchange_limits(), None)
        .await
        .expect("exchange");
    assert_eq!(out.summary.end, RelayEnd::Quiet);
    assert_eq!(&out.response[..], RESPONSE);

    struct ContentLength;
    impl ResponseBoundary for ContentLength {
        fn is_complete(&self, r: &[u8]) -> bool {
            r.ends_with(b"hello")
        }
    }
    let (ours, theirs) = duplex(64 * 1024);
    responding_twin(theirs, RESPONSE.to_vec(), false);
    let mut l = exchange_limits();
    l.quiet_ms = 60_000;
    let out = exchange(ours, b"GET /", &c, &l, Some(&ContentLength))
        .await
        .expect("exchange");
    assert_eq!(out.summary.end, RelayEnd::Complete);
}

#[tokio::test]
async fn exchange_limits_are_enforced() {
    let c = ctx(
        Arc::new(RecordingTap::new(1 << 20)),
        Arc::new(RecordingObserver::default()),
    );
    // Response size cap.
    let (ours, theirs) = duplex(64 * 1024);
    responding_twin(theirs, RESPONSE.to_vec(), true);
    let mut l = exchange_limits();
    l.max_response_bytes = 10;
    let out = exchange(ours, b"GET /", &c, &l, None)
        .await
        .expect("exchange");
    assert_eq!(out.response.len(), 10);
    assert_eq!(
        out.summary.end,
        RelayEnd::Limit {
            limit: LimitKind::ResponseBytes
        }
    );
    // No response at all.
    let (ours, _silent) = duplex(1024);
    let mut l = exchange_limits();
    l.first_byte_timeout_ms = 50;
    let out = exchange(ours, b"GET /", &c, &l, None)
        .await
        .expect("exchange");
    assert!(out.response.is_empty());
    assert_eq!(
        out.summary.end,
        RelayEnd::Limit {
            limit: LimitKind::ExchangeTime
        }
    );
    // Oversized request.
    let (ours, _t) = duplex(1024);
    let mut l = exchange_limits();
    l.max_request_bytes = 3;
    assert!(matches!(
        exchange(ours, b"GET /", &c, &l, None).await,
        Err(RelayError::Limits(_))
    ));
}

/// A TCP "twin service" that answers one HTTP-like request per connection.
async fn tcp_service() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(RESPONSE).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn relays_through_a_pool_lease_and_stop_on_session_end() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 2));
    h.driver.set_service_target("http", tcp_service().await);
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    let tap = Arc::new(RecordingTap::new(1 << 20));
    let c = RelayContext::for_lease(&lease, "http", h.env.clone(), tap.clone(), h.obs.clone());

    let out = exchange_with_lease(
        &lease,
        "http",
        b"GET / HTTP/1.1\r\n\r\n",
        &c,
        &exchange_limits(),
        None,
    )
    .await
    .expect("exchange");
    assert_eq!(&out.response[..], RESPONSE);

    let (mut attacker, attacker_side) = duplex(64 * 1024);
    let summary = {
        let lease = lease.clone();
        let c = c.clone();
        tokio::spawn(
            async move { relay_to_lease(attacker_side, &lease, "http", &c, &limits()).await },
        )
    };
    attacker
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .await
        .expect("write");
    let mut got = Vec::new();
    attacker.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, RESPONSE);
    drop(attacker);
    let summary = summary.await.expect("join").expect("relay");
    assert!(matches!(
        summary.end,
        RelayEnd::Closed | RelayEnd::Error { .. }
    ));

    // Activity on the lease feeds the idle limit; ending the session revokes later relays.
    h.pool.end_session("s1", DestroyReason::SessionEnded).await;
    assert!(matches!(
        exchange_with_lease(&lease, "http", b"x", &c, &exchange_limits(), None).await,
        Err(RelayError::Revoked)
    ));
    let (_a, a) = duplex(16);
    assert!(matches!(
        relay_to_lease(a, &lease, "http", &c, &limits()).await,
        Err(RelayError::Revoked)
    ));
    // Unknown services are refused.
    h.pool.maintain().await;
    let other = h.pool.acquire(&kind("web"), "s2").await.expect("lease");
    let c2 = RelayContext::for_lease(&other, "ssh", h.env.clone(), tap, h.obs.clone());
    assert!(matches!(
        exchange_with_lease(&other, "ssh", b"x", &c2, &exchange_limits(), None).await,
        Err(RelayError::UnknownService(_))
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Arbitrary chunks in both directions: no panic, lossless delivery, tap matches.
    #[test]
    fn stream_relay_is_lossless(
        up in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..512), 0..8),
        down in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..512), 0..8),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async move {
            let (mut attacker, attacker_side) = duplex(1 << 16);
            let (twin_side, mut twin) = duplex(1 << 16);
            let tap = Arc::new(RecordingTap::new(1 << 20));
            let c = ctx(tap.clone(), Arc::new(RecordingObserver::default()));
            let relay = tokio::spawn(async move { relay_stream(attacker_side, twin_side, &c, &limits()).await });
            let up_all: Vec<u8> = up.concat();
            let down_all: Vec<u8> = down.concat();
            let a = tokio::spawn(async move {
                for chunk in &up { attacker.write_all(chunk).await.expect("w"); }
                attacker.shutdown().await.expect("s");
                let mut got = Vec::new();
                attacker.read_to_end(&mut got).await.expect("r");
                got
            });
            let t = tokio::spawn(async move {
                for chunk in &down { twin.write_all(chunk).await.expect("w"); }
                twin.shutdown().await.expect("s");
                let mut got = Vec::new();
                twin.read_to_end(&mut got).await.expect("r");
                got
            });
            let at_attacker = a.await.expect("a");
            let at_twin = t.await.expect("t");
            let summary = relay.await.expect("join").expect("relay");
            assert_eq!(summary.end, RelayEnd::Closed);
            assert_eq!(at_twin, up_all);
            assert_eq!(at_attacker, down_all);
            assert_eq!(tap.bytes(Direction::ToTwin), up_all);
            assert_eq!(tap.bytes(Direction::FromTwin), down_all);
        });
    }
}

/// A twin that stops reading cannot hold a revoked session in the request write.
#[tokio::test]
async fn revocation_interrupts_a_blocked_request_write() {
    let ctx = ctx(
        Arc::new(RecordingTap::new(1 << 20)),
        Arc::new(RecordingObserver::default()),
    );
    // A pipe of 16 bytes that nothing reads.
    let (twin, _silent) = duplex(16);
    let cancel = ctx.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
    });
    let limits = ExchangeLimits {
        write_timeout_ms: 60_000,
        ..exchange_limits()
    };
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        exchange(twin, &[b'x'; 4096], &ctx, &limits, None),
    )
    .await
    .expect("interrupted long before the write timeout")
    .expect("outcome");
    assert_eq!(outcome.summary.end, RelayEnd::Cancelled);
    assert!(outcome.response.is_empty());
}
