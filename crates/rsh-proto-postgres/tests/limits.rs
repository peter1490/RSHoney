//! Size limits, statement and prepared-statement limits, timeouts (under paused time),
//! pacing, input limit and shutdown.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_proto_postgres::{AnomalyKind, EndReason, PgEventKind, PgServices};
use tokio_util::sync::CancellationToken;

fn has_anomaly(ev: &[rsh_proto_postgres::PgEvent], f: impl Fn(&AnomalyKind) -> bool) -> bool {
    ev.iter()
        .any(|e| matches!(&e.kind, PgEventKind::Anomaly { kind } if f(kind)))
}

#[tokio::test]
async fn invalid_startup_length_close_and_error() {
    let mut h = start(Opts::new(alpha()));
    send(&mut h.client, &[0, 0, 0, 4, 0, 3, 0, 0]).await;
    assert!(until_close(&mut h.client).await.is_empty());
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::Oversized);
    assert!(has_anomaly(&ev, |k| matches!(
        k,
        AnomalyKind::InvalidStartupLength { length: 4 }
    )));

    let mut h = start(Opts::new(beta()));
    send(&mut h.client, &[0x7f, 0, 0, 0]).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'M').as_deref(), Some("beta: startup length"));
    finish(h).await;
}

#[tokio::test]
async fn too_many_startup_params() {
    let mut h = start(Opts::new(beta()));
    let names: Vec<String> = (0..20).map(|i| format!("p{i}")).collect();
    let mut params: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
    params.insert(0, ("user", "legacy"));
    send(&mut h.client, &startup(&params)).await;
    let m = read_msg(&mut h.client).await.unwrap();
    // No message type at startup: the `{type}` placeholder renders empty.
    assert_eq!(m.field(b'M').as_deref(), Some("beta: protocol "));
    finish(h).await;
}

#[tokio::test]
async fn oversized_and_bad_length_messages() {
    // Beta: non-query messages above 2048 bytes get the persona error, then close.
    let mut h = start(Opts::new(beta()));
    login_md5(&mut h).await;
    let mut b = vec![b'B'];
    b.extend_from_slice(&5000u32.to_be_bytes());
    send(&mut h.client, &b).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'M').as_deref(), Some("beta: message too large"));
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::Oversized);
    assert!(has_anomaly(&ev, |k| matches!(
        k,
        AnomalyKind::Oversized {
            tag: b'B',
            length: 5000
        }
    )));

    // A query of the same size is fine for beta (large types QP).
    let mut h = start(Opts::new(beta()));
    login_md5(&mut h).await;
    let text = format!("select '{}'", "x".repeat(4000));
    send(&mut h.client, &query(&text)).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "EZ");
    finish(h).await;

    // Length below 4.
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    send(&mut h.client, &[b'Q', 0, 0, 0, 2]).await;
    assert!(until_close(&mut h.client).await.is_empty());
    let (_, ev) = finish(h).await;
    assert!(has_anomaly(&ev, |k| matches!(
        k,
        AnomalyKind::BadLength {
            tag: b'Q',
            length: 2
        }
    )));
}

#[tokio::test]
async fn statement_and_prepared_limits() {
    let mut h = start(Opts::new(beta()));
    login_md5(&mut h).await;
    send(
        &mut h.client,
        &query("begin; begin; begin; begin; begin; begin"),
    )
    .await;
    let ms = until_ready(&mut h.client).await;
    // Four statements examined: BEGIN, then three warnings — beta's descriptor is the shared
    // illustrative one.
    assert_eq!(ms.iter().filter(|m| m.tag == b'C').count(), 4);
    let mut b = parse("a", "SELECT 1", &[]);
    b.extend(parse("b", "SELECT 1", &[]));
    b.extend(parse("c", "SELECT 1", &[]));
    b.extend(sync());
    send(&mut h.client, &b).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "11EZ");
    assert_eq!(
        ms[2].field(b'M').as_deref(),
        Some("beta: out of statement slots")
    );
    let (_, ev) = finish(h).await;
    assert!(has_anomaly(&ev, |k| matches!(
        k,
        AnomalyKind::TooManyStatements { count: 6 }
    )));
    assert!(has_anomaly(&ev, |k| matches!(
        k,
        AnomalyKind::TooManyPrepared
    )));
}

#[tokio::test]
async fn event_text_is_truncated() {
    let mut h = start(Opts::new(beta()));
    login_md5(&mut h).await;
    let text = format!("select '{}' from nowhere", "y".repeat(1000));
    send(&mut h.client, &query(&text)).await;
    until_ready(&mut h.client).await;
    let (_, ev) = finish(h).await;
    let raw = ev
        .iter()
        .find_map(|e| match &e.kind {
            PgEventKind::Statement { raw, .. } => Some(raw.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(raw.len(), 256);
}

#[tokio::test(start_paused = true)]
async fn authentication_timeout_with_and_without_error() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[("user", "clearuser"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    let t0 = tokio::time::Instant::now();
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'M').as_deref(), Some("example: login too slow"));
    assert!(t0.elapsed() >= Duration::from_millis(29_000));
    let (s, ev) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "authentication".into()
        }
    );
    assert!(
        ev.iter().any(
            |e| matches!(&e.kind, PgEventKind::Timeout { state } if state == "authentication")
        )
    );

    // Beta closes silently; the timer also covers a client that never sends a startup packet.
    let mut h = start(Opts::new(beta()));
    let t0 = tokio::time::Instant::now();
    assert!(until_close(&mut h.client).await.is_empty());
    assert!(t0.elapsed() >= Duration::from_millis(5_000));
    finish(h).await;
}

#[tokio::test(start_paused = true)]
async fn idle_timeouts() {
    // Beta: idle 20 s, silent.
    let mut h = start(Opts::new(beta()));
    login_md5(&mut h).await;
    let t0 = tokio::time::Instant::now();
    assert!(
        until_close_within(&mut h.client, Duration::from_secs(3600))
            .await
            .is_empty()
    );
    assert!(t0.elapsed() >= Duration::from_millis(20_000));
    let (s, _) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "idle".into()
        }
    );

    // Alpha: no idle limit outside a block, 60 s inside one, with a fatal error.
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    send(&mut h.client, &query("BEGIN")).await;
    until_ready(&mut h.client).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: idle in block too long")
    );
    let (s, _) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "idle_in_transaction".into()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn session_time_limit() {
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    let t0 = tokio::time::Instant::now();
    assert!(
        until_close_within(&mut h.client, Duration::from_secs(7200))
            .await
            .is_empty()
    );
    assert!(t0.elapsed() >= Duration::from_millis(3_590_000));
    let (s, _) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "session".into()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn response_pacing() {
    let mut p = alpha();
    p.pacing.query_ms = (250, 250);
    p.pacing.auth_failure_ms = 1500;
    let mut h = start(Opts::new(p.clone()));
    login_clear(&mut h, "appdb").await;
    let t0 = tokio::time::Instant::now();
    send(&mut h.client, &query("SELECT 1")).await;
    until_ready(&mut h.client).await;
    assert!(t0.elapsed() >= Duration::from_millis(250));
    finish(h).await;

    let mut h = start(Opts::new(p));
    send(
        &mut h.client,
        &startup(&[("user", "clearuser"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    let t0 = tokio::time::Instant::now();
    send(&mut h.client, &password("wrong")).await;
    let _ = read_msg(&mut h.client).await.unwrap();
    assert!(t0.elapsed() >= Duration::from_millis(1500));
    finish(h).await;
}

#[tokio::test]
async fn input_limit() {
    let mut p = alpha();
    p.limits.max_input_bytes = 2000;
    let mut h = start(Opts::new(p));
    login_clear(&mut h, "appdb").await;
    let mut b = Vec::new();
    for _ in 0..200 {
        b.extend(query("SELECT 1"));
    }
    let writer = tokio::spawn(async move {
        let _ = tokio::io::AsyncWriteExt::write_all(&mut h.client, &b).await;
        h
    });
    let mut h = writer.await.unwrap();
    let _ = until_close(&mut h.client).await;
    let (s, _) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::InputLimit);
}

#[tokio::test]
async fn shutdown_signal() {
    let token = CancellationToken::new();
    let mut opts = Opts::new(alpha());
    opts.services = Some(
        PgServices::new(Arc::new(responder()))
            .with_backend_pid(1)
            .with_shutdown(token.clone()),
    );
    let mut h = start(opts);
    login_clear(&mut h, "appdb").await;
    token.cancel();
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'C').as_deref(), Some("57P01"));
    let (s, _) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::Shutdown);
}

#[tokio::test]
async fn client_close_mid_message() {
    let mut h = start(Opts::new(alpha()));
    login_clear(&mut h, "appdb").await;
    send(&mut h.client, &[b'Q', 0, 0, 0, 100, b's']).await;
    let Harness { client, task, .. } = h;
    drop(client);
    let s = task.await.unwrap().unwrap();
    assert_eq!(s.end_reason, EndReason::ClientClosed);
}
