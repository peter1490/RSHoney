//! Limits, timeouts, pacing and shutdown, under paused time.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_proto_tds::codec::packet::{PacketHeader, ptype, status};
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::request::encode_sql_batch;
use rsh_proto_tds::{AnomalyKind, EndReason, TdsEventKind, TdsPersona};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[tokio::test(start_paused = true)]
async fn login_timeout_applies_before_login() {
    let (s, _) = services();
    let (mut c, h) = spawn(alpha(), s);
    let started = Instant::now();
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.end_reason,
        EndReason::Timeout {
            state: "login".into()
        }
    );
    assert_eq!(started.elapsed().as_secs(), 30);
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_applies_after_login() {
    let (s, _) = services();
    let (mut c, h) = spawn(beta(), s);
    let _ = logged_in(&mut c, "beta_user", "beta-pass").await;
    let started = Instant::now();
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.end_reason,
        EndReason::Timeout {
            state: "idle".into()
        }
    );
    assert_eq!(started.elapsed().as_secs(), 120);
    assert!(c.expect_closed().await);
}

#[tokio::test(start_paused = true)]
async fn session_timeout_caps_an_active_session() {
    let mut p = persona("alpha");
    p.timeouts.session_secs = 100;
    p.timeouts.idle_secs = 60;
    let (s, _) = services();
    let (mut c, h) = spawn(Arc::new(p), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(30)).await;
        if c.read_or_closed_after_batch().await {
            break;
        }
    }
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.end_reason,
        EndReason::Timeout {
            state: "session".into()
        }
    );
}

trait BatchProbe {
    async fn read_or_closed_after_batch(&mut self) -> bool;
}

impl BatchProbe for Client<tokio::io::DuplexStream> {
    /// Sends a batch; true when the server has closed instead of answering.
    async fn read_or_closed_after_batch(&mut self) -> bool {
        use tokio::io::AsyncWriteExt;
        let (bytes, _) = rsh_proto_tds::codec::packet::frame(
            ptype::SQL_BATCH,
            0,
            &encode_sql_batch(Some(&[]), "SET NOCOUNT ON"),
            4096,
            0,
            1,
        );
        if self.io.write_all(&bytes).await.is_err() {
            return true;
        }
        self.read().await.is_none()
    }
}

#[tokio::test(start_paused = true)]
async fn message_limit_ends_the_session() {
    let (s, _) = services();
    let (mut c, h) = spawn(beta(), s);
    let _ = logged_in(&mut c, "beta_user", "beta-pass").await;
    for _ in 0..50 {
        let _ = c.batch("SET NOCOUNT ON").await;
    }
    c.send(
        ptype::SQL_BATCH,
        &encode_sql_batch(Some(&[]), "SET NOCOUNT ON"),
    )
    .await;
    assert!(c.expect_closed().await);
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::MessageLimit);
    assert_eq!(summary.batches, 50);
}

#[tokio::test(start_paused = true)]
async fn input_limit_ends_the_session() {
    let mut p = persona("alpha");
    p.limits.max_input_bytes = 4000;
    let (s, _) = services();
    let (mut c, h) = spawn(Arc::new(p), s);
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    let filler = "x".repeat(1500);
    let mut closed = false;
    for _ in 0..10 {
        if c.read_or_closed_after_batch_text(&filler).await {
            closed = true;
            break;
        }
    }
    assert!(closed);
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::InputLimit);
    assert!(summary.bytes_in <= 4000);
}

trait TextProbe {
    async fn read_or_closed_after_batch_text(&mut self, sql: &str) -> bool;
}

impl TextProbe for Client<tokio::io::DuplexStream> {
    async fn read_or_closed_after_batch_text(&mut self, sql: &str) -> bool {
        use tokio::io::AsyncWriteExt;
        let (bytes, _) = rsh_proto_tds::codec::packet::frame(
            ptype::SQL_BATCH,
            0,
            &encode_sql_batch(Some(&[]), sql),
            4096,
            0,
            1,
        );
        if self.io.write_all(&bytes).await.is_err() {
            return true;
        }
        self.read().await.is_none()
    }
}

#[tokio::test(start_paused = true)]
async fn oversized_message_and_packet_are_refused_before_buffering() {
    // Message larger than max_message_bytes (beta: 256 KiB), sent in 16 KiB packets.
    let (s, log) = services();
    let (mut c, h) = spawn(beta(), s);
    let _ = logged_in(&mut c, "beta_user", "beta-pass").await;
    c.packet_size = 16384;
    let big = encode_sql_batch(Some(&[]), &"y".repeat(200_000));
    c.send(ptype::SQL_BATCH, &big).await;
    assert!(c.expect_closed().await);
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::PolicyClose);
    assert!(summary.peak_buffered <= 16384 + 16 * 1024);
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: AnomalyKind::Framing,
            ..
        }
    )));

    // A packet header announcing more than max_packet_len (beta: 16384).
    let (s, _) = services();
    let (mut c, h) = spawn(beta(), s);
    let _ = logged_in(&mut c, "beta_user", "beta-pass").await;
    let hdr = PacketHeader {
        ptype: ptype::SQL_BATCH,
        status: status::EOM,
        length: 40_000,
        spid: 0,
        packet_id: 1,
        window: 0,
    };
    c.send_raw(&hdr.to_bytes()).await;
    assert!(c.expect_closed().await);
    assert_eq!(h.await.unwrap().unwrap().end_reason, EndReason::PolicyClose);

    // A header shorter than itself.
    let (s, _) = services();
    let (mut c, h) = spawn(alpha(), s);
    c.send_raw(&[0x12, 0x01, 0x00, 0x04, 0, 0, 1, 0]).await;
    assert!(c.expect_closed().await);
    assert_eq!(h.await.unwrap().unwrap().end_reason, EndReason::PolicyClose);
}

#[tokio::test(start_paused = true)]
async fn pacing_delays_prelogin_and_login() {
    let (s, _) = services();
    let (mut c, _h) = spawn(beta(), s);
    let t0 = Instant::now();
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    assert_eq!(t0.elapsed(), Duration::from_millis(5));
    let t1 = Instant::now();
    let _ = c.login(&login_as("beta_user", "beta-pass", "")).await;
    assert_eq!(t1.elapsed(), Duration::from_millis(50));
}

#[tokio::test(start_paused = true)]
async fn shutdown_ends_waiting_sessions() {
    let token = CancellationToken::new();
    let (s, _) = services();
    let (mut c, h) = spawn(alpha(), s.with_shutdown(token.clone()));
    let _ = logged_in(&mut c, "sa", "alpha-pass").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    token.cancel();
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::Shutdown);
}

#[tokio::test(start_paused = true)]
async fn write_timeout_when_the_client_never_reads() {
    let mut p: TdsPersona = persona("alpha");
    p.timeouts.write_secs = 5;
    let (client, server) = tokio::io::duplex(64);
    let (s, _) = services();
    let h = tokio::spawn(rsh_proto_tds::serve_connection(
        server,
        rsh_base::ConnInfo::for_test(),
        Arc::new(p),
        Arc::new(s),
        env(),
    ));
    let mut c = Client::new(client);
    // Send pre-login and login without reading anything back.
    c.send(ptype::PRELOGIN, &prelogin_payload(encrypt::NOT_SUP, false))
        .await;
    c.send(ptype::LOGIN7, &login_as("sa", "alpha-pass", "").encode())
        .await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.end_reason,
        EndReason::Timeout {
            state: "write".into()
        }
    );
}

/// A connection to which nothing is said (here a login without a pre-login, under the captured
/// persona) still shows the credentials sent over it, but only so many, and its messages count
/// against the message limit like any others.
#[tokio::test(start_paused = true)]
async fn login_records_on_a_silent_connection_are_bounded() {
    let captured = include_str!("fixtures/captured-babelfish-5.4.0/persona.yaml");
    let mut p = TdsPersona::from_yaml(captured).expect("captured persona loads");
    let records = p.limits.max_unheard_logins;
    p.limits.max_messages = 200;
    let (s, log) = services();
    let (mut c, h) = spawn(Arc::new(p), s);
    let login = login_as("sa", "guess", "master").encode();
    let (bytes, _) = rsh_proto_tds::codec::packet::frame(ptype::LOGIN7, 0, &login, 4096, 0, 1);
    for _ in 0..2_000 {
        if tokio::io::AsyncWriteExt::write_all(&mut c.io, &bytes)
            .await
            .is_err()
        {
            break;
        }
    }
    assert!(c.expect_closed().await);
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::MessageLimit);
    let events = log.events();
    let credentials = events
        .iter()
        .filter(|e| matches!(e.kind, TdsEventKind::Credential { .. }))
        .count();
    assert!(
        credentials > 1 && credentials <= records as usize + 1,
        "{credentials} credentials recorded"
    );
    assert!(events.iter().any(|e| matches!(
        &e.kind,
        TdsEventKind::Anomaly {
            kind: AnomalyKind::LimitReached,
            ..
        }
    )));
}
