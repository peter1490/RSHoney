//! Bounds and timeouts, under paused time.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::Env;
use rsh_proto_redis::resp::ProtoError;
use rsh_proto_redis::{EndReason, RedisEventKind, RedisPersona, RedisServices, serve_connection};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

async fn end_of(task: Server) -> EndReason {
    task.await.unwrap().unwrap().end_reason
}

#[tokio::test(start_paused = true)]
async fn malformed_input_closes_with_the_persona_text() {
    let cases: &[(&[u8], &[u8], ProtoError)] = &[
        (
            b"*2\r\n$3\r\nSET\r\n$5000\r\n",
            b"-ERR beta Protocol error: invalid bulk length\r\n",
            ProtoError::InvalidBulkLength,
        ),
        (
            b"*65\r\n",
            b"-ERR beta Protocol error: invalid multibulk length\r\n",
            ProtoError::InvalidMultibulkLength,
        ),
        (
            b"*1x\r\n",
            b"-ERR beta Protocol error: invalid multibulk length\r\n",
            ProtoError::InvalidMultibulkLength,
        ),
        (
            b"*1\r\n:1\r\n",
            b"-ERR beta Protocol error: expected '$', got ':'\r\n",
            ProtoError::ExpectedDollar { got: b':' },
        ),
        (
            b"GET \"abc\r\n",
            b"-ERR beta Protocol error: unbalanced quotes in request\r\n",
            ProtoError::UnbalancedQuotes,
        ),
        (
            b"*1\r\n$1\r\nab\r\n",
            b"-ERR beta Protocol error: bulk not terminated\r\n",
            ProtoError::BadTerminator,
        ),
        (
            &[b'a'; 2000],
            b"-ERR beta Protocol error: too big inline request\r\n",
            ProtoError::InlineTooBig,
        ),
    ];
    for (input, reply, err) in cases {
        let h = harness();
        let (mut c, task) = connect(&h, beta(), local());
        assert_eq!(c.call(&["PING"]).await, b"+PONG\r\n");
        c.send(input).await;
        assert_eq!(s(&c.drain().await), s(reply));
        assert_eq!(end_of(task).await, EndReason::ProtocolError);
        assert!(
            kinds(&h)
                .iter()
                .any(|k| matches!(k, RedisEventKind::ProtocolError { error, .. } if error == err)),
            "event for {err:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn query_buffer_and_input_limits() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), local());
    // A valid but incomplete request that grows past max_query_buffer (16 KiB).
    let mut req = b"*64\r\n".to_vec();
    for _ in 0..5 {
        req.extend_from_slice(b"$4000\r\n");
        req.extend_from_slice(&[b'x'; 4000]);
        req.extend_from_slice(b"\r\n");
    }
    c.send(&req).await;
    assert_eq!(c.drain().await, b"-ERR beta query buffer full\r\n");
    assert_eq!(end_of(task).await, EndReason::QueryBufferLimit);

    let mut p: RedisPersona = (*beta()).clone();
    p.limits.max_input_bytes = 100;
    let (mut c, task) = connect(&h, Arc::new(p), local());
    for _ in 0..20 {
        c.put(&["PING"]).await;
    }
    let got = c.drain().await;
    assert!(got.len() < 20 * 7, "stopped early: {} bytes", got.len());
    assert_eq!(end_of(task).await, EndReason::InputLimit);
}

#[tokio::test(start_paused = true)]
async fn command_limit() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), local());
    let mut all = Vec::new();
    for _ in 0..201 {
        all.extend_from_slice(b"PING\r\n");
    }
    c.send(&all).await;
    let got = c.drain().await;
    assert_eq!(got, b"+PONG\r\n".repeat(200));
    assert_eq!(end_of(task).await, EndReason::CommandLimit);
}

#[tokio::test(start_paused = true)]
async fn output_limit_drops_the_reply_and_closes() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), local());
    let big = "y".repeat(4000);
    for _ in 0..20 {
        c.put(&["RPUSH", "big", &big]).await;
        c.raw().await;
    }
    c.put(&["LRANGE", "big", "0", "-1"]).await;
    assert_eq!(c.drain().await, b"", "no partial reply");
    assert_eq!(end_of(task).await, EndReason::OutputLimit);
}

#[tokio::test(start_paused = true)]
async fn idle_and_session_timeouts() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), local());
    assert_eq!(c.call(&["PING"]).await, b"+PONG\r\n");
    let t0 = Instant::now();
    assert_eq!(c.drain().await, b"");
    assert_eq!(end_of(task).await, EndReason::IdleTimeout);
    assert!(t0.elapsed() >= Duration::from_secs(30) && t0.elapsed() < Duration::from_secs(31));

    // Subscribers are exempt from the idle timeout; the session limit still applies.
    let (mut c, task) = connect(&h, beta(), local());
    let t0 = Instant::now();
    c.call(&["SUBSCRIBE", "ch"]).await;
    assert_eq!(c.drain().await, b"");
    assert_eq!(end_of(task).await, EndReason::SessionTimeout);
    assert!(t0.elapsed() >= Duration::from_secs(599));

    // Activity keeps a connection alive until the session limit.
    let (mut c, task) = connect(&h, alpha(), remote());
    let t0 = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(200)).await;
        if c.io.write_all(b"PING\r\n").await.is_err() || c.try_raw().await.is_none() {
            break;
        }
    }
    assert_eq!(end_of(task).await, EndReason::SessionTimeout);
    assert!(t0.elapsed() >= Duration::from_secs(3600));
}

#[tokio::test(start_paused = true)]
async fn pacing_and_failure_delays() {
    let h = harness();
    let (mut c, _task) = connect(&h, beta(), local());
    let t0 = Instant::now();
    c.call(&["PING"]).await;
    assert_eq!(t0.elapsed(), Duration::from_millis(2));
    let t0 = Instant::now();
    assert_eq!(
        c.call(&["SLOWLOG", "GET"]).await,
        b"-ERR beta unknown command 'slowlog'\r\n"
    );
    assert_eq!(
        t0.elapsed(),
        Duration::from_millis(22),
        "command pacing plus miss pacing"
    );
    assert!(
        kinds(&h)
            .iter()
            .any(|k| matches!(k, RedisEventKind::Miss { command, .. } if command == "SLOWLOG"))
    );
}

#[tokio::test(start_paused = true)]
async fn write_timeout_when_the_client_never_reads() {
    let h = harness();
    let (a, b) = tokio::io::duplex(256);
    let services: Arc<dyn rsh_proto_redis::RedisHandler> = h.services.clone();
    let env: Arc<dyn Env> = h.env.clone();
    let task = tokio::spawn(serve_connection(b, local(), beta(), services, env));
    let mut c = Client::new(a);
    c.put(&["SET", "k", &"z".repeat(4000)]).await;
    c.put(&["GET", "k"]).await;
    let t0 = Instant::now();
    assert_eq!(end_of(task).await, EndReason::WriteTimeout);
    assert!(t0.elapsed() >= Duration::from_secs(5));
    drop(c);
}

#[tokio::test(start_paused = true)]
async fn server_shutdown_signal_and_client_close() {
    let h = harness();
    let token = CancellationToken::new();
    let services = Arc::new(
        RedisServices::new(Arc::clone(&h.store))
            .with_observer(Arc::new(h.log.clone()))
            .with_shutdown(token.clone()),
    );
    let (a, b) = tokio::io::duplex(4096);
    let task = tokio::spawn(serve_connection(
        b,
        local(),
        beta(),
        services,
        h.env.clone(),
    ));
    let mut c = Client::new(a);
    assert_eq!(c.call(&["PING"]).await, b"+PONG\r\n");
    token.cancel();
    assert_eq!(end_of(task).await, EndReason::ServerShutdown);

    let (mut c, task) = connect(&h, beta(), local());
    c.put(&["PING"]).await;
    c.raw().await;
    c.io.shutdown().await.unwrap();
    drop(c);
    assert_eq!(end_of(task).await, EndReason::ClientClosed);
}

#[tokio::test(start_paused = true)]
async fn invalid_persona_is_refused() {
    let h = harness();
    let mut p: RedisPersona = (*beta()).clone();
    p.limits.max_query_buffer = 10;
    let (_a, b) = tokio::io::duplex(64);
    let r = serve_connection(b, local(), Arc::new(p), h.services.clone(), h.env.clone()).await;
    assert!(r.is_err());
}
