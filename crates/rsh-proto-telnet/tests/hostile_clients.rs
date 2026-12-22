//! The session limit holds against a client that always has bytes ready, and a password typed
//! without its line end stays in the events.

mod common;
#[path = "common/ready.rs"]
mod ready;

use std::sync::Arc;

use common::*;
use ready::{ReadyIo, must_end};
use rsh_base::ConnInfo;
use rsh_proto_telnet::{EndReason, EventLog, TelnetEventKind, TelnetServices, serve_connection};

#[test]
fn a_client_with_bytes_always_ready_meets_the_session_limit() {
    for (first, pattern) in [
        (b"".as_slice(), b"AAAAAAAAAAAAAAAA".as_slice()),
        (b"", b"\xff\xf1"),
        (b"\xff\xfa\x18", b"AAAA"),
        (b"", b"\xff\xfb\x63\xff\xfc\x63"),
        (b"admin\r\nhunter2\r\n", b"help\r\n"),
    ] {
        for persona in [quick_heron, wren] {
            let end = must_end(move || async move {
                let mut p = persona();
                p.limits.session_secs = 1;
                p.limits.max_input_bytes = u64::MAX;
                let svc = TelnetServices::new()
                    .with_observer(Arc::new(EventLog::new(10)))
                    .with_auth_policy(Arc::new(TestAuth::default()))
                    .with_backend(Arc::new(shell()));
                let io = ReadyIo::new(first, pattern);
                let env = Arc::new(TokioEnv::new());
                serve_connection(io, ConnInfo::for_test(), Arc::new(p), Arc::new(svc), env)
                    .await
                    .expect("session")
                    .end_reason
            });
            assert!(
                matches!(end, EndReason::SessionLimit | EndReason::OverLongLine),
                "{pattern:?}: {end:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_password_without_its_line_end_is_not_lost() {
    let mut h = start(quick_heron());
    h.client.read_until(b"ogin: ").await;
    h.client.send(b"bob\r\n").await;
    h.client.read_until(b"assword: ").await;
    h.client.send(b"S3kretX").await;
    h.client.read_for(50).await;
    let (_, events) = h.finish().await;
    // At a password prompt it is a credential, and no line event shows it.
    let creds = credentials(&events);
    assert_eq!(creds.len(), 1, "{events:?}");
    assert_eq!(password(&creds[0].0), "S3kretX");
    let seen = events.iter().any(|e| {
        matches!(&e.kind, TelnetEventKind::Line { raw, redacted: false, .. } if raw == b"S3kretX")
    });
    assert!(!seen, "{events:?}");
}

/// The grace bounds what is read once the client is found gone: time, then bytes.
#[tokio::test]
async fn the_grace_bounds_what_is_read_from_a_client_that_left() {
    let mut sent = b"admin\r\n".to_vec();
    for _ in 0..300 {
        sent.extend_from_slice(&[b'x'; 150]);
        sent.extend_from_slice(b"\r\n");
    }
    let kept = |edit: fn(&mut rsh_proto_telnet::TelnetPersona)| {
        let sent = sent.clone();
        async move {
            let mut p = quick_heron();
            p.limits.read_buffer = 512;
            edit(&mut p);
            let mut h = start(p);
            h.client.read_until(b"ogin: ").await;
            h.client.send(&sent).await;
            let (_, events) = h.finish().await;
            events
                .iter()
                .filter(|e| matches!(e.kind, TelnetEventKind::Line { .. }))
                .count()
        }
    };
    let all = kept(|_| ()).await;
    let no_time = kept(|p| p.limits.close_grace_ms = 0).await;
    let few_bytes = kept(|p| p.limits.close_grace_bytes = 4096).await;
    assert!(no_time < all, "{no_time} of {all}");
    assert!(few_bytes < all, "{few_bytes} of {all}");
}
