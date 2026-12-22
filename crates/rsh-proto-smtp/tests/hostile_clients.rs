//! The session limit holds against a client that sends a byte now and then and one that always
//! has bytes ready. The credential of a refused AUTH is recorded.

mod common;
#[path = "common/ready.rs"]
mod ready;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use ready::{ReadyIo, must_end};
use rsh_base::{AuthDecision, CapturedSecret, ConnInfo, TestEnv};
use rsh_proto_smtp::{
    EndReason, EventLog, MemorySink, SmtpEventKind, SmtpServices, serve_connection,
};
use tokio::time::Instant;

#[test]
fn a_client_with_bytes_always_ready_meets_the_session_limit() {
    for persona in [exchange, postfix] {
        for pattern in [b"NOOP\r\n".as_slice(), b"AAAAAAAAAAAAAAAA"] {
            let end = must_end(move || async move {
                let mut p = persona();
                p.limits.max_session_secs = 1;
                p.limits.max_session_input_bytes = u64::MAX;
                let svc = SmtpServices::new(Arc::new(MemorySink::new(1 << 20)))
                    .with_observer(Arc::new(EventLog::new(10)));
                let io = ReadyIo::new(b"", pattern);
                let env = Arc::new(TestEnv::default());
                serve_connection(io, ConnInfo::for_test(), Arc::new(p), Arc::new(svc), env)
                    .await
                    .expect("session")
                    .end_reason
            });
            // Endless commands may also meet a limit on commands or errors.
            if pattern[0] == b'A' {
                assert_eq!(end, EndReason::SessionLimit);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_byte_now_and_then_does_not_extend_the_session() {
    for mut p in [exchange(), postfix()] {
        p.limits.max_session_secs = 60;
        p.timeouts.command_secs = 30;
        let mut h = start(p);
        let t0 = Instant::now();
        while !h.task.is_finished() && t0.elapsed() < Duration::from_secs(200) {
            h.client.send("N").await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let took = t0.elapsed().as_secs();
        assert!((60..=65).contains(&took), "{took} s, limit 60");
        let (summary, _, _) = h.finish().await;
        assert_eq!(summary.end_reason, EndReason::SessionLimit);
    }
}

#[tokio::test(start_paused = true)]
async fn the_credential_of_a_refused_auth_is_recorded() {
    let ir = b64(b"\0bob\0S3kretX");
    let good = b64(b"\0alice\0s3cret");
    for (persona, tls, script) in [
        (postfix(), false, vec![format!("AUTH PLAIN {ir}")]),
        (exchange(), true, vec![format!("AUTH PLAIN {ir}")]),
        (
            postfix(),
            true,
            vec![format!("AUTH PLAIN {good}"), format!("auth plain {ir}")],
        ),
    ] {
        let mut o = Options::new(persona);
        o.conn.tls = tls.then(tls_summary);
        let mut h = start_with(o);
        h.client.read_reply().await;
        h.client.send("EHLO client.example\r\n").await;
        h.client.read_reply().await;
        for line in &script {
            h.client.send(&format!("{line}\r\n")).await;
            h.client.read_reply().await;
        }
        h.client.send("QUIT\r\n").await;
        h.client.read_reply().await;
        let (_, events, _) = h.finish().await;
        let last = kinds(&events, |k| matches!(k, SmtpEventKind::Credential { .. })).pop();
        let Some(SmtpEventKind::Credential {
            credential,
            decision,
            ..
        }) = last
        else {
            panic!("{script:?}: no credential event");
        };
        assert_eq!(credential.mechanism, "plain");
        assert_eq!(credential.username.as_deref(), Some("bob"));
        let want = CapturedSecret::Plaintext {
            password: "S3kretX".into(),
        };
        assert_eq!(credential.secret, want);
        assert_eq!(decision, AuthDecision::Reject);
    }
}

/// A response that does not decode is kept as a credential, and nowhere else.
#[tokio::test(start_paused = true)]
async fn an_unreadable_initial_response_is_kept_as_a_credential() {
    let mut o = Options::new(exchange());
    o.conn.tls = Some(tls_summary());
    let mut h = start_with(o);
    h.client.read_reply().await;
    h.client.send("EHLO client.example\r\n").await;
    h.client.read_reply().await;
    h.client.send("AUTH PLAIN bob:S3kretX\r\n").await;
    h.client.read_reply().await;
    h.client.send("QUIT\r\n").await;
    h.client.read_reply().await;
    let (_, events, _) = h.finish().await;
    let kept = kinds(&events, |k| {
        matches!(k, SmtpEventKind::Credential { credential, decision: AuthDecision::Reject, .. }
        if credential.secret == CapturedSecret::PlaintextBytes {
            password: b"bob:S3kretX".to_vec(),
        })
    });
    assert_eq!(kept.len(), 1);
    let elsewhere: Vec<_> = events
        .iter()
        .filter(|e| !matches!(e.kind, SmtpEventKind::Credential { .. }))
        .filter(|e| format!("{:?}", e.kind).contains("S3kretX"))
        .collect();
    assert!(elsewhere.is_empty(), "{elsewhere:?}");
}
