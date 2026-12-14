//! STARTTLS through a pass-through `TlsUpgrader`, including the pipelined-injection case.

mod common;

use std::sync::Arc;

use common::*;
use rsh_proto_smtp::{
    AnomalyKind, EndReason, Reply, SmtpEventKind, StartTlsOutcome, StartTlsPipelined,
};

#[tokio::test]
async fn starttls_switches_capability_list_and_resets_state() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("MAIL FROM:<a@ext.test>\r\n").await;
    c.expect("250 2.1.0 Sender OK\r\n").await;
    c.send("STARTTLS\r\n").await;
    c.expect("220 2.0.0 SMTP server ready\r\n").await;
    // HELO state is forgotten after the upgrade.
    c.send("MAIL FROM:<a@ext.test>\r\n").await;
    c.expect("503 5.5.2 Send hello first\r\n").await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_TLS).await;
    c.send("STARTTLS\r\n").await;
    c.expect("503 5.5.2 Already in TLS mode\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.tls, Some(tls_summary()));
    let up = kinds(&events, |k| matches!(k, SmtpEventKind::StartTls(_)));
    assert_eq!(
        up,
        vec![SmtpEventKind::StartTls(StartTlsOutcome::Upgraded {
            tls: tls_summary(),
            discarded_bytes: 0,
            carried_bytes: 0,
        })]
    );
}

#[tokio::test]
async fn pipelined_bytes_after_starttls_are_discarded() {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    // Classic injection probe: a command in the same segment as STARTTLS.
    c.send("STARTTLS\r\nRSET\r\n").await;
    c.expect("220 2.0.0 Ready to start TLS\r\n").await;
    c.send("EHLO c.test\r\n").await;
    // No reply to the injected RSET: the next bytes are the TLS EHLO list.
    c.expect(POSTFIX_EHLO_TLS).await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (_, events, _) = h.finish().await;
    match kinds(&events, |k| {
        matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::StartTlsInjection,
                ..
            }
        )
    })
    .as_slice()
    {
        [SmtpEventKind::Anomaly { raw, .. }] => assert_eq!(raw.as_deref(), Some(&b"RSET\r\n"[..])),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        kinds(&events, |k| matches!(k, SmtpEventKind::StartTls(_))),
        vec![SmtpEventKind::StartTls(StartTlsOutcome::Upgraded {
            tls: tls_summary(),
            discarded_bytes: 6,
            carried_bytes: 0,
        })]
    );
}

#[tokio::test]
async fn vulnerable_persona_processes_injected_bytes_after_tls() {
    let mut p = postfix();
    p.starttls.pipelined_input = StartTlsPipelined::Process;
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("STARTTLS\r\nRSET\r\n").await;
    c.expect("220 2.0.0 Ready to start TLS\r\n250 2.0.0 Ok\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (_, events, _) = h.finish().await;
    assert!(matches!(
        kinds(&events, |k| matches!(k, SmtpEventKind::StartTls(_))).as_slice(),
        [SmtpEventKind::StartTls(StartTlsOutcome::Upgraded {
            carried_bytes: 6,
            discarded_bytes: 0,
            ..
        })]
    ));
}

#[tokio::test]
async fn persona_may_refuse_starttls_with_pipelined_input() {
    let mut p = postfix();
    let mut reply =
        Reply::simple(554, Some("5.5.0"), "Error: SMTP protocol synchronization").unwrap();
    reply.close = true;
    p.starttls.pipelined_input = StartTlsPipelined::Reject { reply };
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("STARTTLS\r\nRSET\r\n").await;
    c.expect("554 5.5.0 Error: SMTP protocol synchronization\r\n")
        .await;
    c.expect_closed().await;
    let (_, events, _) = h.finish().await;
    assert!(
        !kinds(&events, |k| matches!(
            k,
            SmtpEventKind::StartTls(StartTlsOutcome::Refused)
        ))
        .is_empty()
    );
}

#[tokio::test]
async fn starttls_without_upgrader_is_unavailable() {
    let mut o = Options::new(postfix());
    o.tls = None;
    let mut h = start_with(o);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("STARTTLS\r\n").await;
    c.expect("502 5.5.1 Error: command not implemented\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    h.finish().await;
}

#[tokio::test]
async fn failed_handshake_ends_the_session() {
    let mut o = Options::new(exchange());
    o.tls = Some(Arc::new(FailingTls));
    let mut h = start_with(o);
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("STARTTLS\r\n").await;
    c.expect("220 2.0.0 SMTP server ready\r\n").await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(
        summary.end_reason,
        EndReason::TlsFailed {
            error: "bad record mac".into()
        }
    );
    assert!(
        !kinds(&events, |k| matches!(
            k,
            SmtpEventKind::StartTls(StartTlsOutcome::Failed { .. })
        ))
        .is_empty()
    );
}

#[tokio::test]
async fn implicit_tls_connection_uses_tls_list() {
    let mut o = Options::new(postfix());
    o.conn.tls = Some(tls_summary());
    let mut h = start_with(o);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_TLS).await;
    c.send("STARTTLS\r\n").await;
    c.expect("554 5.5.1 Error: TLS already active\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    h.finish().await;
}
