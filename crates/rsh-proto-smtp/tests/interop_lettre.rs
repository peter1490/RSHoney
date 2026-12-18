//! Interoperability: the `lettre` client submits a message over a real TCP socket on an
//! ephemeral port.

mod common;

use std::sync::Arc;

use common::*;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_smtp::{
    EndReason, EventLog, MemorySink, SmtpEventKind, SmtpPersona, SmtpServices, SmtpSummary,
    Template, serve_connection,
};
use tokio::net::TcpListener;

/// Postfix-like persona that also offers AUTH in clear text (lettre here has no TLS).
fn persona() -> SmtpPersona {
    let mut p = postfix();
    p.ehlo
        .keywords
        .plain
        .insert(4, Template::parse("AUTH PLAIN LOGIN").unwrap());
    p
}

async fn serve_one(
    persona: SmtpPersona,
) -> (
    u16,
    tokio::task::JoinHandle<SmtpSummary>,
    MemorySink,
    EventLog,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sink = MemorySink::new(1 << 20);
    let log = EventLog::new(10_000);
    let services = SmtpServices::new(Arc::new(sink.clone()))
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(TestAuth));
    let persona = Arc::new(persona);
    let task = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        conn.local = stream.local_addr().unwrap();
        serve_connection(
            stream,
            conn,
            persona,
            Arc::new(services),
            Arc::new(TestEnv::default()),
        )
        .await
        .unwrap()
    });
    (port, task, sink, log)
}

fn transport(
    port: u16,
    user: &str,
    pass: &str,
    mech: Mechanism,
) -> AsyncSmtpTransport<Tokio1Executor> {
    AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
        .port(port)
        .hello_name(ClientId::Domain("client.test".into()))
        .credentials(Credentials::new(user.into(), pass.into()))
        .authentication(vec![mech])
        .build()
}

fn email() -> Message {
    Message::builder()
        .from("Sender <sender@ext.test>".parse::<Mailbox>().unwrap())
        .to("Alice <alice@example.test>".parse::<Mailbox>().unwrap())
        .subject("interop")
        .body(String::from(".leading dot line\r\nsecond line\r\n"))
        .unwrap()
}

#[tokio::test]
async fn lettre_submits_a_message_with_auth_login() {
    let (port, task, sink, log) = serve_one(persona()).await;
    let response = transport(port, "alice", "s3cret", Mechanism::Login)
        .send(email())
        .await
        .expect("lettre accepted by the decoy");
    assert_eq!(u16::from(response.code()), 250);
    let summary = tokio::time::timeout(std::time::Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        summary.end_reason,
        EndReason::Quit | EndReason::ClientClosed
    ));
    assert_eq!(summary.authenticated_as.as_deref(), Some("alice"));
    assert_eq!(summary.messages, 1);
    let msgs = sink.messages();
    assert_eq!(msgs.len(), 1);
    let m = &msgs[0];
    assert_eq!(m.envelope.mail_from, "sender@ext.test");
    assert_eq!(m.envelope.rcpt_to, vec!["alice@example.test".to_owned()]);
    assert_eq!(m.envelope.client_name.as_deref(), Some("client.test"));
    assert_eq!(m.envelope.authenticated_as.as_deref(), Some("alice"));
    let text = String::from_utf8_lossy(&m.data);
    assert!(text.contains("Subject: interop\r\n"), "{text}");
    // lettre dot-stuffed the body; the sink holds it unstuffed.
    assert!(
        text.contains("\r\n.leading dot line\r\nsecond line\r\n"),
        "{text}"
    );
    assert!(m.data.ends_with(b"\r\n"));
    let creds: Vec<_> = log
        .events()
        .into_iter()
        .filter(|e| matches!(e.kind, SmtpEventKind::Credential { .. }))
        .collect();
    assert_eq!(creds.len(), 1);
}

#[tokio::test]
async fn lettre_sees_rejected_plain_credentials() {
    let (port, task, sink, _log) = serve_one(persona()).await;
    let err = transport(port, "alice", "wrong", Mechanism::Plain)
        .send(email())
        .await
        .expect_err("credentials rejected");
    assert!(err.is_permanent(), "{err}");
    let summary = tokio::time::timeout(std::time::Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.credentials, 1);
    assert_eq!(summary.authenticated_as, None);
    assert!(sink.messages().is_empty());
}
