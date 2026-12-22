//! A client that stops taking answers, by closing early, does not take its requests with
//! it: the search it gave up and the passwords it sent are recorded.

mod common;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use common::*;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
};
use rsh_proto_ldap::msg::{LdapMessage, encode_minimal};
use rsh_proto_ldap::{
    BasicHandler, EndReason, LdapEvent, LdapPersona, LdapSummary, MemDirectory, ProtocolOp,
    serve_connection,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const BASE: &str = "dc=northwind-trading,dc=example";
const USER: &str = "uid=jsmith,ou=people,dc=northwind-trading,dc=example";

/// The captured server, and the handler settings shared by the connections of a test.
struct Captured {
    persona: Arc<LdapPersona>,
    directory: Arc<MemDirectory>,
}

impl Captured {
    fn new() -> Self {
        let persona = fixture("captured-openldap-2.6.10/persona.yaml");
        let directory = fixture("captured-openldap-2.6.10/directory.yaml");
        Self {
            persona: Arc::new(LdapPersona::from_yaml(&persona).unwrap()),
            directory: Arc::new(MemDirectory::from_yaml(&directory).unwrap()),
        }
    }

    fn setup(&self) -> Setup {
        let mut s = Setup::new("alpha");
        s.persona = Arc::clone(&self.persona);
        s.directory = self.directory.clone();
        s.tls = false;
        s
    }
}

fn requests(ops: Vec<ProtocolOp>) -> Vec<u8> {
    ops.into_iter()
        .zip(1..)
        .flat_map(|(op, id)| encode_minimal(&LdapMessage::new(id, op)))
        .collect()
}

fn passwords(events: &[LdapEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            LdapEvent::Bind(b) => b.credential.as_ref(),
            _ => None,
        })
        .filter_map(|c| match &c.secret {
            CapturedSecret::Plaintext { password } => Some(password.clone()),
            _ => None,
        })
        .collect()
}

fn searches(events: &[LdapEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, LdapEvent::Search(_)))
        .count()
}

/// Writes `bytes` over a loopback connection and closes it without reading.
async fn send_and_leave(setup: &Setup, bytes: &[u8]) -> LdapSummary {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (persona, handler) = (Arc::clone(&setup.persona), setup.handler());
    let (conn, env): (_, Arc<dyn Env>) = (setup.conn.clone(), setup.env.clone());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve_connection(stream, conn, persona, handler, env)
            .await
            .unwrap()
    });
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(bytes).await.unwrap();
    drop(client);
    server.await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_search_and_a_bind_sent_before_closing_are_both_recorded() {
    let captured = Captured::new();
    let bytes = requests(vec![
        search(BASE, 2, "(objectClass=*)", &[]),
        simple_bind(USER, "Northwind2026!"),
    ]);
    for round in 0..40 {
        let setup = captured.setup();
        send_and_leave(&setup, &bytes).await;
        let events = setup.recorder.events();
        assert_eq!(searches(&events), 1, "round {round}");
        assert_eq!(passwords(&events), ["Northwind2026!"], "round {round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_root_query_and_binds_sent_before_closing_are_all_recorded() {
    let captured = Captured::new();
    let sent: Vec<String> = (0..8).map(|i| format!("guess-{i}")).collect();
    let mut ops = vec![search("", 0, "(objectClass=*)", &["+"])];
    ops.extend(sent.iter().map(|p| simple_bind(USER, p)));
    let bytes = requests(ops);
    for round in 0..40 {
        let setup = captured.setup();
        send_and_leave(&setup, &bytes).await;
        let events = setup.recorder.events();
        assert_eq!(searches(&events), 1, "round {round}");
        assert_eq!(passwords(&events), sent, "round {round}");
    }
}

/// A client whose every read is one of `input`, and that takes no byte.
struct Deaf {
    input: Vec<Vec<u8>>,
    /// Whether the stream stays open once `input` is read.
    silent: bool,
}

impl AsyncRead for Deaf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.input.is_empty() {
            let chunk = self.input.remove(0);
            buf.put_slice(&chunk);
            Poll::Ready(Ok(()))
        } else if self.silent {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

impl AsyncWrite for Deaf {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn serve_deaf(setup: &Setup, io: Deaf) -> LdapSummary {
    let env: Arc<dyn Env> = setup.env.clone();
    let served = serve_connection(
        io,
        setup.conn.clone(),
        Arc::clone(&setup.persona),
        setup.handler(),
        env,
    );
    tokio::time::timeout(Duration::from_secs(10), served)
        .await
        .expect("the connection ends")
        .unwrap()
}

#[tokio::test]
async fn a_failed_write_keeps_the_search_and_what_follows_it() {
    let captured = Captured::new();
    for base in [BASE, ""] {
        let setup = captured.setup();
        let summary = serve_deaf(
            &setup,
            Deaf {
                input: vec![
                    requests(vec![search(base, 0, "(objectClass=*)", &[])]),
                    requests(vec![simple_bind(USER, "second-read")]),
                ],
                silent: false,
            },
        )
        .await;
        let events = setup.recorder.events();
        let search = events.iter().find_map(|e| match e {
            LdapEvent::Search(s) => Some(s),
            _ => None,
        });
        let search = search.expect("search recorded");
        assert!(search.abandoned, "{base:?}");
        assert_eq!(search.entries, 0, "{base:?}: nothing reached the client");
        assert_eq!(passwords(&events), ["second-read"], "{base:?}");
        assert!(
            matches!(summary.end, EndReason::Io { .. }),
            "{:?}",
            summary.end
        );
        assert_eq!(summary.bytes_out, 0);
    }
}

#[tokio::test]
async fn what_is_read_after_a_failed_write_is_bounded() {
    let captured = Captured::new();
    let first = requests(vec![search("", 0, "(objectClass=*)", &[])]);
    let later = requests(vec![simple_bind(USER, "later")]);

    // In bytes: with none allowed, only what had arrived with the request is recorded.
    let mut setup = captured.setup();
    let mut persona = (*setup.persona).clone();
    persona.connection.close_grace_bytes = 0;
    setup.persona = Arc::new(persona);
    let mut both = first.clone();
    both.extend(requests(vec![simple_bind(USER, "together")]));
    serve_deaf(
        &setup,
        Deaf {
            input: vec![both, later],
            silent: false,
        },
    )
    .await;
    assert_eq!(passwords(&setup.recorder.events()), ["together"]);

    // In time: a client that stays silent is given up on.
    let mut setup = captured.setup();
    let mut persona = (*setup.persona).clone();
    persona.connection.close_grace_ms = 50;
    setup.persona = Arc::new(persona);
    let started = std::time::Instant::now();
    serve_deaf(
        &setup,
        Deaf {
            input: vec![first],
            silent: true,
        },
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(searches(&setup.recorder.events()), 1);
}

/// A policy that never answers.
struct Silent;

impl AuthPolicy for Silent {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(std::future::pending())
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

#[tokio::test]
async fn an_attempt_the_policy_never_answers_is_refused_and_recorded() {
    let captured = Captured::new();
    let mut setup = captured.setup();
    let mut persona = (*setup.persona).clone();
    persona.connection.auth_wait_ms = 50;
    setup.persona = Arc::new(persona);
    let recorder = setup.recorder.clone();
    let handler =
        BasicHandler::new(captured.directory.clone(), Arc::new(Silent)).with_sink(recorder.sink());
    let env: Arc<dyn Env> = setup.env.clone();
    let io = Deaf {
        input: vec![requests(vec![simple_bind(USER, "never-answered")])],
        silent: false,
    };
    let served = serve_connection(
        io,
        setup.conn.clone(),
        Arc::clone(&setup.persona),
        Arc::new(handler),
        env,
    );
    tokio::time::timeout(Duration::from_secs(10), served)
        .await
        .expect("the connection ends")
        .unwrap();
    assert_eq!(passwords(&recorder.events()), ["never-answered"]);
    let binds = recorder.binds();
    assert_eq!(binds[0].decision, Some(AuthDecision::Reject));
}

/// Looking ahead for an unbind reads no more for a client that is gone than it is allowed.
#[tokio::test]
async fn looking_ahead_counts_against_the_bytes_of_a_gone_client() {
    let captured = Captured::new();
    let first = requests(vec![simple_bind(USER, "first")]);
    let next = requests(vec![search("", 0, "(objectClass=*)", &[])]);
    let beyond = requests(vec![simple_bind(USER, "beyond")]);
    let mut setup = captured.setup();
    let mut persona = (*setup.persona).clone();
    persona.connection.cancels_waiting = true;
    // The first answer cannot be written; the allowance covers the search and no more.
    persona.connection.close_grace_bytes = next.len();
    setup.persona = Arc::new(persona);
    let allowed = (first.len() + next.len()) as u64;
    let summary = serve_deaf(
        &setup,
        Deaf {
            input: vec![first, next, beyond],
            silent: false,
        },
    )
    .await;
    assert_eq!(summary.bytes_in, allowed);
    assert_eq!(passwords(&setup.recorder.events()), ["first"]);
    assert_eq!(searches(&setup.recorder.events()), 1);
}
