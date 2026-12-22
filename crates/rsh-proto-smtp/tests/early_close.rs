//! A client that closes without reading its replies: what it had already sent is still
//! processed and recorded, within the persona's bounds.

mod common;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, TestEnv,
};
use rsh_proto_smtp::{
    EndReason, EventLog, FlushPolicy, MemorySink, SmtpEvent, SmtpEventKind, SmtpPersona,
    SmtpServices, SmtpSummary, ViolationAction, serve_connection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// How often a test over a socket is repeated: a loss that depends on which task runs first
/// shows up in some of the rounds only.
const ROUNDS: usize = 40;

struct Outcome {
    summary: SmtpSummary,
    events: Vec<SmtpEvent>,
}

fn tls_conn() -> ConnInfo {
    let mut conn = ConnInfo::for_test();
    conn.tls = Some(tls_summary());
    conn
}

/// Postfix-like, without the delays that would only slow the rounds down.
fn quick() -> SmtpPersona {
    let mut p = postfix();
    p.errors.soft_delay_ms = 0;
    p
}

/// Replies written together when the input runs out, and one by one.
///
/// A refused AUTH is answered a few milliseconds late: the reset from a client that has left
/// gets there in the meantime, so the next write is sure to fail.
fn both_flush_policies() -> [Arc<SmtpPersona>; 2] {
    let mut drained = quick();
    drained.auth.failed.delay_ms = 5;
    let mut each = drained.clone();
    each.pipelining.flush = FlushPolicy::EachReply;
    [Arc::new(drained), Arc::new(each)]
}

async fn serve<I: rsh_base::Io>(io: I, persona: Arc<SmtpPersona>) -> Outcome {
    let log = EventLog::new(100_000);
    let services = SmtpServices::new(Arc::new(MemorySink::new(16 << 20)))
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(TestAuth));
    let summary = tokio::time::timeout(
        Duration::from_secs(30),
        serve_connection(
            io,
            tls_conn(),
            persona,
            Arc::new(services),
            Arc::new(TestEnv::default()),
        ),
    )
    .await
    .expect("the session ends")
    .expect("persona valid");
    Outcome {
        summary,
        events: log.events(),
    }
}

/// Over a loopback socket: the client reads the greeting, writes `script` at once and closes
/// without reading another byte.
async fn hit_and_run(persona: &Arc<SmtpPersona>, script: Vec<u8>) -> Outcome {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut greeting = [0u8; 512];
        assert!(s.read(&mut greeting).await.unwrap() > 0);
        s.write_all(&script).await.unwrap();
    });
    let (sock, _) = listener.accept().await.unwrap();
    let outcome = serve(sock, persona.clone()).await;
    client.await.unwrap();
    outcome
}

/// The client writes `script` and is gone before the server has even taken the connection:
/// every reply goes to a closed socket.
async fn send_and_vanish(persona: &Arc<SmtpPersona>, script: &[u8]) -> Outcome {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut s = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    s.write_all(script).await.unwrap();
    drop(s);
    let (sock, _) = listener.accept().await.unwrap();
    serve(sock, persona.clone()).await
}

/// Every guess went through the server as a command and was put to the policy: not merely
/// picked out of the input that was left when the session ended.
fn assert_processed(got: &Outcome, want: &[(String, String)], round: usize) {
    assert_eq!(passwords(&got.events), want, "round {round}");
    assert_eq!(
        got.summary.commands as usize,
        want.len() + 1,
        "round {round}"
    );
    assert_eq!(
        got.summary.authenticated_as.as_deref(),
        Some("alice"),
        "round {round}"
    );
}

fn passwords(events: &[SmtpEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            SmtpEventKind::Credential { credential, .. } => match &credential.secret {
                CapturedSecret::Plaintext { password } => Some((
                    credential.username.clone().unwrap_or_default(),
                    password.clone(),
                )),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// `n` pipelined guesses, the last of them the right one.
fn guesses(n: usize) -> (Vec<u8>, Vec<(String, String)>) {
    let mut script = b"EHLO scanner.example\r\n".to_vec();
    let mut want = Vec::new();
    for i in 0..n {
        let (user, pass) = if i + 1 == n {
            ("alice".to_owned(), "s3cret".to_owned())
        } else {
            (format!("user{i}"), format!("guess-{i}"))
        };
        let plain = b64(format!("\0{user}\0{pass}").as_bytes());
        script.extend_from_slice(format!("AUTH PLAIN {plain}\r\n").as_bytes());
        want.push((user, pass));
    }
    (script, want)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_pipelined_guess_is_recorded_when_the_client_leaves() {
    let (script, want) = guesses(10);
    for persona in both_flush_policies() {
        for round in 0..ROUNDS {
            let got = hit_and_run(&persona, script.clone()).await;
            assert_processed(&got, &want, round);
        }
    }
}

#[tokio::test]
async fn what_was_sent_before_leaving_is_recorded_though_no_reply_can_be_written() {
    for persona in both_flush_policies() {
        let mut p = (*persona).clone();
        // The input is there before the greeting.
        p.greeting.early_talker = ViolationAction::Tolerate;
        p.greeting.early_talker_window_ms = 0;
        p.greeting.early_talker_pending_check = false;
        let persona = Arc::new(p);
        let (script, want) = guesses(10);
        for round in 0..ROUNDS {
            let got = send_and_vanish(&persona, &script).await;
            assert_processed(&got, &want, round);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_chunks_arrive_whole_when_the_client_leaves() {
    // Chunks longer than one read: the server has replies to write while it is still reading.
    const CHUNK: usize = 10_000;
    let mut script = b"EHLO scanner.example\r\nMAIL FROM:<a@ext.test>\r\n\
RCPT TO:<alice@example.test>\r\n"
        .to_vec();
    for i in 0..8 {
        let last = if i == 7 { " LAST" } else { "" };
        script.extend_from_slice(format!("BDAT {CHUNK}{last}\r\n").as_bytes());
        script.extend_from_slice(&[b'a' + i; CHUNK]);
    }
    for persona in both_flush_policies() {
        for round in 0..ROUNDS {
            let got = hit_and_run(&persona, script.clone()).await;
            let messages: Vec<(u64, bool)> = got
                .events
                .iter()
                .filter_map(|e| match &e.kind {
                    SmtpEventKind::Message { size, complete, .. } => Some((*size, *complete)),
                    _ => None,
                })
                .collect();
            assert_eq!(messages, [(8 * CHUNK as u64, true)], "round {round}");
        }
    }
}

/// A client that takes nothing: every write fails. It sends `script`, again and again when
/// `endless`, then falls silent.
struct Deaf {
    script: Vec<u8>,
    at: usize,
    endless: bool,
}

impl Deaf {
    fn new(script: &[u8], endless: bool) -> Self {
        Self {
            script: script.to_vec(),
            at: 0,
            endless,
        }
    }
}

impl AsyncRead for Deaf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.at >= self.script.len() {
            if !self.endless {
                return Poll::Pending;
            }
            self.at = 0;
        }
        let at = self.at;
        let n = buf.remaining().min(self.script.len() - at);
        buf.put_slice(&self.script[at..at + n]);
        self.at += n;
        Poll::Ready(Ok(()))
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

#[tokio::test(start_paused = true)]
async fn a_failed_write_is_the_end_reason_and_no_delay_is_served_to_nobody() {
    // Five seconds on every refusal would leave room for none within the two of grace.
    let mut p = postfix();
    p.auth.failed.delay_ms = 5000;
    let (script, want) = guesses(10);
    let started = tokio::time::Instant::now();
    let got = serve(Deaf::new(&script, false), Arc::new(p)).await;
    assert_processed(&got, &want, 0);
    assert_eq!(got.summary.bytes_out, 0);
    assert!(
        matches!(&got.summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        got.summary.end_reason
    );
    let took = started.elapsed();
    assert!(took < Duration::from_millis(2500), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_client_that_is_gone_is_read_for_the_grace_time_only() {
    let mut p = quick();
    p.limits.close_grace_ms = 700;
    let started = tokio::time::Instant::now();
    let got = serve(Deaf::new(b"NOOP\r\n", false), Arc::new(p)).await;
    let took = started.elapsed();
    assert!(
        (Duration::from_millis(700)..Duration::from_millis(1200)).contains(&took),
        "{took:?}"
    );
    assert_eq!(got.summary.commands, 1);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_is_gone_is_read_for_the_grace_bytes_only() {
    let mut p = quick();
    p.limits.close_grace_bytes = 4096;
    p.errors.junk = None;
    let got = serve(Deaf::new(b"NOOP\r\n", true), Arc::new(p)).await;
    // What was read before the first write failed, and the grace.
    assert!(
        got.summary.bytes_in <= 4096 + 8192,
        "{}",
        got.summary.bytes_in
    );
    assert!(got.summary.commands > 500, "{}", got.summary.commands);
}

/// A password policy that takes `delay` to answer, or never does, and counts what it is asked.
struct SlowPolicy {
    delay: Option<Duration>,
    asked: Arc<AtomicUsize>,
}

impl AuthPolicy for SlowPolicy {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match self.delay {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending().await,
            }
            AuthDecision::Reject
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

async fn serve_with_policy<I: rsh_base::Io>(
    io: I,
    persona: SmtpPersona,
    delay: Option<Duration>,
) -> (Outcome, usize) {
    let log = EventLog::new(100_000);
    let asked = Arc::new(AtomicUsize::new(0));
    let services = SmtpServices::new(Arc::new(MemorySink::new(1 << 20)))
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(SlowPolicy {
            delay,
            asked: asked.clone(),
        }));
    let summary = tokio::time::timeout(
        Duration::from_secs(3600),
        serve_connection(
            io,
            tls_conn(),
            Arc::new(persona),
            Arc::new(services),
            Arc::new(TestEnv::default()),
        ),
    )
    .await
    .expect("the session ends")
    .expect("persona valid");
    let outcome = Outcome {
        summary,
        events: log.events(),
    };
    (outcome, asked.load(Ordering::SeqCst))
}

/// Lines already in hand count against the grace too: the policy is not asked past it, and
/// what is left is recorded all the same.
#[tokio::test(start_paused = true)]
async fn the_grace_time_covers_lines_already_buffered() {
    let mut p = quick();
    p.limits.close_grace_ms = 500;
    let (script, want) = guesses(30);
    let (got, asked) = serve_with_policy(
        Deaf::new(&script, false),
        p,
        Some(Duration::from_millis(200)),
    )
    .await;
    assert!(asked <= 4, "asked {asked} times");
    assert_eq!(passwords(&got.events), want);
}

/// A policy that never answers holds neither the connection nor the record.
#[tokio::test(start_paused = true)]
async fn an_attempt_the_policy_never_answers_is_refused_and_recorded() {
    let mut p = quick();
    p.limits.auth_wait_ms = 1000;
    let (script, want) = guesses(2);
    let (got, asked) = serve_with_policy(Deaf::new(&script, false), p, None).await;
    assert!(asked >= 1);
    assert_eq!(passwords(&got.events), want);
}

/// An anomaly's bytes hold no line that starts with `AUTH` and an argument.
fn assert_anomalies_withhold_auth(events: &[SmtpEvent]) {
    for e in events {
        let SmtpEventKind::Anomaly { raw: Some(raw), .. } = &e.kind else {
            continue;
        };
        for line in raw.split(|b| matches!(b, b'\r' | b'\n')) {
            let line = line.trim_ascii_start();
            assert!(
                !(line.len() > 5 && line[..5].eq_ignore_ascii_case(b"AUTH ")),
                "{:?}",
                e.kind
            );
        }
    }
}

fn piece() -> impl Strategy<Value = Vec<u8>> {
    let words: [&[u8]; 14] = [
        b"EHLO x.example",
        b"AUTH PLAIN ",
        b"AUTH LOGIN",
        b"AUTH ",
        b"AGJvYgBwdw==",
        b"Ym9i",
        b"STARTTLS",
        b"MAIL FROM:<a@ext.test>",
        b"RCPT TO:<alice@example.test>",
        b"DATA",
        b"BDAT 5",
        b"\r\n",
        b"\r\n",
        b"\n",
    ];
    prop_oneof![
        3 => prop::sample::select(words.to_vec()).prop_map(<[u8]>::to_vec),
        1 => prop::collection::vec(any::<u8>(), 0..40),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Whatever a client that is gone had sent, the session ends and keeps its rules.
    #[test]
    fn a_client_that_is_gone_can_send_anything(
        pieces in prop::collection::vec(piece(), 0..40),
        each_reply in any::<bool>(),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let persona = both_flush_policies()[usize::from(each_reply)].clone();
        let got = runtime.block_on(serve(Deaf::new(&pieces.concat(), false), persona));
        assert_anomalies_withhold_auth(&got.events);
    }
}
