//! Parity of the persona captured from Postfix 3.10.13 with its reference: the scenarios of
//! `fixtures/captured-postfix-3.10.13/` are run against the engine serving that persona and
//! compared, line by line, with what the reference answered. Reply bytes, grouping and how
//! each step ends are compared; arrival times are not.
//!
//! One field is left out: after a garbage TLS hello the reference (OpenSSL) closes without a
//! word, while the rustls upgrader of this harness sends an alert first. The bytes come from
//! the TLS library behind `TlsUpgrader`, not from the engine. Two places where the reference
//! itself varies with the delivery of the bytes are allowed for: see `cut_alike` and
//! `LAST_PIECE_MAY_BE_LOST`.
//!
//! The first test uses the recorded transcripts and needs nothing. The second asks the live
//! Golden Lab reference (`lab/up.sh postfix-3.10.13`, 127.0.0.1:18130) and skips without it.
//! The six scenarios marked slow (minutes of waiting for the server's timeouts) are left to
//! `examples/lab_scenarios.rs --slow`.

#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tls.rs"]
mod tls;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxedIo, ConnInfo, SystemEnv};
use rsh_proto_smtp::{MemorySink, SmtpPersona, SmtpServices, serve_connection};
use scenario::{
    End, POSTFIX_VARIABLES, Scenario, ScenarioFile, Transcript, TranscriptFile, compare, normalise,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-postfix-3.10.13"
);
/// The lab publishes the reference here.
const REFERENCE: &str = "127.0.0.1:18130";
/// The address the reference sees every client as (the lab gateway).
const GATEWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 231, 8, 2));
/// The reference's own address in the lab network.
const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 231, 8, 10));
const GREETING: &str = "220 mail.northwind-trading.example ESMTP Postfix";

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect(name)
}

fn quick_scenarios() -> Vec<Scenario> {
    let f: ScenarioFile = serde_json::from_str(&read("scenarios.json")).expect("scenarios");
    f.scenarios.into_iter().filter(|s| !s.slow).collect()
}

/// Serves the captured persona on an ephemeral port.
async fn candidate() -> SocketAddr {
    let mut persona: SmtpPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona");
    // The persona's window models an instant check (`the_captured_persona_checks_for_early_input_at_once`).
    // Here the client's first bytes go through a relay and a busy test process.
    persona.greeting.early_talker_window_ms = 50;
    persona.validate().expect("valid persona");
    let tls = tls::ServerTls::self_signed(&persona.identity.hostname);
    let services =
        Arc::new(SmtpServices::new(Arc::new(MemorySink::new(64 << 20))).with_tls(Arc::new(tls)));
    let persona = Arc::new(persona);
    let env = Arc::new(SystemEnv::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let engine = async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            let conn = ConnInfo {
                peer: SocketAddr::new(GATEWAY, peer.port()),
                local: SocketAddr::new(SERVER, 25),
                ..ConnInfo::for_test()
            };
            let persona = persona.clone();
            let handler = services.clone() as Arc<dyn rsh_proto_smtp::SmtpHandler>;
            let env = env.clone() as Arc<dyn rsh_base::Env>;
            tokio::spawn(async move {
                let _ = serve_connection(sock, conn, persona, handler, env).await;
            });
        }
    };
    tokio::spawn(engine);
    gateway(addr).await
}

/// The candidate is observed through the same kind of hop as the reference, the lab's socat
/// gateway: a server that closes with client input unread resets its connection, and the
/// gateway passes that on to the client as an ordinary close.
async fn gateway(upstream: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(upstream).await else {
                    return;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                let up = async {
                    let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
                    let _ = to_server.shutdown().await;
                };
                let down = async {
                    let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
                    let _ = to_client.shutdown().await;
                };
                tokio::join!(up, down);
            });
        }
    });
    addr
}

/// Runs every scenario against `target`, each on its own connection, `jobs` at a time.
async fn capture(target: SocketAddr, scenarios: &[Scenario], jobs: usize) -> Vec<Transcript> {
    let client = Arc::new(tls::ObservingClient::new("mail.northwind-trading.example"));
    let gate = Arc::new(Semaphore::new(jobs));
    let tasks: Vec<_> = scenarios
        .iter()
        .cloned()
        .map(|sc| {
            let (client, gate) = (client.clone(), gate.clone());
            tokio::spawn(async move {
                let _turn = gate.acquire().await.expect("gate open");
                let sock = TcpStream::connect(target).await.expect("connect");
                let _ = sock.set_nodelay(true);
                let t = scenario::run(&sc, Box::new(sock) as BoxedIo, client.as_ref()).await;
                let mut t = normalise(t, POSTFIX_VARIABLES);
                for r in &mut t.reads {
                    for l in &mut r.lines {
                        l.at_ms = None;
                    }
                }
                t
            })
        })
        .collect();
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.expect("scenario runs"));
    }
    out
}

/// After many errors Postfix sends a multi-line reply one line a second, and the deadline of
/// the step that reads it then falls on one line or the next. Where both sides timed out and
/// one holds a single line more, that line is not compared.
fn cut_alike(a: &mut Transcript, b: &mut Transcript) {
    for (x, y) in a.reads.iter_mut().zip(&mut b.reads) {
        if x.end == End::Timeout
            && y.end == End::Timeout
            && x.lines.len().abs_diff(y.lines.len()) == 1
        {
            let n = x.lines.len().min(y.lines.len());
            x.lines.truncate(n);
            y.lines.truncate(n);
        }
    }
}

/// Lines of more than twice 4096 bytes. Whether the reference still answers the last piece
/// before it closes depends on whether that piece had already come through the lab gateway:
/// with the machine busy it sometimes has not.
const LAST_PIECE_MAY_BE_LOST: [&str; 2] = ["long-line-rset-8193", "long-line-rset-9000"];

/// Takes the last reply line off `c`'s last step where that gives what `r` recorded there.
fn drop_lost_piece(r: &Transcript, c: &mut Transcript) {
    if !LAST_PIECE_MAY_BE_LOST.contains(&c.id.as_str()) {
        return;
    }
    let (Some(theirs), Some(ours)) = (r.reads.last(), c.reads.last_mut()) else {
        return;
    };
    let mut lines = ours.lines.clone();
    if let Some(last) = lines.last_mut() {
        if last.count > 1 {
            last.count -= 1;
        } else {
            lines.pop();
        }
    }
    if lines == theirs.lines {
        ours.lines = lines;
    }
}

/// The differences between two captures of the same scenarios.
fn differences(reference: &[Transcript], candidate: &[Transcript]) -> Vec<String> {
    let mut d = Vec::new();
    for c in candidate {
        match reference.iter().find(|r| r.id == c.id) {
            Some(r) => {
                let mut c = c.clone();
                if c.id == "starttls-garbage"
                    && let (Some(theirs), Some(ours)) = (r.reads.last(), c.reads.last_mut())
                {
                    ours.partial.clone_from(&theirs.partial);
                }
                let mut r = r.clone();
                cut_alike(&mut r, &mut c);
                drop_lost_piece(&r, &mut c);
                d.extend(compare(&r, &c));
            }
            None => d.push(format!("{}: not in the reference capture", c.id)),
        }
    }
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_persona_reproduces_the_recorded_reference() {
    let mut recorded: TranscriptFile =
        serde_json::from_str(&read("transcripts.json")).expect("transcripts");
    for t in &mut recorded.transcripts {
        for r in &mut t.reads {
            for l in &mut r.lines {
                l.at_ms = None;
            }
        }
    }
    let mut scenarios = quick_scenarios();
    assert!(scenarios.len() > 180, "{}", scenarios.len());
    // The engine is on the loopback and in this process: less time is needed to see that
    // nothing more follows a reply.
    for step in scenarios.iter_mut().flat_map(|s| &mut s.steps) {
        if step.read.is_some() && step.grace_ms.is_none() {
            step.grace_ms = Some(150);
        }
    }
    let got = capture(candidate().await, &scenarios, 48).await;
    let d = differences(&recorded.transcripts, &got);
    assert!(d.is_empty(), "{} differences:\n{}", d.len(), d.join("\n"));
}

/// Whether the lab reference answers on its port.
async fn reference_is_up() -> Option<SocketAddr> {
    let target: SocketAddr = REFERENCE.parse().expect("address");
    let greeting = async {
        let mut sock = TcpStream::connect(target).await.ok()?;
        let mut buf = vec![0u8; GREETING.len()];
        sock.read_exact(&mut buf).await.ok()?;
        (buf == GREETING.as_bytes()).then_some(target)
    };
    tokio::time::timeout(Duration::from_secs(5), greeting)
        .await
        .ok()
        .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_persona_matches_the_live_reference() {
    let Some(reference) = reference_is_up().await else {
        eprintln!("skipping: no Postfix lab reference on {REFERENCE} (lab/up.sh postfix-3.10.13)");
        return;
    };
    let scenarios = quick_scenarios();
    // Fewer at once than for the engine: Postfix limits the connections of one client.
    let real = capture(reference, &scenarios, 8).await;
    let got = capture(candidate().await, &scenarios, 16).await;
    let d = differences(&real, &got);
    assert!(d.is_empty(), "{} differences:\n{}", d.len(), d.join("\n"));
}
