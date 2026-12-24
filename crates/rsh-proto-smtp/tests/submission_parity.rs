//! Parity of the persona captured from the submission service of Postfix 3.10.13 with Dovecot
//! SASL (`fixtures/captured-postfix-3.10.13-submission/`): the scenarios are run against the
//! engine serving that persona and compared, line by line, with what the reference answered.
//! Reply bytes, grouping and how each step ends are compared; arrival times are not (they are
//! checked separately in `failed_authentication_is_delayed`), and neither is the TLS
//! handshake. The reference is built from `fixtures/.../reference/`; nothing here needs it.

#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tls.rs"]
mod tls;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    SystemEnv,
};
use rsh_proto_smtp::{MemorySink, SmtpPersona, SmtpServices, serve_connection};
use scenario::{
    End, POSTFIX_VARIABLES, Scenario, ScenarioFile, Transcript, TranscriptFile, compare,
    drop_auth_delays, normalise,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-postfix-3.10.13-submission"
);

/// The accounts of the reference's passwd-file, with Dovecot's lower-casing of user names.
struct Accounts;

impl Accounts {
    fn password(user: &str) -> Option<&'static str> {
        match user.to_ascii_lowercase().as_str() {
            "jsmith" => Some("Northwind2026!"),
            "mlopez" => Some("Sales#2026"),
            _ => None,
        }
    }
}

impl AuthPolicy for Accounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = credential.username.clone().unwrap_or_default();
        let good = Accounts::password(&user).is_some_and(|expected| match &credential.secret {
            CapturedSecret::Plaintext { password } => password == expected,
            // The engine verifies the digest against `known_password` itself.
            CapturedSecret::ChallengeResponse { .. } => true,
            _ => false,
        });
        let d = if good {
            AuthDecision::Accept {
                principal: user.to_ascii_lowercase(),
            }
        } else {
            AuthDecision::Reject
        };
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        Accounts::password(username).map(str::to_owned)
    }
}

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect(name)
}

fn persona() -> SmtpPersona {
    let mut persona: SmtpPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona");
    // The captured window models an instant check; the client here is in a busy test process.
    persona.greeting.early_talker_window_ms = 50;
    persona.validate().expect("valid persona");
    persona
}

/// Serves the captured persona on an ephemeral port.
async fn candidate(persona: SmtpPersona) -> SocketAddr {
    candidate_on(persona, 587).await
}

/// Serves `persona` as the service of the reference that listens on `port`.
async fn candidate_on(persona: SmtpPersona, port: u16) -> SocketAddr {
    serve(persona, port, false).await
}

/// Serves `persona`; with `fresh`, every connection meets a server that has seen nobody, as
/// each conversation of the capture did (a new container each, so that Dovecot's penalty for
/// failures does not pass from one to the next).
async fn serve(persona: SmtpPersona, port: u16, fresh: bool) -> SocketAddr {
    let tls: Arc<tls::ServerTls> =
        Arc::new(tls::ServerTls::self_signed(&persona.identity.hostname));
    let make = move || {
        Arc::new(
            SmtpServices::new(Arc::new(MemorySink::new(64 << 20)))
                .with_tls(tls.clone())
                .with_auth_policy(Arc::new(Accounts)),
        )
    };
    let shared = make();
    let persona = Arc::new(persona);
    let env = Arc::new(SystemEnv::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            let conn = ConnInfo {
                peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 27, 0, 1)), peer.port()),
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 27, 0, 2)), port),
                ..ConnInfo::for_test()
            };
            let persona = persona.clone();
            let services = if fresh { make() } else { shared.clone() };
            let handler = services as Arc<dyn rsh_proto_smtp::SmtpHandler>;
            let env = env.clone() as Arc<dyn rsh_base::Env>;
            tokio::spawn(async move {
                let _ = serve_connection(sock, conn, persona, handler, env).await;
            });
        }
    });
    addr
}

async fn capture(target: SocketAddr, scenarios: &[Scenario]) -> Vec<Transcript> {
    let client = Arc::new(tls::ObservingClient::new("mail.northwind-trading.example"));
    let gate = Arc::new(Semaphore::new(8));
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
                let t = normalise(t, POSTFIX_VARIABLES);
                let mut t = if sc.vary_auth_delays {
                    drop_auth_delays(t)
                } else {
                    t
                };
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

fn reference(name: &str) -> Vec<Transcript> {
    let f: TranscriptFile = serde_json::from_str(&read(name)).expect(name);
    f.transcripts
        .into_iter()
        .map(|mut t| {
            for r in &mut t.reads {
                for l in &mut r.lines {
                    l.at_ms = None;
                }
            }
            t
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_matches_the_captured_submission_service() {
    let file: ScenarioFile = serde_json::from_str(&read("scenarios.json")).expect("scenarios");
    let quick: Vec<Scenario> = file.scenarios.into_iter().filter(|s| !s.slow).collect();
    let reference = reference("transcripts.json");
    assert!(quick.len() >= 35, "only {} scenarios", quick.len());
    let observed = capture(serve(persona(), 587, true).await, &quick).await;
    let mut differences = Vec::new();
    for c in &observed {
        match reference.iter().find(|r| r.id == c.id) {
            Some(r) => {
                let mut r = r.clone();
                // The reference closes with unread input pending, which reaches the client as
                // a reset; whether a close does so depends on the kernel, not on the engine.
                for x in &mut r.reads {
                    if c.id == "sub-auth-long-initial" && x.end != End::Open {
                        x.end = End::Eof;
                    }
                }
                differences.extend(compare(&r, c));
            }
            None => differences.push(format!("{}: no recorded transcript", c.id)),
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// The reference waits 300 s for a SASL response (`sub-timeout-auth`); the candidate is given
/// two seconds, so only the reply bytes are compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_client_in_authentication_is_dropped_with_the_captured_reply() {
    let file: ScenarioFile = serde_json::from_str(&read("scenarios.json")).expect("scenarios");
    let slow: Vec<Scenario> = file.scenarios.into_iter().filter(|s| s.slow).collect();
    assert_eq!(slow.len(), 1);
    let mut p = persona();
    assert_eq!(p.timeouts.auth_secs, 300);
    p.timeouts.auth_secs = 2;
    let reference = reference("transcripts.json");
    for c in capture(candidate(p).await, &slow).await {
        let r = reference.iter().find(|r| r.id == c.id).expect("recorded");
        let differences = compare(r, &c);
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }
}

/// The reference gives one address 50 connections; the next is told so instead of the banner.
/// A connection that ends makes room again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_connection_over_the_limit_is_refused_like_the_reference() {
    use tokio::io::AsyncReadExt;
    let addr = candidate(persona()).await;
    async fn first_read(addr: SocketAddr) -> (TcpStream, String) {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf))
            .await
            .expect("in time")
            .expect("read");
        (s, String::from_utf8_lossy(&buf[..n]).into_owned())
    }
    let mut held = Vec::new();
    for _ in 0..50 {
        let (s, line) = first_read(addr).await;
        assert!(line.starts_with("220 "), "{line}");
        held.push(s);
    }
    let (mut over, line) = first_read(addr).await;
    assert_eq!(
        line,
        "421 4.7.0 mail.northwind-trading.example Error: too many connections from 172.27.0.1\r\n"
    );
    let mut rest = [0u8; 16];
    assert_eq!(over.read(&mut rest).await.expect("closed"), 0);
    drop(held.pop());
    // The session that lost its client ends a moment later.
    for attempt in 0.. {
        let (_s, line) = first_read(addr).await;
        if line.starts_with("220 ") {
            break;
        }
        assert!(attempt < 100, "no room after a connection ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn failed_authentication_is_delayed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut p = persona();
    // Over a plain connection, to time the reply without a TLS client.
    p.starttls.required = None;
    p.ehlo
        .keywords
        .plain
        .push(rsh_proto_smtp::Template::parse("AUTH PLAIN LOGIN CRAM-MD5").expect("keyword"));
    let addr = candidate(p).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).await.expect("banner");
    assert!(buf[..n].starts_with(b"220 "));
    let started = tokio::time::Instant::now();
    s.write_all(b"AUTH PLAIN AGpzbWl0aAB3cm9uZw==\r\n")
        .await
        .expect("send");
    let n = s.read(&mut buf).await.expect("reply");
    assert!(
        buf[..n].starts_with(b"535 5.7.8 Error: authentication failed: (reason unavailable)"),
        "{}",
        String::from_utf8_lossy(&buf[..n])
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_millis(3500),
        "{took:?}"
    );
}

/// The variant of the reference with `relay_domains` set and the client network authorised
/// for XCLIENT, seen from port 25 and from the submission service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_matches_the_captured_variants() {
    let file: ScenarioFile = serde_json::from_str(&read("variants.json")).expect("variants");
    let reference = reference("variants-transcripts.json");
    let port25: SmtpPersona = serde_yaml_ng::from_str(
        &std::fs::read_to_string(format!("{DIR}/../captured-postfix-3.10.13/persona.yaml"))
            .expect("port 25 persona"),
    )
    .expect("persona");
    let mut differences = Vec::new();
    for (mut p, port, prefix) in [(port25, 25, "var25-"), (persona(), 587, "sub-var-")] {
        p.greeting.early_talker_window_ms = 50;
        let etrn = p.etrn.as_mut().expect("etrn");
        etrn.domains = vec!["partner.example".into()];
        p.xclient.as_mut().expect("xclient").allowed = true;
        let keyword = "XCLIENT NAME ADDR PROTO HELO REVERSE_NAME PORT LOGIN DESTADDR DESTPORT";
        for list in [&mut p.ehlo.keywords.plain, &mut p.ehlo.keywords.tls] {
            let at = list
                .iter()
                .position(|k| k.to_string() == "ENHANCEDSTATUSCODES")
                .expect("keyword list");
            list.insert(
                at,
                rsh_proto_smtp::Template::parse(keyword).expect("keyword"),
            );
        }
        p.validate().expect("valid variant");
        let scenarios: Vec<Scenario> = file
            .scenarios
            .iter()
            .filter(|s| s.id.starts_with(prefix))
            .cloned()
            .collect();
        assert!(!scenarios.is_empty(), "no {prefix} scenario");
        for c in capture(candidate_on(p, port).await, &scenarios).await {
            match reference.iter().find(|r| r.id == c.id) {
                Some(r) => differences.extend(compare(r, &c)),
                None => differences.push(format!("{}: no recorded transcript", c.id)),
            }
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// The variant of the reference with the `anvil` rate limits set (`rates.yaml`), on both
/// services. The conversations share their window, so they run one after another in file
/// order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_matches_the_captured_rate_limits() {
    let file: ScenarioFile = serde_json::from_str(&read("rates.json")).expect("rates");
    // Captured on another network: the reference saw its client as 172.17.0.1.
    let mut reference = reference("rates-transcripts.json");
    for l in reference
        .iter_mut()
        .flat_map(|t| &mut t.reads)
        .flat_map(|r| &mut r.lines)
    {
        l.text = l.text.replace("172.17.0.1", "172.27.0.1");
    }
    let rates: rsh_proto_smtp::ClientRates =
        serde_yaml_ng::from_str(&read("rates.yaml")).expect("rates");
    let port25: SmtpPersona = serde_yaml_ng::from_str(
        &std::fs::read_to_string(format!("{DIR}/../captured-postfix-3.10.13/persona.yaml"))
            .expect("port 25 persona"),
    )
    .expect("persona");
    let mut differences = Vec::new();
    for (mut p, port, prefix) in [(port25, 25, "rate25-"), (persona(), 587, "sub-rate-")] {
        p.greeting.early_talker_window_ms = 50;
        p.limits.client_rates = Some(rates.clone());
        p.validate().expect("valid variant");
        let addr = candidate_on(p, port).await;
        let scenarios: Vec<&Scenario> = file
            .scenarios
            .iter()
            .filter(|s| s.id.starts_with(prefix))
            .collect();
        assert!(scenarios.len() >= 6, "{prefix}: {}", scenarios.len());
        for s in scenarios {
            for c in capture(addr, std::slice::from_ref(s)).await {
                let r = reference.iter().find(|r| r.id == c.id).expect("recorded");
                differences.extend(compare(r, &c));
            }
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
