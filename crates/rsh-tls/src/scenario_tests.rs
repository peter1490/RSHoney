//! Scenario tests: the server driven by the scripted client of [`crate::testclient`] over an
//! in-memory pipe. Negative cases, and behaviour no stock client can be made to show.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rsh_base::TestEnv;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::task::JoinHandle;

use crate::cert;
use crate::codec::handshake_message;
use crate::codes::{AlertDescription, CipherSuite, NamedGroup, ProtocolVersion, content, ext, hs};
use crate::error::{TlsError, TlsErrorKind};
use crate::identity::ServerIdentity;
use crate::keys::PrivateKey;
use crate::kx::{DhParams, Ephemeral};
use crate::persona::{
    DhParamsRule, DheRules, ExtensionRule, HeartbeatRule, HelloRequestRule, NoCommonFfdhe,
    Reaction, RenegotiationPolicy, TicketUse, TlsPersona,
};
use crate::server::{AcceptOptions, HandshakeInfo, accept_with};
use crate::session::SessionCache;
use crate::stream::{MAX_EVENT_BYTES, RenegotiationEvent, RenegotiationOutcome};
use crate::testclient::*;

pub(crate) const T0: u64 = 1_767_225_600;
/// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
pub(crate) const SUITE: u16 = 0xc02b;
/// TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA (usable from TLS 1.0 on)
pub(crate) const CBC_SUITE: u16 = 0xc009;
/// TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
pub(crate) const DHE_SUITE: u16 = 0x009e;
/// TLS_AES_128_GCM_SHA256
pub(crate) const SUITE13: u16 = 0x1301;

// ----- Server side -----

pub(crate) fn yaml<T: serde::de::DeserializeOwned>(text: &str) -> T {
    serde_yaml_ng::from_str(text).expect("fixture")
}

pub(crate) fn interop() -> TlsPersona {
    yaml(include_str!("../tests/fixtures/illustrative-interop.yaml"))
}

pub(crate) fn identity() -> Arc<ServerIdentity> {
    static ID: OnceLock<Arc<ServerIdentity>> = OnceLock::new();
    ID.get_or_init(|| {
        let env = TestEnv::new(T0, 1);
        let keys = [
            include_str!("../tests/fixtures/illustrative-chain-ecdsa.yaml"),
            include_str!("../tests/fixtures/illustrative-chain-rsa.yaml"),
        ]
        .iter()
        .map(|text| {
            cert::generate(&yaml(text), &env)
                .expect("chain")
                .certified_key()
                .expect("key")
        })
        .collect();
        Arc::new(ServerIdentity::multi(keys))
    })
    .clone()
}

/// What the server saw of one connection.
pub(crate) struct Served {
    pub(crate) handshake: Result<HandshakeInfo, TlsError>,
    pub(crate) received: Vec<u8>,
    pub(crate) renegotiations: Vec<RenegotiationEvent>,
}

impl Served {
    pub(crate) fn info(&self) -> &HandshakeInfo {
        self.handshake.as_ref().expect("handshake succeeded")
    }
}

/// An echo server connection.
pub(crate) async fn echo<T: rsh_base::Io>(
    io: T,
    persona: Arc<TlsPersona>,
    env: Arc<TestEnv>,
    cache: Arc<SessionCache>,
) -> Served {
    let options = AcceptOptions::new().with_session_cache(cache);
    let accepted = accept_with(io, &persona, &identity(), env.as_ref(), &options).await;
    let (mut stream, info) = match accepted {
        Ok(ok) => ok,
        Err(e) => {
            return Served {
                handshake: Err(e),
                received: Vec::new(),
                renegotiations: Vec::new(),
            };
        }
    };
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    // Ends at the close of either direction, or at the first error.
    while let Ok(n @ 1..) = stream.read(&mut buf).await {
        received.extend_from_slice(&buf[..n]);
        if stream.write_all(&buf[..n]).await.is_err() || stream.flush().await.is_err() {
            break;
        }
    }
    let renegotiations = stream.renegotiations().to_vec();
    let _ = stream.shutdown().await;
    Served {
        handshake: Ok(info),
        received,
        renegotiations,
    }
}

pub(crate) struct Server {
    pub(crate) persona: Arc<TlsPersona>,
    pub(crate) env: Arc<TestEnv>,
    pub(crate) cache: Arc<SessionCache>,
}

impl Server {
    pub(crate) fn new(persona: TlsPersona) -> Self {
        persona.validate().expect("valid persona");
        Self {
            persona: Arc::new(persona),
            env: Arc::new(TestEnv::new(T0, 7)),
            cache: Arc::new(SessionCache::new(4096)),
        }
    }

    pub(crate) fn start<T: rsh_base::Io>(&self, io: T) -> JoinHandle<Served> {
        tokio::spawn(echo(
            io,
            self.persona.clone(),
            self.env.clone(),
            self.cache.clone(),
        ))
    }

    pub(crate) fn connect(&self) -> (Peer<DuplexStream>, JoinHandle<Served>) {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        (Peer::new(ours), self.start(theirs))
    }
}

/// Bounds a step so that a hang fails the test instead of stalling it.
pub(crate) async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(20), f).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: timed out"),
    }
}

/// Closes the client and waits for the server.
pub(crate) async fn finish<S>(peer: Peer<S>, task: JoinHandle<Served>) -> Served {
    drop(peer);
    within("server", task).await.expect("server task")
}

/// The alert or end the server answers with, skipping whatever comes before it.
pub(crate) async fn end_of<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) -> End {
    within("end", async {
        loop {
            if let Err(end) = peer.next().await {
                return end;
            }
        }
    })
    .await
}

pub(crate) fn fatal(description: u8) -> End {
    End::Alert(2, description)
}

pub(crate) const HANDSHAKE_FAILURE: u8 = 40;
pub(crate) const ILLEGAL_PARAMETER: u8 = 47;
pub(crate) const PROTOCOL_VERSION: u8 = 70;
pub(crate) const UNEXPECTED_MESSAGE: u8 = 10;
pub(crate) const BAD_RECORD_MAC: u8 = 20;
pub(crate) const DECODE_ERROR: u8 = 50;

// ----- TLS ≤ 1.2 resumption -----

pub(crate) fn resumable(tickets: bool, ids: bool) -> TlsPersona {
    let mut p = interop();
    p.sessions.tls12_tickets = tickets;
    p.sessions.tls12_ticket_resumption = tickets;
    p.sessions.tls12_session_id_resumption = ids;
    p.sessions.tls12_renew_ticket_on_resumption = tickets;
    p.sessions.tls12_session_lifetime = 300;
    p
}

/// One handshake with `hello`, offering `session`, and one echo.
pub(crate) async fn exchange(
    server: &Server,
    hello: Hello,
    session: Option<&Session12>,
) -> (Done12, Served) {
    let (mut peer, task) = server.connect();
    let done = within("handshake", peer.handshake12(&hello, session))
        .await
        .expect("handshake");
    within("echo", peer.echo(b"ping")).await.expect("echo");
    let served = finish(peer, task).await;
    assert_eq!(served.info().resumed, done.resumed);
    (done, served)
}

pub(crate) fn with_ticket(mut hello: Hello, ticket: &[u8]) -> Hello {
    hello.session_id = vec![7; 32];
    hello.set((ext::SESSION_TICKET, ticket.to_vec()))
}

fn with_session_id(mut hello: Hello, id: &[u8]) -> Hello {
    hello.session_id = id.to_vec();
    hello.without(ext::SESSION_TICKET)
}

/// Whether offering `ticket` for `session` resumes it.
async fn resumes(server: &Server, hello: Hello, ticket: &[u8], session: &Session12) -> bool {
    exchange(server, with_ticket(hello, ticket), Some(session))
        .await
        .0
        .resumed
}

#[tokio::test]
async fn a_tampered_or_truncated_ticket_is_not_resumed() {
    let server = Server::new(resumable(true, false));
    let hello = || Hello::tls12(&[SUITE]);
    let (first, _) = exchange(&server, hello(), None).await;
    let session = first.session;
    let ticket = session.ticket.clone().expect("ticket");
    assert!(resumes(&server, hello(), &ticket, &session).await);
    for i in 0..ticket.len() {
        let mut bad = ticket.clone();
        bad[i] ^= 1;
        assert!(!resumes(&server, hello(), &bad, &session).await, "byte {i}");
    }
    for len in 1..ticket.len() {
        let short = &ticket[..len];
        assert!(!resumes(&server, hello(), short, &session).await, "{len}");
    }
    let long = [ticket.as_slice(), &[0]].concat();
    assert!(!resumes(&server, hello(), &long, &session).await);
    // The genuine ticket still works afterwards.
    assert!(resumes(&server, hello(), &ticket, &session).await);
}

#[tokio::test]
async fn an_expired_session_is_not_resumed() {
    let hello = || Hello::tls12(&[SUITE]);
    for (tickets, ids) in [(true, false), (false, true)] {
        let server = Server::new(resumable(tickets, ids));
        let (first, _) = exchange(&server, hello(), None).await;
        let session = first.session;
        let offer = || match &session.ticket {
            Some(t) => with_ticket(hello(), t),
            None => with_session_id(hello(), &session.session_id),
        };
        server.env.advance(Duration::from_secs(300));
        let (at_limit, _) = exchange(&server, offer(), Some(&session)).await;
        assert!(at_limit.resumed, "tickets={tickets}: within the lifetime");
        server.env.advance(Duration::from_secs(1));
        let (late, _) = exchange(&server, offer(), Some(&session)).await;
        assert!(!late.resumed, "tickets={tickets}: past the lifetime");
    }
}

#[tokio::test]
async fn a_renewed_ticket_does_not_outlive_its_session() {
    let server = Server::new(resumable(true, false));
    let hello = || Hello::tls12(&[SUITE]);
    let (first, _) = exchange(&server, hello(), None).await;
    let ticket = first.session.ticket.clone().expect("ticket");
    server.env.advance(Duration::from_secs(200));
    let offer = with_ticket(hello(), &ticket);
    let (second, _) = exchange(&server, offer, Some(&first.session)).await;
    assert!(second.resumed);
    let renewed = second.session.ticket.clone().expect("renewed ticket");
    assert_ne!(renewed, ticket);
    server.env.advance(Duration::from_secs(200));
    let offer = with_ticket(hello(), &renewed);
    let (third, _) = exchange(&server, offer, Some(&second.session)).await;
    assert!(!third.resumed, "400 s after the full handshake");
}

#[tokio::test]
async fn resumption_needs_the_same_name_version_suite_persona_and_master_secret_rule() {
    let server = Server::new(resumable(true, false));
    let hello = || Hello::tls12(&[SUITE, CBC_SUITE]);
    let cbc = || Hello::tls12(&[CBC_SUITE]);
    let (first, _) = exchange(&server, cbc(), None).await;
    let session = first.session;
    let ticket = session.ticket.clone().expect("ticket");
    assert!(resumes(&server, cbc(), &ticket, &session).await);

    let other_name = cbc().set(sni("other.example"));
    assert!(!resumes(&server, other_name, &ticket, &session).await);
    let no_name = cbc().without(ext::SERVER_NAME);
    assert!(!resumes(&server, no_name, &ticket, &session).await);
    let without_suite = Hello::tls12(&[SUITE]);
    assert!(!resumes(&server, without_suite, &ticket, &session).await);
    let mut older = cbc();
    older.legacy_version = 0x0302;
    assert!(!resumes(&server, older, &ticket, &session).await);
    let no_ems = cbc().without(ext::EXTENDED_MASTER_SECRET);
    assert!(!resumes(&server, no_ems.clone(), &ticket, &session).await);
    // A session made without extended master secret is not resumed by a hello with it.
    let (plain, _) = exchange(&server, no_ems, None).await;
    let plain_ticket = plain.session.ticket.clone().expect("ticket");
    assert!(!resumes(&server, cbc(), &plain_ticket, &plain.session).await);

    // Another persona sharing the cache.
    let mut other = resumable(true, false);
    other.name = "illustrative-other".to_owned();
    let mut other = Server::new(other);
    other.cache = server.cache.clone();
    // Its own randomness, or its tickets would replace the first server's.
    other.env = Arc::new(TestEnv::new(T0, 8));
    assert!(!resumes(&other, cbc(), &ticket, &session).await);
    assert!(resumes(&server, hello(), &ticket, &session).await);
}

fn chosen_alpn(done: &Done12) -> Option<Vec<u8>> {
    let body = done.server_hello.extension(ext::ALPN)?;
    Some(body.get(3..)?.to_vec())
}

#[tokio::test]
async fn resumption_negotiates_alpn_afresh() {
    let mut persona = resumable(true, false);
    persona.alpn.on_no_overlap = Reaction::Alert {
        level: 2,
        description: AlertDescription(120),
        linger_ms: 0,
        then_text: None,
    };
    let server = Server::new(persona);
    let hello = |protocols: &[&str]| Hello::tls12(&[SUITE]).set(alpn(protocols));
    let (first, _) = exchange(&server, hello(&["h2"]), None).await;
    assert_eq!(chosen_alpn(&first), Some(b"h2".to_vec()));
    let ticket = first.session.ticket.clone().expect("ticket");

    let offer = with_ticket(hello(&["http/1.1"]), &ticket);
    let (second, served) = exchange(&server, offer, Some(&first.session)).await;
    assert!(second.resumed);
    assert_eq!(chosen_alpn(&second), Some(b"http/1.1".to_vec()));
    assert_eq!(served.info().alpn.as_deref(), Some("http/1.1"));

    let offer = with_ticket(Hello::tls12(&[SUITE]), &ticket);
    let (third, served) = exchange(&server, offer, Some(&first.session)).await;
    assert!(third.resumed);
    assert_eq!(chosen_alpn(&third), None);
    assert_eq!(served.info().alpn, None);

    let (mut peer, task) = server.connect();
    peer.raw(&with_ticket(hello(&["spdy/1"]), &ticket).record())
        .await
        .expect("send");
    assert_eq!(end_of(&mut peer).await, fatal(120));
    assert!(finish(peer, task).await.handshake.is_err());
}

// ----- 3DES -----

/// No TLS client at hand offers 3DES. This shows only that the server's negotiation and CBC
/// paths carry data for these suites; the record format itself is checked against OpenSSL
/// in the known-answer tests.
#[tokio::test]
async fn triple_des_suites_negotiate_and_carry_data() {
    let mut persona = dhe(named(256), false, NoCommonFfdhe::SkipDhe);
    persona
        .cipher_suites
        .extend([CipherSuite(0x0016), CipherSuite(0x000a)]);
    let server = Server::new(persona);
    let rsa_key = identity()
        .entries
        .iter()
        .flat_map(|e| &e.keys)
        .find_map(|k| match &k.key {
            PrivateKey::Rsa(key) => Some(key.to_public_key()),
            _ => None,
        })
        .expect("an RSA key");
    for version in [0x0301, 0x0302, 0x0303] {
        for suite in [0xc008, 0xc012, 0x0016, 0x000a] {
            let mut hello = Hello::tls12(&[suite]);
            hello.legacy_version = version;
            let (mut peer, task) = server.connect();
            peer.rsa_key = Some(rsa_key.clone());
            let done = within("handshake", peer.handshake12(&hello, None))
                .await
                .expect("handshake");
            within("echo", peer.echo(b"ping")).await.expect("echo");
            let served = finish(peer, task).await;
            assert_eq!(done.server_hello.suite, suite);
            assert_eq!(served.info().version, ProtocolVersion(version));
        }
    }
}

// ----- Renegotiation -----

pub(crate) fn renegotiating(policy: RenegotiationPolicy) -> TlsPersona {
    let mut p = interop();
    p.post_handshake.client_renegotiation = policy;
    p
}

/// The second hello of a renegotiation, bound to `first`.
pub(crate) fn second_hello(first: &Done12) -> Hello {
    Hello::tls12(&[SUITE])
        .set((ext::RENEGOTIATION_INFO, vec8(&first.client_verify)))
        .without(ext::SESSION_TICKET)
}

fn server_binding(done: &Done12) -> Option<&[u8]> {
    done.server_hello.extension(ext::RENEGOTIATION_INFO)
}

/// Handshake, echo, then a renegotiation with the hello `second` builds.
pub(crate) async fn renegotiate(
    server: &Server,
    initial: Hello,
    second: impl FnOnce(&Done12) -> Hello,
) -> (Done12, Result<Done12, End>, Served) {
    let (mut peer, task) = server.connect();
    let first = within("handshake", peer.handshake12(&initial, None))
        .await
        .expect("handshake");
    within("echo", peer.echo(b"one")).await.expect("echo");
    let result = within("renegotiation", peer.handshake12(&second(&first), None)).await;
    // A warning leaves the connection usable.
    if matches!(result, Ok(_) | Err(End::Alert(1, _))) {
        within("echo", peer.echo(b"two")).await.expect("echo");
    }
    (first, result, finish(peer, task).await)
}

pub(crate) fn refused_for(served: &Served) -> Option<&str> {
    match served.renegotiations.first()?.outcome {
        RenegotiationOutcome::Refused { ref reason } => Some(reason),
        _ => None,
    }
}

#[tokio::test]
async fn renegotiation_requires_the_rfc5746_binding() {
    let server = Server::new(renegotiating(RenegotiationPolicy::Secure));
    let initial = || Hello::tls12(&[SUITE]);

    let (first, second, served) = renegotiate(&server, initial(), second_hello).await;
    let second = second.expect("bound renegotiation");
    let expected = vec8(&[first.client_verify, first.server_verify].concat());
    assert_eq!(server_binding(&second), Some(expected.as_slice()));
    assert_eq!(served.received, b"onetwo");

    type Break = fn(&Done12) -> Hello;
    let cases: [(&str, Break); 5] = [
        ("absent", |f| {
            second_hello(f).without(ext::RENEGOTIATION_INFO)
        }),
        ("empty", |f| {
            second_hello(f).set((ext::RENEGOTIATION_INFO, vec![0]))
        }),
        ("altered", |f| {
            let mut verify = f.client_verify.clone();
            verify[0] ^= 1;
            second_hello(f).set((ext::RENEGOTIATION_INFO, vec8(&verify)))
        }),
        ("both halves", |f| {
            let both = [f.client_verify.clone(), f.server_verify.clone()].concat();
            second_hello(f).set((ext::RENEGOTIATION_INFO, vec8(&both)))
        }),
        ("SCSV", |f| {
            let mut hello = second_hello(f);
            hello.suites.push(0x00ff);
            hello
        }),
    ];
    for (name, broken) in cases {
        let (_, result, served) = renegotiate(&server, initial(), broken).await;
        assert_eq!(result.err(), Some(fatal(HANDSHAKE_FAILURE)), "{name}");
        assert!(
            matches!(
                served.renegotiations.first().map(|e| &e.outcome),
                Some(RenegotiationOutcome::Failed { .. })
            ),
            "{name}: {:?}",
            served.renegotiations
        );
    }
    // Bytes after the value make the hello itself malformed.
    let (_, result, _) = renegotiate(&server, initial(), |f| {
        let mut body = vec8(&f.client_verify);
        body.push(0);
        second_hello(f).set((ext::RENEGOTIATION_INFO, body))
    })
    .await;
    assert_eq!(result.err(), Some(fatal(DECODE_ERROR)));
}

#[tokio::test]
async fn an_unbound_first_handshake_is_renegotiated_only_if_the_persona_says_any() {
    let initial = || Hello::tls12(&[SUITE]).without(ext::RENEGOTIATION_INFO);
    let unbound = |_: &Done12| {
        Hello::tls12(&[SUITE])
            .without(ext::RENEGOTIATION_INFO)
            .without(ext::SESSION_TICKET)
    };

    let server = Server::new(renegotiating(RenegotiationPolicy::Secure));
    let (first, result, served) = renegotiate(&server, initial(), unbound).await;
    assert_eq!(server_binding(&first), None);
    assert_eq!(result.err(), Some(End::Alert(1, 100)));
    assert_eq!(refused_for(&served), Some("insecure"));
    assert_eq!(served.received, b"onetwo");

    let server = Server::new(renegotiating(RenegotiationPolicy::Any));
    let (_, result, served) = renegotiate(&server, initial(), unbound).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert!(!served.info().secure_renegotiation);

    // A binding cannot appear later, not even an empty one.
    let (_, result, _) = renegotiate(&server, initial(), |_| {
        Hello::tls12(&[SUITE]).without(ext::SESSION_TICKET)
    })
    .await;
    assert_eq!(result.err(), Some(fatal(HANDSHAKE_FAILURE)));
}

#[tokio::test]
async fn a_renegotiation_keeps_the_negotiated_version() {
    let server = Server::new(renegotiating(RenegotiationPolicy::Secure));
    let initial = || Hello::tls12(&[SUITE]);

    // RFC 8446 §4.1.2: a hello that now offers TLS 1.3 as well stays at TLS 1.2.
    let (_, result, _) = renegotiate(&server, initial(), |first| {
        let mut hello =
            second_hello(first).set((ext::SUPPORTED_VERSIONS, vec8(&u16s(&[0x0304, 0x0303]))));
        hello.suites.push(SUITE13);
        hello
    })
    .await;
    let done = result.expect("renegotiation at TLS 1.2");
    assert_eq!(done.server_hello.version, 0x0303);
    assert_eq!(done.server_hello.suite, SUITE);

    // One that no longer offers it is refused.
    let (_, result, _) = renegotiate(&server, initial(), |first| {
        let mut hello = second_hello(first);
        hello.legacy_version = 0x0302;
        hello.suites = vec![CBC_SUITE];
        hello
    })
    .await;
    assert_eq!(result.err(), Some(fatal(PROTOCOL_VERSION)));
}

// ----- HelloRequest -----

/// A persona that refuses renegotiation it did not ask for, and asks after `after` bytes.
fn requesting(policy: RenegotiationPolicy, after: u64) -> TlsPersona {
    let mut p = renegotiating(policy);
    p.post_handshake.hello_request = Some(HelloRequestRule {
        after_client_bytes: after,
    });
    p
}

/// The next message, which must be a HelloRequest.
async fn hello_request<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) {
    match within("HelloRequest", peer.next()).await {
        Ok(Item::Handshake(hs::HELLO_REQUEST, raw)) => assert_eq!(raw, [0, 0, 0, 0]),
        other => panic!("wanted HelloRequest, got {other:?}"),
    }
}

/// Outcome and origin of each renegotiation: (asked for, completed).
fn attempts(served: &Served) -> Vec<(bool, bool)> {
    served
        .renegotiations
        .iter()
        .map(|e| {
            let done = matches!(e.outcome, RenegotiationOutcome::Completed { .. });
            (e.server_requested, done)
        })
        .collect()
}

#[tokio::test]
async fn a_hello_request_starts_a_renegotiation_the_persona_would_otherwise_refuse() {
    let server = Server::new(requesting(RenegotiationPolicy::Refuse, 4));
    let (mut peer, task) = server.connect();
    let first = within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
        .await
        .expect("handshake");
    // Three bytes: not due yet, so the echo is all that comes back.
    within("echo", peer.echo(b"one")).await.expect("echo");

    // Six bytes: due. The request follows the echo, when the server waits again.
    within("echo", peer.echo(b"two")).await.expect("echo");
    hello_request(&mut peer).await;

    let second = within(
        "renegotiation",
        peer.handshake12(&second_hello(&first), None),
    )
    .await
    .expect("requested renegotiation");
    let expected = vec8(&[first.client_verify, first.server_verify].concat());
    assert_eq!(server_binding(&second), Some(expected.as_slice()));
    // Asked once only.
    within("echo", peer.echo(b"three")).await.expect("echo");

    // Unprompted, the persona's policy applies again.
    let again = within("unprompted", peer.handshake12(&second_hello(&second), None)).await;
    assert_eq!(again.err(), Some(End::Alert(1, 100)));
    within("echo", peer.echo(b"four")).await.expect("echo");

    let served = finish(peer, task).await;
    assert_eq!(served.received, b"onetwothreefour");
    assert_eq!(attempts(&served), [(true, true), (false, false)]);
}

#[tokio::test]
async fn a_hello_request_due_at_once_needs_nothing_from_the_client() {
    let server = Server::new(requesting(RenegotiationPolicy::Secure, 0));
    let (mut peer, task) = server.connect();
    let first = within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
        .await
        .expect("handshake");
    hello_request(&mut peer).await;
    within(
        "renegotiation",
        peer.handshake12(&second_hello(&first), None),
    )
    .await
    .expect("requested renegotiation");
    within("echo", peer.echo(b"one")).await.expect("echo");
    let served = finish(peer, task).await;
    assert_eq!(attempts(&served), [(true, true)]);
}

#[tokio::test]
async fn a_client_may_decline_a_hello_request() {
    let server = Server::new(requesting(RenegotiationPolicy::Refuse, 0));
    let (mut peer, task) = server.connect();
    let first = within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
        .await
        .expect("handshake");
    hello_request(&mut peer).await;
    // no_renegotiation, as a warning.
    peer.send(content::ALERT, &[1, 100]).await.expect("send");
    within("echo", peer.echo(b"one")).await.expect("echo");
    // The request is withdrawn: a later hello is unprompted.
    let result = within(
        "renegotiation",
        peer.handshake12(&second_hello(&first), None),
    )
    .await;
    assert_eq!(result.err(), Some(End::Alert(1, 100)));
    within("echo", peer.echo(b"two")).await.expect("echo");
    let served = finish(peer, task).await;
    assert_eq!(served.received, b"onetwo");
    assert_eq!(attempts(&served), [(false, false)]);
}

#[tokio::test]
async fn a_hello_request_is_sent_only_where_renegotiation_could_follow() {
    let unbound = || Hello::tls12(&[SUITE]).without(ext::RENEGOTIATION_INFO);
    let mut no_budget = requesting(RenegotiationPolicy::Secure, 0);
    no_budget.limits.max_renegotiations = 0;
    let quiet = [
        (requesting(RenegotiationPolicy::Secure, 0), unbound()),
        (requesting(RenegotiationPolicy::Refuse, 0), unbound()),
        (no_budget, Hello::tls12(&[SUITE])),
    ];
    for (persona, hello) in quiet {
        let server = Server::new(persona);
        let (mut peer, task) = server.connect();
        within("handshake", peer.handshake12(&hello, None))
            .await
            .expect("handshake");
        // A HelloRequest would arrive ahead of the echo and fail it.
        within("echo", peer.echo(b"one")).await.expect("echo");
        finish(peer, task).await;
    }

    // `any` renegotiates without the binding, so it asks without it too.
    let server = Server::new(requesting(RenegotiationPolicy::Any, 0));
    let (mut peer, task) = server.connect();
    within("handshake", peer.handshake12(&unbound(), None))
        .await
        .expect("handshake");
    hello_request(&mut peer).await;
    finish(peer, task).await;

    // TLS 1.3 has no renegotiation.
    let server = Server::new(requesting(RenegotiationPolicy::Secure, 0));
    let (mut peer, task) = server.connect();
    tls13_connect(&mut peer).await;
    within("echo", peer.echo(b"one")).await.expect("echo");
    finish(peer, task).await;
}

// ----- Post-handshake replies -----

/// A heartbeat request with `len` payload bytes (RFC 6520).
fn heartbeat(len: u16) -> Vec<u8> {
    let mut request = vec![1];
    request.extend_from_slice(&len.to_be_bytes());
    request.extend(std::iter::repeat_n(0x42, usize::from(len)));
    request.extend_from_slice(&[0; 16]);
    request
}

/// Size of the protected record that answers [`heartbeat`] under AES-128-GCM in TLS 1.2.
fn reply_len(len: u16) -> usize {
    5 + 8 + 3 + usize::from(len) + 16 + 16
}

pub(crate) async fn tls13_connect<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut Peer<S>) -> Done13 {
    let env = TestEnv::new(T0, 99);
    let key = Ephemeral::generate(29, &env).expect("x25519");
    let offer = Offer13 {
        hello: Hello::tls13(&[SUITE13], &[(29, &key.public)]),
        retry: None,
        key: &key,
        psk: None,
        early_records: Vec::new(),
    };
    within("handshake", peer.handshake13(&offer))
        .await
        .expect("handshake")
}

#[tokio::test]
async fn post_handshake_replies_cross_a_buffering_transport() {
    let mut persona = renegotiating(RenegotiationPolicy::Secure);
    persona.post_handshake.heartbeat = HeartbeatRule::Respond;
    let server = Server::new(persona);
    let buffered = || {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let task = server.start(tokio::io::BufStream::new(theirs));
        (Peer::new(ours), task)
    };

    // TLS 1.2: a heartbeat answer and a renegotiation flight.
    let (mut peer, task) = buffered();
    let first = peer
        .handshake12(&Hello::tls12(&[SUITE]), None)
        .await
        .expect("handshake");
    peer.send(content::HEARTBEAT, &heartbeat(8))
        .await
        .expect("send");
    let answer = within("heartbeat", peer.next()).await.expect("answer");
    assert!(matches!(answer, Item::Other(24)), "{answer:?}");
    within(
        "renegotiation",
        peer.handshake12(&second_hello(&first), None),
    )
    .await
    .expect("renegotiation");
    within("echo", peer.echo(b"after")).await.expect("echo");
    finish(peer, task).await;

    // TLS 1.3: the KeyUpdate that answers ours.
    let (mut peer, task) = buffered();
    tls13_connect(&mut peer).await;
    peer.send(content::HANDSHAKE, &[hs::KEY_UPDATE, 0, 0, 1, 1])
        .await
        .expect("send");
    within("key update", async {
        loop {
            match peer.next().await.expect("KeyUpdate") {
                Item::Handshake(t, _) if t == hs::KEY_UPDATE => break,
                Item::Handshake(..) => {}
                other => panic!("{other:?}"),
            }
        }
    })
    .await;
    finish(peer, task).await;

    // A refusal warning.
    let server = Server::new(interop());
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let task = server.start(tokio::io::BufStream::new(theirs));
    let mut peer = Peer::new(ours);
    peer.handshake12(&Hello::tls12(&[SUITE]), None)
        .await
        .expect("handshake");
    peer.send(content::HANDSHAKE, &Hello::tls12(&[SUITE]).encode())
        .await
        .expect("send");
    assert_eq!(end_of(&mut peer).await, End::Alert(1, 100));
    finish(peer, task).await;
}

#[tokio::test]
async fn a_peer_that_does_not_read_cannot_pile_up_replies() {
    let mut persona = interop();
    persona.post_handshake.heartbeat = HeartbeatRule::Respond;
    let server = Server::new(persona);
    let (ours, theirs) = tokio::io::duplex(4096);
    let task = server.start(theirs);
    let mut peer = Peer::new(ours);
    peer.handshake12(&Hello::tls12(&[SUITE]), None)
        .await
        .expect("handshake");
    peer.echo(b"ready").await.expect("echo");

    const REQUESTS: usize = 2000;
    let mut all = Vec::new();
    for _ in 0..REQUESTS {
        all.extend(peer.seal(content::HEARTBEAT, &heartbeat(1000)));
    }
    let mut sent = 0;
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        while sent < all.len() {
            sent += peer.io.write(&all[sent..]).await.expect("write");
        }
    })
    .await;
    // Bounded by the reply buffer, the read buffer and the pipe, far below the 2 MiB offered.
    assert!(sent < 256 * 1024, "server kept reading: {sent}");

    // Once the client reads, everything is answered.
    let (mut from_server, mut to_server) = tokio::io::split(peer.io);
    let rest = all.split_off(sent);
    let writer = async {
        to_server.write_all(&rest).await.expect("write");
        to_server
    };
    let reader = async {
        let mut left = REQUESTS * reply_len(1000);
        let mut buf = [0u8; 4096];
        while left > 0 {
            let n = from_server.read(&mut buf).await.expect("read");
            assert_ne!(n, 0, "closed with {left} bytes missing");
            left -= n;
        }
    };
    let (to_server, ()) = within("drain", async { tokio::join!(writer, reader) }).await;
    drop((to_server, from_server));
    within("server", task).await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reading_and_writing_halves_do_not_strand_each_other() {
    const CHUNKS: usize = 400;
    const CHUNK: usize = 512;
    const REQUESTS: usize = 400;
    let mut persona = interop();
    persona.post_handshake.heartbeat = HeartbeatRule::Respond;
    for round in 0..10 {
        let (ours, theirs) = tokio::io::duplex(300);
        let server_persona = persona.clone();
        let server = tokio::spawn(async move {
            let env = TestEnv::new(T0, 7);
            let (stream, _) = accept_with(
                theirs,
                &server_persona,
                &identity(),
                &env,
                &AcceptOptions::new(),
            )
            .await
            .expect("handshake");
            let (mut read, mut write) = tokio::io::split(stream);
            let writer = tokio::spawn(async move {
                for _ in 0..CHUNKS {
                    write.write_all(&[7; CHUNK]).await.expect("write");
                    write.flush().await.expect("flush");
                }
                write
            });
            let mut buf = [0u8; 64];
            assert_eq!(read.read(&mut buf).await.expect("read"), 0);
            drop(writer.await.expect("writer"));
        });
        let mut peer = Peer::new(ours);
        within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
            .await
            .expect("handshake");
        let mut all = Vec::new();
        for _ in 0..REQUESTS {
            all.extend(peer.seal(content::HEARTBEAT, &heartbeat(32)));
        }
        let close = peer.seal(content::ALERT, &[1, 0]);
        // The handshake may already have read the start of what follows it.
        let early = peer.buffered();
        let (mut from_server, mut to_server) = tokio::io::split(peer.io);
        let writer = async {
            to_server.write_all(&all).await.expect("write");
        };
        let reader = async {
            let app = CHUNKS * (5 + 8 + CHUNK + 16);
            let mut left = app + REQUESTS * reply_len(32) - early;
            let mut buf = [0u8; 4096];
            while left > 0 {
                let n = from_server.read(&mut buf).await.expect("read");
                assert_ne!(n, 0, "closed with {left} bytes missing");
                left -= n.min(left);
            }
        };
        within(&format!("round {round}"), async {
            tokio::join!(writer, reader)
        })
        .await;
        to_server.write_all(&close).await.expect("close");
        let mut rest = Vec::new();
        within("close", from_server.read_to_end(&mut rest))
            .await
            .expect("read");
        within("server", server).await.expect("server task");
    }
}

#[tokio::test]
async fn data_after_a_key_update_in_the_same_record_is_refused() {
    let server = Server::new(interop());
    let (mut peer, task) = server.connect();
    tls13_connect(&mut peer).await;
    let update = [hs::KEY_UPDATE, 0, 0, 1, 0];
    peer.send(content::HANDSHAKE, &[update, update].concat())
        .await
        .expect("send");
    assert_eq!(end_of(&mut peer).await, fatal(UNEXPECTED_MESSAGE));
    finish(peer, task).await;
}

// ----- TLS 1.3 resumption -----

fn extension_rule(name: &str) -> ExtensionRule {
    yaml(&format!("{{ type: {name} }}"))
}

pub(crate) fn psk_persona() -> TlsPersona {
    let mut p = interop();
    p.sessions.tls13_psk_resumption = true;
    p.server_hello
        .tls13_extensions
        .push(extension_rule("pre_shared_key"));
    p
}

/// The group key and hello of a TLS 1.3 client.
pub(crate) struct Client13 {
    pub(crate) key: Ephemeral,
}

impl Client13 {
    pub(crate) fn new() -> Self {
        let env = TestEnv::new(T0, 99);
        Self {
            key: Ephemeral::generate(29, &env).expect("x25519"),
        }
    }

    pub(crate) fn hello(&self) -> Hello {
        Hello::tls13(&[SUITE13], &[(29, &self.key.public)])
    }

    pub(crate) fn offer(&self, hello: Hello, psk: Option<PskOffer>) -> Offer13<'_> {
        Offer13 {
            hello,
            retry: None,
            key: &self.key,
            psk,
            early_records: Vec::new(),
        }
    }
}

/// What one TLS 1.3 connection showed both ends.
pub(crate) struct Run13 {
    pub(crate) done: Result<Done13, End>,
    pub(crate) tickets: Vec<Ticket13>,
    pub(crate) served: Served,
}

impl Run13 {
    pub(crate) fn done(&self) -> &Done13 {
        match &self.done {
            Ok(done) => done,
            Err(e) => panic!(
                "handshake: {e:?}, server {:?}",
                self.served.handshake.as_ref().err().map(|e| &e.kind)
            ),
        }
    }

    pub(crate) fn resumed(&self) -> bool {
        let resumed = self.done().resumed;
        assert_eq!(self.served.info().resumed, resumed);
        assert_eq!(self.done().certificate_sent, !resumed);
        resumed
    }
}

/// Handshake, echo, collect the tickets and close.
pub(crate) async fn run13(server: &Server, offer: &Offer13<'_>) -> Run13 {
    let (mut peer, task) = server.connect();
    let done = within("handshake", peer.handshake13(offer)).await;
    let mut tickets = Vec::new();
    if let Ok(done) = &done {
        // A server that refuses closes; only its side then says why.
        if within("echo", peer.echo(b"ping")).await.is_ok() {
            tickets = peer.take_tickets(done);
        }
    }
    Run13 {
        done,
        tickets,
        served: finish(peer, task).await,
    }
}

/// A full handshake that yields tickets.
pub(crate) async fn first_ticket(server: &Server, client: &Client13) -> Ticket13 {
    let run = run13(server, &client.offer(client.hello(), None)).await;
    assert!(!run.resumed());
    run.tickets.first().cloned().expect("a ticket")
}

/// Offers `ticket` in `hello`, claiming `age_ms`.
pub(crate) async fn offer13(
    server: &Server,
    client: &Client13,
    hello: Hello,
    ticket: &Ticket13,
    age_ms: u32,
) -> Run13 {
    let psk = PskOffer::from_ticket(ticket, age_ms);
    run13(server, &client.offer(hello, Some(psk))).await
}

pub(crate) fn selected_identity(done: &Done13) -> Option<&[u8]> {
    done.server_hello.extension(ext::PRE_SHARED_KEY)
}

fn kind_of(served: &Served) -> Option<&TlsErrorKind> {
    served.handshake.as_ref().err().map(|e| &e.kind)
}

#[tokio::test]
async fn a_ticket_resumes_without_a_certificate() {
    let server = Server::new(psk_persona());
    let client = Client13::new();
    let first = run13(&server, &client.offer(client.hello(), None)).await;
    assert!(!first.resumed());
    assert_eq!(first.tickets.len(), 2);
    assert_eq!(first.tickets[0].lifetime, 7200);
    assert_ne!(first.tickets[0].psk, first.tickets[1].psk);

    // Each ticket works, more than once, and a resumed connection hands out new ones.
    let mut ticket = first.tickets[1].clone();
    for round in 0..3 {
        let run = offer13(&server, &client, client.hello(), &ticket, 0).await;
        assert!(run.resumed(), "round {round}");
        assert_eq!(selected_identity(run.done()), Some(&[0, 0][..]));
        assert_eq!(run.served.info().signature_scheme, None);
        assert_eq!(run.served.received, b"ping");
        assert_eq!(run.tickets.len(), 2);
        ticket = run.tickets[0].clone();
    }
    let again = offer13(&server, &client, client.hello(), &first.tickets[0], 0).await;
    assert!(again.resumed());

    // Our identity after two unknown ones: the server names the third.
    let mut psk = PskOffer::from_ticket(&ticket, 0);
    psk.before = vec![vec![1; 160], vec![2; 3]];
    let run = run13(&server, &client.offer(client.hello(), Some(psk))).await;
    assert!(run.resumed());
    assert_eq!(selected_identity(run.done()), Some(&[0, 2][..]));

    // The signature algorithms are only needed for a certificate.
    let hello = client.hello().without(ext::SIGNATURE_ALGORITHMS);
    assert!(
        offer13(&server, &client, hello.clone(), &ticket, 0)
            .await
            .resumed()
    );
    let run = run13(&server, &client.offer(hello, None)).await;
    assert_eq!(alert_sent(&run.served), Some((2, 109)));
}

#[tokio::test]
async fn resumption_is_off_unless_the_persona_asks() {
    let client = Client13::new();
    let server = Server::new(psk_persona());
    let ticket = first_ticket(&server, &client).await;

    let mut off = Server::new(interop());
    off.cache = server.cache.clone();
    off.env = Arc::new(TestEnv::new(T0, 8));
    let run = offer13(&off, &client, client.hello(), &ticket, 0).await;
    assert!(!run.resumed());
    assert_eq!(selected_identity(run.done()), None);
    // Its own tickets are not remembered, even by a cache.
    let stored = off.cache.len();
    let theirs = run.tickets[0].clone();
    assert_eq!(off.cache.len(), stored);
    let run = offer13(&server, &client, client.hello(), &theirs, 0).await;
    assert!(!run.resumed());
    // A malformed or misplaced offer is not looked at.
    let junk = client
        .hello()
        .set((ext::PRE_SHARED_KEY, vec![1, 2, 3]))
        .set((21, vec![0; 4]));
    let run = run13(&off, &client.offer(junk, None)).await;
    assert!(!run.resumed());
}

#[tokio::test]
async fn a_single_use_ticket_resumes_once() {
    let mut persona = psk_persona();
    persona.sessions.tls13_ticket_use = TicketUse::SingleUse;
    let server = Server::new(persona);
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;

    // A wrong binder neither resumes nor spends the ticket.
    let mut psk = PskOffer::from_ticket(&ticket, 0);
    psk.tamper_binder = true;
    let run = run13(&server, &client.offer(client.hello(), Some(psk))).await;
    assert_eq!(alert_sent(&run.served), Some((2, 51)));
    assert_eq!(kind_of(&run.served), Some(&TlsErrorKind::BadPskBinder));

    assert!(
        offer13(&server, &client, client.hello(), &ticket, 0)
            .await
            .resumed()
    );
    assert!(
        !offer13(&server, &client, client.hello(), &ticket, 0)
            .await
            .resumed()
    );
}

#[tokio::test]
async fn a_binder_must_prove_the_psk() {
    let server = Server::new(psk_persona());
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;
    let mut wrong = ticket.clone();
    wrong.psk[0] ^= 1;
    let run = offer13(&server, &client, client.hello(), &wrong, 0).await;
    assert_eq!(alert_sent(&run.served), Some((2, 51)));
    // A ticket we do not know is not an error: the binder is not ours to check.
    wrong.identity[0] ^= 1;
    let run = offer13(&server, &client, client.hello(), &wrong, 0).await;
    assert!(!run.resumed());
}

#[tokio::test]
async fn no_altered_hello_is_resumed() {
    let server = Server::new(psk_persona());
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;
    let psk = PskOffer::from_ticket(&ticket, 0);
    let message = psk.encode(&client.hello(), &[]);
    let resumed = |sh: &[u8]| sh.windows(6).any(|w| w == [0, 41, 0, 2, 0, 0]);
    let server = &server;
    let answer = |message: Vec<u8>, patience: Duration| async move {
        let (mut peer, task) = server.connect();
        peer.raw(&record(content::HANDSHAKE, 0x0301, &message))
            .await
            .expect("send");
        // A length that now claims more leaves the server waiting until we close.
        let first = tokio::time::timeout(patience, peer.next()).await;
        let accepted = matches!(
            first,
            Ok(Ok(Item::Handshake(t, ref sh))) if t == hs::SERVER_HELLO && resumed(sh)
        );
        finish(peer, task).await;
        accepted
    };
    // A busy machine may make the genuine hello wait; a short wait cannot fail the others.
    assert!(answer(message.clone(), Duration::from_secs(20)).await);
    for at in 0..message.len() {
        let mut altered = message.clone();
        altered[at] ^= 1;
        let accepted = answer(altered, Duration::from_millis(200)).await;
        assert!(!accepted, "byte {at} of {}", message.len());
    }
}

#[tokio::test]
async fn an_expired_ticket_gets_a_full_handshake() {
    let client = Client13::new();
    for (lifetime, last_good) in [(7200, 7200), (10_000_000, 604_800)] {
        let mut persona = psk_persona();
        persona.sessions.tls13_ticket_lifetime = lifetime;
        let server = Server::new(persona);
        let ticket = first_ticket(&server, &client).await;
        server.env.advance(Duration::from_secs(last_good));
        assert!(
            offer13(&server, &client, client.hello(), &ticket, 0)
                .await
                .resumed()
        );
        server.env.advance(Duration::from_millis(1));
        assert!(
            !offer13(&server, &client, client.hello(), &ticket, 0)
                .await
                .resumed()
        );
    }
    // A lifetime of zero means the ticket is to be discarded at once.
    let mut persona = psk_persona();
    persona.sessions.tls13_ticket_lifetime = 0;
    let server = Server::new(persona);
    let ticket = first_ticket(&server, &client).await;
    assert!(
        !offer13(&server, &client, client.hello(), &ticket, 0)
            .await
            .resumed()
    );
}

#[tokio::test]
async fn the_reported_ticket_age_is_checked_only_within_a_persona_tolerance() {
    let client = Client13::new();
    for tolerance in [None, Some(10_000)] {
        let mut persona = psk_persona();
        persona.sessions.tls13_ticket_age_tolerance_ms = tolerance;
        let server = Server::new(persona);
        let ticket = first_ticket(&server, &client).await;
        server.env.advance(Duration::from_secs(100));
        for (claimed, close) in [(100_000, true), (90_000, true), (110_000, true)]
            .into_iter()
            .chain([(89_999, false), (110_001, false), (0, false)])
        {
            let run = offer13(&server, &client, client.hello(), &ticket, claimed).await;
            let expected = close || tolerance.is_none();
            assert_eq!(run.resumed(), expected, "{tolerance:?} claiming {claimed}");
        }
    }
}

#[tokio::test]
async fn a_ticket_is_bound_to_its_name_persona_and_hash() {
    let server = Server::new(psk_persona());
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;
    let (by_ref, client_ref, ticket_ref) = (&server, &client, &ticket);
    let resumes = |hello: Hello| async move {
        offer13(by_ref, client_ref, hello, ticket_ref, 0)
            .await
            .resumed()
    };
    assert!(!resumes(client.hello().set(sni("other.example"))).await);
    assert!(!resumes(client.hello().without(ext::SERVER_NAME)).await);
    // TLS_AES_256_GCM_SHA384 has another hash, TLS_CHACHA20_POLY1305_SHA256 has ours.
    let mut hello = client.hello();
    hello.suites = vec![0x1302];
    assert!(!resumes(hello.clone()).await);
    hello.suites = vec![0x1303];
    assert!(resumes(hello).await);
    // Only psk_ke offered: we do not resume without a key exchange.
    let psk_ke = client
        .hello()
        .set((ext::PSK_KEY_EXCHANGE_MODES, vec8(&[0])));
    assert!(!resumes(psk_ke).await);

    let mut other = psk_persona();
    other.name = "illustrative-other".to_owned();
    let mut other = Server::new(other);
    other.cache = server.cache.clone();
    other.env = Arc::new(TestEnv::new(T0, 8));
    assert!(
        !offer13(&other, &client, client.hello(), &ticket, 0)
            .await
            .resumed()
    );
    assert!(resumes(client.hello()).await);
}

#[tokio::test]
async fn malformed_psk_offers_are_refused() {
    let server = Server::new(psk_persona());
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;
    let by_ref = &server;
    let answer = |hello: Hello| async move { answer_to(by_ref, &hello).await.0 };

    let without_modes = client
        .hello()
        .without(ext::PSK_KEY_EXCHANGE_MODES)
        .set((ext::PRE_SHARED_KEY, vec![0; 8]));
    assert_eq!(answer(without_modes).await, fatal(109));
    let not_last = client
        .hello()
        .set((ext::PRE_SHARED_KEY, vec![0; 8]))
        .set((21, vec![0; 4]));
    assert_eq!(answer(not_last).await, fatal(ILLEGAL_PARAMETER));
    let identity = [vec16(&ticket.identity), vec![0; 4]].concat();
    let two_binders = [vec8(&[0; 32]), vec8(&[0; 32])].concat();
    for body in [
        Vec::new(),
        vec![0; 4],
        [vec16(&identity), vec16(&two_binders)].concat(),
        [vec16(&identity), vec16(&vec8(&[0; 31]))].concat(),
        [vec16(&identity), vec16(&vec8(&[0; 32])), vec![0]].concat(),
    ] {
        let hello = client.hello().set((ext::PRE_SHARED_KEY, body.clone()));
        assert_eq!(answer(hello).await, fatal(ILLEGAL_PARAMETER), "{body:?}");
    }
    // Truncated records at every length: the server only ever waits or gives up.
    let message = PskOffer::from_ticket(&ticket, 0).encode(&client.hello(), &[]);
    let whole = record(content::HANDSHAKE, 0x0301, &message);
    for len in 0..whole.len() {
        let (mut peer, task) = server.connect();
        peer.raw(&whole[..len]).await.expect("send");
        let served = finish(peer, task).await;
        assert!(served.handshake.is_err(), "{len}");
    }
}

#[tokio::test]
async fn resumption_after_a_hello_retry() {
    let mut persona = psk_persona();
    persona.hello_retry.cookie_len = 32;
    persona.hello_retry.extensions = vec![
        extension_rule("supported_versions"),
        extension_rule("key_share"),
        yaml("{ type: cookie, when: always }"),
    ];
    let server = Server::new(persona);
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;
    // No key share at first: the server asks again, and the binder covers both hellos.
    let first = Hello::tls13(&[SUITE13], &[]);
    let second = first.clone().set(key_share(&[(29, &client.key.public)]));
    let offer = Offer13 {
        retry: Some(second),
        ..client.offer(first, Some(PskOffer::from_ticket(&ticket, 0)))
    };
    let run = run13(&server, &offer).await;
    assert!(run.done().hello_retry);
    assert!(run.resumed());
    assert!(run.served.info().hello_retry);
}

/// The share the server answers is found however many come before it.
#[tokio::test]
async fn a_key_share_after_a_hundred_others_is_used() {
    let env = TestEnv::new(T0, 99);
    let key = Ephemeral::generate(29, &env).expect("x25519");
    let unknown: Vec<u16> = (0x1000..0x1064).collect();
    let mut shares: Vec<(u16, &[u8])> = unknown.iter().map(|g| (*g, &[9u8][..])).collect();
    shares.push((29, &key.public));
    let listed: Vec<u16> = shares.iter().map(|s| s.0).collect();
    let offer = Offer13 {
        hello: Hello::tls13(&[SUITE13], &shares).set(supported_groups(&listed)),
        retry: None,
        key: &key,
        psk: None,
        early_records: Vec::new(),
    };
    let server = Server::new(interop());
    let (mut peer, task) = server.connect();
    let done = within("handshake", peer.handshake13(&offer))
        .await
        .expect("handshake");
    assert!(!done.hello_retry);
    within("echo", peer.echo(b"one")).await.expect("echo");
    let served = finish(peer, task).await;
    assert_eq!(served.info().group.map(|g| g.0), Some(29));
}

#[tokio::test]
async fn early_data_on_a_resumption_is_skipped() {
    let server = Server::new(psk_persona());
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;
    let hello = client.hello().set((ext::EARLY_DATA, Vec::new()));
    let offer = Offer13 {
        early_records: vec![early_record(100), early_record(100)],
        ..client.offer(hello, Some(PskOffer::from_ticket(&ticket, 0)))
    };
    let run = run13(&server, &offer).await;
    assert!(run.resumed());
    assert_eq!(run.served.received, b"ping");
    // EncryptedExtensions does not accept it.
    let ee = &run.done().encrypted_extensions;
    assert!(!ee.windows(4).any(|w| w == [0, 42, 0, 0]), "{ee:?}");
}

#[tokio::test]
async fn the_persona_shapes_a_resumed_handshake() {
    let mut persona = psk_persona();
    persona.sessions.tls13_ticket_count_on_resumption = Some(1);
    persona.encrypted_extensions_resumption = Some(vec![extension_rule(
        "application_layer_protocol_negotiation",
    )]);
    let server = Server::new(persona);
    let client = Client13::new();
    let hello = |protocol: &str| client.hello().set(alpn(&[protocol]));
    let first = run13(&server, &client.offer(hello("h2"), None)).await;
    assert_eq!(first.tickets.len(), 2);
    let full = first.done().encrypted_extensions.clone();
    assert_eq!(first.served.info().alpn.as_deref(), Some("h2"));

    // ALPN is negotiated afresh.
    let ticket = &first.tickets[0];
    let run = offer13(&server, &client, hello("http/1.1"), ticket, 0).await;
    assert!(run.resumed());
    assert_eq!(run.tickets.len(), 1);
    assert_eq!(run.served.info().alpn.as_deref(), Some("http/1.1"));
    let mut expected = vec![8, 0, 0, 17, 0, 15, 0, 16, 0, 11, 0, 9, 8];
    expected.extend_from_slice(b"http/1.1");
    assert_eq!(run.done().encrypted_extensions, expected);
    assert_ne!(full[4..6], run.done().encrypted_extensions[4..6]);
}

#[test]
fn psk_personas_must_be_servable() {
    let problems = |p: &TlsPersona| p.validate().err().map(|e| e.problems.join("; "));
    assert_eq!(problems(&psk_persona()), None);
    let mut unlisted = psk_persona();
    unlisted.server_hello.tls13_extensions.pop();
    assert!(problems(&unlisted).is_some_and(|p| p.contains("needs pre_shared_key")));
    let mut off = psk_persona();
    off.sessions.tls13_psk_resumption = false;
    assert!(problems(&off).is_some_and(|p| p.contains("not implemented")));
    let mut short = psk_persona();
    short.sessions.ticket_len = 8;
    assert!(problems(&short).is_some_and(|p| p.contains("at least 16")));
    let mut elsewhere = psk_persona();
    elsewhere
        .encrypted_extensions
        .push(extension_rule("pre_shared_key"));
    assert!(problems(&elsewhere).is_some_and(|p| p.contains("not implemented")));
}

// ----- Early data -----

/// What 0-RTT data looks like to a server that does not accept it: undecryptable records.
fn early_record(len: usize) -> Vec<u8> {
    record(content::APPLICATION_DATA, 0x0303, &vec![0xab; len])
}

/// A handshake that sends `early` after its first hello; `retry` forces a
/// HelloRetryRequest by sending no key share at first. A server that completes it echoes
/// `ping` and nothing else.
async fn early_data(server: &Server, announce: bool, retry: bool, early: Vec<Vec<u8>>) -> Served {
    let env = TestEnv::new(T0, 99);
    let key = Ephemeral::generate(29, &env).expect("x25519");
    let share: [(u16, &[u8]); 1] = [(29, &key.public)];
    let mut hello = Hello::tls13(&[SUITE13], if retry { &[] } else { &share });
    if announce {
        hello = hello.set((ext::EARLY_DATA, Vec::new()));
    }
    let second = retry.then(|| {
        hello
            .clone()
            .without(ext::EARLY_DATA)
            .set(key_share(&share))
    });
    let offer = Offer13 {
        hello,
        retry: second,
        key: &key,
        psk: None,
        early_records: early,
    };
    let (mut peer, task) = server.connect();
    // A refusing server closes while the client may still be writing: judge by its side.
    if let Ok(done) = within("handshake", peer.handshake13(&offer)).await {
        assert_eq!(done.hello_retry, retry);
        assert!(!done.resumed);
        let _ = within("echo", peer.echo(b"ping")).await;
    }
    finish(peer, task).await
}

fn alert_sent(served: &Served) -> Option<(u8, u8)> {
    let error = served.handshake.as_ref().err()?;
    error.alert_sent.map(|(level, d)| (level, d.0))
}

#[tokio::test]
async fn early_data_is_skipped_with_and_without_a_hello_retry() {
    let mut persona = interop();
    persona.limits.max_early_data = 1000;
    let server = Server::new(persona);
    for retry in [false, true] {
        let records = vec![early_record(300), early_record(300)];
        let served = early_data(&server, true, retry, records).await;
        assert_eq!(served.info().hello_retry, retry);
        assert_eq!(served.received, b"ping", "no early byte is delivered");

        // Past the limit, or without announcing early data, the records are not skipped.
        let expected = if retry {
            UNEXPECTED_MESSAGE
        } else {
            BAD_RECORD_MAC
        };
        let records = vec![early_record(600), early_record(600)];
        let served = early_data(&server, true, retry, records).await;
        assert_eq!(alert_sent(&served), Some((2, expected)), "retry={retry}");
        let records = vec![early_record(300)];
        let served = early_data(&server, false, retry, records).await;
        assert_eq!(alert_sent(&served), Some((2, expected)), "retry={retry}");
    }
}

// ----- Truncation -----

/// A client transport that stops sending after `left` bytes and closes that direction.
struct Cut {
    inner: DuplexStream,
    left: usize,
    sent: usize,
}

impl AsyncRead for Cut {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Cut {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let allowed = buf.len().min(self.left);
        if allowed > 0 {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[..allowed]))?;
            self.left -= n;
            self.sent += n;
            if self.left > 0 {
                return Poll::Ready(Ok(n));
            }
        }
        // The rest is lost.
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy, Debug)]
enum Script {
    Tls12,
    Tls13,
    Renegotiation,
}

/// Runs `script` with the client's output cut after `limit` bytes. Returns what the server
/// saw, the bytes sent and the number sent when the handshake was complete.
async fn truncated(server: &Server, script: Script, limit: usize) -> (Served, usize, usize) {
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let task = server.start(theirs);
    let mut peer = Peer::new(Cut {
        inner: ours,
        left: limit,
        sent: 0,
    });
    let mut handshake = usize::MAX;
    let env = TestEnv::new(T0, 99);
    let key = Ephemeral::generate(29, &env).expect("x25519");
    let _: Result<(), End> = within("script", async {
        match script {
            Script::Tls12 | Script::Renegotiation => {
                let first = peer.handshake12(&Hello::tls12(&[SUITE]), None).await;
                handshake = peer.io.sent;
                let first = first?;
                peer.echo(b"ping").await?;
                if matches!(script, Script::Renegotiation) {
                    peer.handshake12(&second_hello(&first), None).await?;
                    peer.echo(b"pong").await?;
                }
            }
            Script::Tls13 => {
                let offer = Offer13 {
                    hello: Hello::tls13(&[SUITE13], &[(29, &key.public)]),
                    retry: None,
                    key: &key,
                    psk: None,
                    early_records: Vec::new(),
                };
                let done = peer.handshake13(&offer).await;
                handshake = peer.io.sent;
                done?;
                peer.echo(b"ping").await?;
            }
        }
        Ok(())
    })
    .await;
    let sent = peer.io.sent;
    (finish(peer, task).await, sent, handshake)
}

#[tokio::test]
async fn records_truncated_at_every_length_are_never_delivered() {
    let server = Server::new(renegotiating(RenegotiationPolicy::Secure));
    for script in [Script::Tls12, Script::Tls13, Script::Renegotiation] {
        let (whole, total, handshake) = truncated(&server, script, usize::MAX).await;
        whole.info();
        let expected: &[u8] = match script {
            Script::Renegotiation => b"pingpong",
            _ => b"ping",
        };
        assert_eq!(whole.received, expected, "{script:?}");
        // The renegotiation script repeats the TLS 1.2 handshake up to the first echo.
        let from = match script {
            Script::Renegotiation => handshake,
            _ => 0,
        };
        for limit in from..total {
            let (served, _, _) = truncated(&server, script, limit).await;
            assert_eq!(
                served.handshake.is_ok(),
                limit >= handshake,
                "{script:?} cut at {limit} of {total}"
            );
            assert!(
                expected.starts_with(&served.received) && served.received.len() < expected.len(),
                "{script:?} cut at {limit}: {:?}",
                served.received
            );
            assert!(
                served.received.is_empty() || served.received == b"ping",
                "{script:?} cut at {limit}: partial record delivered"
            );
        }
    }
}

// ----- Malformed key exchange -----

fn only_group(group: u16) -> TlsPersona {
    let mut p = interop();
    p.groups = vec![NamedGroup(group)];
    p
}

/// Sends `hello` and returns how the server answers.
async fn answer_to(server: &Server, hello: &Hello) -> (End, Served) {
    let (mut peer, task) = server.connect();
    peer.raw(&hello.record()).await.expect("send");
    let end = end_of(&mut peer).await;
    (end, finish(peer, task).await)
}

fn prime(group: u16) -> Vec<u8> {
    DhParams::named(group).expect("named group").p
}

/// Public values that are never acceptable for the finite field with modulus `p`.
fn bad_field_elements(p: &[u8]) -> Vec<Vec<u8>> {
    let len = p.len();
    let mut one = vec![0; len];
    one[len - 1] = 1;
    let mut minus_one = p.to_vec();
    minus_one[len - 1] -= 1;
    vec![
        Vec::new(),
        vec![0; len],
        one,
        minus_one,
        p.to_vec(),
        vec![0xff; len],
    ]
}

#[tokio::test]
async fn malformed_tls13_key_shares_are_refused() {
    // key_exchange<1..2^16-1>: an empty share does not even parse.
    let server = Server::new(only_group(29));
    let empty = Hello::tls13(&[SUITE13], &[(29, &[])]).set(supported_groups(&[29]));
    assert_eq!(answer_to(&server, &empty).await.0, fatal(DECODE_ERROR));
    // Group and the length of a well-formed client share.
    let groups: [(u16, usize); 11] = [
        (29, 32),
        (23, 65),
        (24, 97),
        (256, 256),
        (257, 384),
        (258, 512),
        (259, 768),
        (260, 1024),
        (0x11ec, 1216),
        (0x11eb, 1249),
        (0x11ed, 1665),
    ];
    for (group, len) in groups {
        let server = Server::new(only_group(group));
        // Wrong lengths, and bytes that encode no valid public value.
        let mut shares = vec![vec![4; 1], vec![4; len - 1], vec![4; len + 1], vec![0; len]];
        match group {
            // A point of small order gives an all-zero shared secret.
            29 => {
                let mut low_order = vec![0; 32];
                low_order[0] = 1;
                shares.push(low_order);
            }
            // Compressed points, and coordinates off the curve.
            23 | 24 => {
                shares.push([&[2], vec![1; len / 2].as_slice()].concat());
                shares.push([&[4], vec![1; len - 1].as_slice()].concat());
            }
            256..=260 => shares.extend(
                bad_field_elements(&prime(group))
                    .into_iter()
                    .filter(|y| !y.is_empty()),
            ),
            // ML-KEM coefficients of 0xfff are out of range (FIPS 203 §7.2).
            _ => shares.push(vec![0xff; len]),
        }
        for share in shares {
            let hello =
                Hello::tls13(&[SUITE13], &[(group, &share)]).set(supported_groups(&[group]));
            let (end, served) = answer_to(&server, &hello).await;
            assert_eq!(
                end,
                fatal(ILLEGAL_PARAMETER),
                "group {group:#x}, share of {} bytes starting {:?}",
                share.len(),
                share.first()
            );
            assert!(matches!(
                served.handshake.err().map(|e| e.kind),
                Some(TlsErrorKind::BadKeyExchange)
            ));
        }
    }
}

/// Sends `hello`, reads the server's flight, answers with `body` as ClientKeyExchange.
pub(crate) async fn bad_key_exchange(server: &Server, hello: &Hello, body: &[u8]) -> End {
    let (mut peer, task) = server.connect();
    peer.raw(&hello.record()).await.expect("send");
    within("flight", async {
        loop {
            match peer.next().await.expect("server flight") {
                Item::Handshake(t, _) if t == hs::SERVER_HELLO_DONE => break,
                _ => {}
            }
        }
    })
    .await;
    let cke = handshake_message(hs::CLIENT_KEY_EXCHANGE, body).expect("fits");
    peer.send(content::HANDSHAKE, &cke).await.expect("send");
    let end = end_of(&mut peer).await;
    assert!(finish(peer, task).await.handshake.is_err());
    end
}

fn dhe(params: DhParamsRule, negotiate_ffdhe: bool, on_none: NoCommonFfdhe) -> TlsPersona {
    let mut p = interop();
    p.groups.extend([NamedGroup(256), NamedGroup(257)]);
    p.cipher_suites.push(CipherSuite(DHE_SUITE));
    p.dhe = Some(DheRules {
        params,
        negotiate_ffdhe,
        on_no_common_ffdhe: on_none,
        pad_public_value: true,
        exponent_bits: 0,
        anonymous: Vec::new(),
    });
    p
}

fn named(group: u16) -> DhParamsRule {
    DhParamsRule::Named {
        group: NamedGroup(group),
    }
}

#[tokio::test]
async fn malformed_tls12_key_exchanges_are_refused() {
    let server = Server::new(dhe(named(256), false, NoCommonFfdhe::SkipDhe));
    for (group, len) in [(29u16, 32usize), (23, 65)] {
        let hello = Hello::tls12(&[SUITE]).set(supported_groups(&[group]));
        let mut bodies = vec![
            Vec::new(),
            vec8(&[]),
            vec8(&vec![4; len - 1]),
            vec8(&vec![4; len + 1]),
            vec8(&vec![0; len]),
            // A length that claims more than follows, and bytes after the value.
            vec![len as u8, 4, 4],
            [vec8(&vec![9; len]), vec![0]].concat(),
        ];
        if group == 23 {
            bodies.push(vec8(&[&[2], vec![1; 32].as_slice()].concat()));
            bodies.push(vec8(&[&[4], vec![1; 64].as_slice()].concat()));
        }
        for body in bodies {
            let end = bad_key_exchange(&server, &hello, &body).await;
            assert!(
                matches!(end, End::Alert(2, 47 | 50)),
                "group {group}: {end:?} for {} bytes",
                body.len()
            );
        }
    }
    let hello = Hello::tls12(&[DHE_SUITE]);
    let p = prime(256);
    let mut bodies: Vec<Vec<u8>> = bad_field_elements(&p).iter().map(|y| vec16(y)).collect();
    bodies.push(Vec::new());
    bodies.push(vec16(&[vec![1], vec![0; p.len()]].concat()));
    bodies.push(vec![1, 0, 2]);
    for body in bodies {
        let end = bad_key_exchange(&server, &hello, &body).await;
        assert!(
            matches!(end, End::Alert(2, 47 | 50)),
            "DHE: {end:?} for {} bytes",
            body.len()
        );
    }
}

#[tokio::test]
async fn rfc7919_groups_are_negotiated_in_tls12() {
    let offer = |groups: &[u16]| Hello::tls12(&[DHE_SUITE]).set(supported_groups(groups));
    let size = |done: &Done12| done.dh_prime.as_ref().map(Vec::len);
    let explicit = named(258);

    let server = Server::new(dhe(explicit.clone(), true, NoCommonFfdhe::SkipDhe));
    // The first common group by the persona's preference (client order here).
    let (done, served) = exchange(&server, offer(&[29, 257, 256]), None).await;
    assert_eq!(done.dh_prime, Some(prime(257)));
    assert_eq!(served.info().group, Some(NamedGroup(257)));
    // No finite-field group listed: the persona's parameters.
    let (done, _) = exchange(&server, offer(&[29]), None).await;
    assert_eq!(size(&done), Some(512));
    // Only groups we lack (RFC 7919 §4): no DHE suite is chosen.
    let (end, _) = answer_to(&server, &offer(&[0x01f0])).await;
    assert_eq!(end, fatal(HANDSHAKE_FAILURE));

    let server = Server::new(dhe(explicit.clone(), true, NoCommonFfdhe::UseParams));
    let (done, served) = exchange(&server, offer(&[0x01f0]), None).await;
    assert_eq!(size(&done), Some(512));
    assert_eq!(served.info().version, ProtocolVersion(0x0303));

    // Negotiation off: the list is ignored.
    let server = Server::new(dhe(explicit, false, NoCommonFfdhe::SkipDhe));
    let (done, _) = exchange(&server, offer(&[256]), None).await;
    assert_eq!(size(&done), Some(512));
}

// ----- Record boundaries at key changes -----

/// How a TLS 1.3 handshake with `faults`, which the server must refuse, ends at both ends.
/// `retry` forces a HelloRetryRequest by sending no key share at first.
async fn faulty(server: &Server, retry: bool, faults: Faults13) -> (End, Served) {
    let client = Client13::new();
    let (mut peer, task) = server.connect();
    let first = if retry {
        Hello::tls13(&[SUITE13], &[])
    } else {
        client.hello()
    };
    let offer = Offer13 {
        retry: retry.then(|| client.hello()),
        ..client.offer(first, None)
    };
    peer.faults = faults;
    // Only reading from here: the server may be gone.
    let end = match within("handshake", peer.handshake13(&offer)).await {
        Ok(_) => end_of(&mut peer).await,
        Err(end) => end,
    };
    (end, finish(peer, task).await)
}

/// A stray byte, and a whole message.
const TRAILERS: [&[u8]; 2] = [&[0], &[hs::FINISHED, 0, 0, 0]];

#[tokio::test]
async fn nothing_may_follow_a_client_hello_in_its_record() {
    let server = Server::new(interop());
    let client = Client13::new();
    // With a key share, without one (which would be answered by a HelloRetryRequest), and with
    // another fault, which OpenSSL 3.0.13 also reports only after this one.
    let incomplete = client.hello().without(ext::SIGNATURE_ALGORITHMS);
    for hello in [client.hello(), Hello::tls13(&[SUITE13], &[]), incomplete] {
        for trailer in TRAILERS {
            let (mut peer, task) = server.connect();
            let flight = [hello.encode().as_slice(), trailer].concat();
            peer.raw(&record(content::HANDSHAKE, 0x0301, &flight))
                .await
                .expect("send");
            // The alert is all the server sends: no ServerHello, no HelloRetryRequest.
            let first = within("alert", peer.next()).await;
            assert_eq!(first.err(), Some(fatal(UNEXPECTED_MESSAGE)), "{trailer:?}");
            assert!(finish(peer, task).await.handshake.is_err());
        }
    }
}

#[tokio::test]
async fn nothing_may_follow_the_second_hello_or_the_finished_in_its_record() {
    let server = Server::new(interop());
    let refused = |end: End, served: Served, what: &str| {
        assert_eq!(end, fatal(UNEXPECTED_MESSAGE), "{what}");
        assert_eq!(alert_sent(&served), Some((2, UNEXPECTED_MESSAGE)), "{what}");
        served
    };
    for trailer in TRAILERS {
        let faults = Faults13 {
            after_hello2: trailer.to_vec(),
            ..Faults13::default()
        };
        let (end, served) = faulty(&server, true, faults).await;
        refused(end, served, "second hello");
        let faults = Faults13 {
            after_finished: trailer.to_vec(),
            ..Faults13::default()
        };
        let (end, served) = faulty(&server, false, faults).await;
        let served = refused(end, served, "Finished");
        assert!(served.received.is_empty());
    }
}

/// Alerts about the client's flight are read with the application keys: the server's side of
/// the handshake is complete when it sends its Finished (RFC 8446 §7.3).
#[tokio::test]
async fn a_bad_finished_is_answered_under_the_application_keys() {
    let server = Server::new(interop());
    let faults = Faults13 {
        bad_finished: true,
        ..Faults13::default()
    };
    let (end, served) = faulty(&server, false, faults).await;
    assert_eq!(end, fatal(51));
    assert_eq!(alert_sent(&served), Some((2, 51)));
}

#[tokio::test]
async fn no_other_record_may_interrupt_a_fragmented_finished() {
    let server = Server::new(interop());
    // Split alone is fine.
    let client = Client13::new();
    let (mut peer, task) = server.connect();
    peer.faults.split_finished = Some((content::HANDSHAKE, Vec::new()));
    let offer = client.offer(client.hello(), None);
    within("handshake", peer.handshake13(&offer))
        .await
        .expect("handshake");
    within("echo", peer.echo(b"ping")).await.expect("echo");
    finish(peer, task).await.info();
    // A heartbeat record, which is otherwise ignored during a handshake, and an alert.
    for between in [
        (content::HEARTBEAT, heartbeat(3)),
        (content::ALERT, vec![1, 90]),
    ] {
        let faults = Faults13 {
            split_finished: Some(between),
            ..Faults13::default()
        };
        let (end, served) = faulty(&server, false, faults).await;
        assert_eq!(end, fatal(UNEXPECTED_MESSAGE));
        assert_eq!(alert_sent(&served), Some((2, UNEXPECTED_MESSAGE)));
    }
}

#[tokio::test]
async fn no_other_record_may_interrupt_a_fragmented_key_update() {
    let server = Server::new(interop());
    let update = [hs::KEY_UPDATE, 0, 0, 1, 0];
    for between in [
        (content::APPLICATION_DATA, b"ping".to_vec()),
        (content::APPLICATION_DATA, Vec::new()),
        (content::ALERT, vec![1, 90]),
        (content::HEARTBEAT, heartbeat(3)),
    ] {
        let (mut peer, task) = server.connect();
        tls13_connect(&mut peer).await;
        let mut records = peer.seal(content::HANDSHAKE, &update[..2]);
        records.extend(peer.seal(between.0, &between.1));
        peer.raw(&records).await.expect("send");
        assert_eq!(
            end_of(&mut peer).await,
            fatal(UNEXPECTED_MESSAGE),
            "{}",
            between.0
        );
        assert!(finish(peer, task).await.received.is_empty());
    }
    // In two records back to back it is taken: the old keys are then dead.
    let (mut peer, task) = server.connect();
    tls13_connect(&mut peer).await;
    let mut records = peer.seal(content::HANDSHAKE, &update[..2]);
    records.extend(peer.seal(content::HANDSHAKE, &update[2..]));
    records.extend(peer.seal(content::APPLICATION_DATA, b"ping"));
    peer.raw(&records).await.expect("send");
    assert_eq!(end_of(&mut peer).await, fatal(BAD_RECORD_MAC));
    finish(peer, task).await;
}

/// The budget for skipped early data ends with the second ClientHello.
#[tokio::test]
async fn early_data_is_not_skipped_after_the_second_hello() {
    let server = Server::new(interop());
    let client = Client13::new();
    let (mut peer, task) = server.connect();
    let hello = Hello::tls13(&[SUITE13], &[]).set((ext::EARLY_DATA, Vec::new()));
    let offer = Offer13 {
        retry: Some(client.hello()),
        ..client.offer(hello, None)
    };
    peer.faults.records_after_hello2 = vec![early_record(50)];
    let _ = within("handshake", peer.handshake13(&offer)).await;
    let served = finish(peer, task).await;
    assert_eq!(alert_sent(&served), Some((2, BAD_RECORD_MAC)));
}

// ----- Alerts reach the peer -----

/// A server connection on a transport that keeps what is written until it is flushed. It
/// reads until the first error or end, then holds the stream open until `release`.
async fn buffered_server(
    persona: Arc<TlsPersona>,
    io: DuplexStream,
    release: tokio::sync::oneshot::Receiver<()>,
) -> Option<std::io::ErrorKind> {
    let env = TestEnv::new(T0, 7);
    let io = tokio::io::BufStream::with_capacity(64 * 1024, 64 * 1024, io);
    let options = AcceptOptions::new();
    let (mut stream, _) = accept_with(io, &persona, &identity(), &env, &options)
        .await
        .expect("handshake");
    let mut buf = [0u8; 64];
    let end = loop {
        match stream.read(&mut buf).await {
            Ok(0) => break None,
            Ok(_) => {}
            Err(e) => break Some(e.kind()),
        }
    };
    let _ = release.await;
    end
}

#[tokio::test]
async fn a_final_alert_is_flushed_without_waiting_for_the_caller() {
    for (fault, expected) in [
        // A record that does not decrypt, and a close_notify to be answered.
        (true, End::Alert(2, BAD_RECORD_MAC)),
        (false, End::Alert(1, 0)),
    ] {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (release, held) = tokio::sync::oneshot::channel();
        let persona = Arc::new(interop());
        let server = tokio::spawn(buffered_server(persona, theirs, held));
        let mut peer = Peer::new(ours);
        tls13_connect(&mut peer).await;
        if fault {
            peer.raw(&record(content::APPLICATION_DATA, 0x0303, &[0; 40]))
                .await
                .expect("send");
        } else {
            peer.send(content::ALERT, &[1, 0]).await.expect("send");
        }
        assert_eq!(end_of(&mut peer).await, expected);
        release.send(()).expect("server waiting");
        let ended = within("server", server).await.expect("server task");
        assert_eq!(ended.is_some(), fault);
    }
}

// ----- Names on resumption -----

#[tokio::test]
async fn a_persona_may_resume_tls12_sessions_under_another_name() {
    for (tickets, ids) in [(true, false), (false, true)] {
        let mut persona = resumable(tickets, ids);
        persona.sessions.tls12_resume_under_other_name = true;
        let server = Server::new(persona);
        let hello = || Hello::tls12(&[SUITE]);
        let nameless = || hello().without(ext::SERVER_NAME);
        // Made with a name and made without one.
        for made in [hello(), nameless()] {
            let (first, _) = exchange(&server, made, None).await;
            let session = first.session;
            for offered in [hello(), hello().set(sni("other.example")), nameless()] {
                let offered = match &session.ticket {
                    Some(t) => with_ticket(offered, t),
                    None => with_session_id(offered, &session.session_id),
                };
                let (done, _) = exchange(&server, offered, Some(&session)).await;
                assert!(done.resumed, "tickets={tickets}");
            }
        }
    }
}

#[tokio::test]
async fn a_persona_may_resume_tickets_under_another_name() {
    let mut persona = psk_persona();
    persona.sessions.tls13_resume_under_other_name = true;
    let server = Server::new(persona);
    let client = Client13::new();
    let named = client.hello();
    let other = client.hello().set(sni("other.example"));
    let nameless = client.hello().without(ext::SERVER_NAME);
    for made in [&named, &nameless] {
        let run = run13(&server, &client.offer(made.clone(), None)).await;
        let ticket = run.tickets[0].clone();
        for offered in [&named, &other, &nameless] {
            let run = offer13(&server, &client, offered.clone(), &ticket, 0).await;
            assert!(run.resumed());
        }
    }
}

// ----- TLS 1.3 ticket chains -----

/// Seconds after the full handshake up to which a chain of resumptions, one every `step`
/// seconds, goes on resuming (at most `rounds` of them).
async fn chain(total: Option<u32>, lifetime: u32, step: u64, rounds: u32) -> u64 {
    let mut persona = psk_persona();
    persona.sessions.tls13_ticket_lifetime = lifetime;
    persona.sessions.tls13_session_lifetime = total;
    let server = Server::new(persona);
    let client = Client13::new();
    let mut ticket = first_ticket(&server, &client).await;
    for round in 0..rounds {
        server.env.advance(Duration::from_secs(step));
        let run = offer13(&server, &client, client.hello(), &ticket, 0).await;
        if !run.resumed() {
            return u64::from(round) * step;
        }
        ticket = run.tickets[0].clone();
    }
    u64::from(rounds) * step
}

#[tokio::test]
async fn a_chain_of_tickets_ends_as_the_persona_says() {
    // Unset: with the ticket lifetime, counted from the full handshake.
    assert_eq!(chain(None, 100, 50, 6).await, 100);
    // No total: every ticket lives its own lifetime, as OpenSSL does.
    assert_eq!(chain(Some(0), 100, 50, 6).await, 300);
    assert_eq!(chain(Some(200), 100, 50, 6).await, 200);
    // A total does not lengthen a ticket's own lifetime.
    assert_eq!(chain(Some(1000), 100, 101, 3).await, 0);
    // Nor does a chain pass the seven days of RFC 8446 §4.6.1 on its own.
    assert_eq!(chain(None, 10_000_000, 300_000, 4).await, 600_000);
}

// ----- The session cache -----

/// Another connection takes a single-use ticket between its verification and its use.
#[tokio::test]
async fn a_single_use_ticket_goes_to_one_connection() {
    let mut persona = psk_persona();
    persona.sessions.tls13_ticket_use = TicketUse::SingleUse;
    let server = Server::new(persona);
    let client = Client13::new();
    let ticket = first_ticket(&server, &client).await;
    let cache = server.cache.clone();
    // The server task runs on this thread.
    crate::psk::hooks::at_next_claim(move || cache.clear());
    let run = offer13(&server, &client, client.hello(), &ticket, 0).await;
    assert!(!run.resumed());
}

#[tokio::test]
async fn a_session_with_an_oversized_name_is_not_kept() {
    let server = Server::new(resumable(true, true));
    let name = |len: usize| sni(&"a".repeat(len));
    for (len, kept) in [(255, true), (256, false)] {
        server.cache.clear();
        let hello = Hello::tls12(&[SUITE]).set(name(len));
        let (first, _) = exchange(&server, hello.clone(), None).await;
        assert_eq!(!server.cache.is_empty(), kept, "{len}");
        let ticket = first.session.ticket.clone().expect("ticket");
        assert_eq!(
            resumes(&server, hello, &ticket, &first.session).await,
            kept,
            "{len}"
        );
    }
    let server = Server::new(psk_persona());
    let client = Client13::new();
    let hello = client.hello().set(name(256));
    let run = run13(&server, &client.offer(hello, None)).await;
    assert!(!run.tickets.is_empty());
    assert!(server.cache.is_empty());
}

// ----- Renegotiations that never finish -----

#[derive(Default)]
struct Recorded(std::sync::Mutex<Vec<RenegotiationEvent>>);

impl crate::upgrader::TlsObserver for Recorded {
    fn handshake_completed(&self, _: &rsh_base::ConnInfo, _: &HandshakeInfo) {}
    fn handshake_failed(&self, _: &rsh_base::ConnInfo, _: &TlsError) {}
    fn renegotiation(&self, _: &rsh_base::ConnInfo, event: &RenegotiationEvent) {
        self.0.lock().expect("lock").push(event.clone());
    }
}

/// A transport that reports the peer's close as a reset.
struct Reset(DuplexStream);

impl AsyncRead for Reset {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        if buf.filled().len() == before {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Reset {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// How a renegotiation is left unfinished.
#[derive(Clone, Copy, Debug)]
enum Leave {
    Eof,
    Reset,
    CloseNotify,
    FatalAlert,
    /// The server shuts the stream down, or merely drops it.
    Shutdown,
    Drop,
}

/// Starts a renegotiation, sends `keep` bytes of its hello (all: `usize::MAX`) and leaves it.
/// Returns what the observer was told, what the stream itself held when the server was done
/// with it, and the bytes of the hello that went out.
async fn abandoned(leave: Leave, keep: usize) -> (Vec<RenegotiationEvent>, usize, Vec<u8>) {
    let persona = Arc::new(renegotiating(RenegotiationPolicy::Secure));
    let recorded = Arc::new(Recorded::default());
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let options =
        AcceptOptions::new().with_observer(recorded.clone(), rsh_base::ConnInfo::for_test());
    let server = tokio::spawn(async move {
        let env = TestEnv::new(T0, 7);
        let io: rsh_base::BoxedIo = match leave {
            Leave::Reset => Box::new(Reset(theirs)),
            _ => Box::new(theirs),
        };
        let (mut stream, _) = accept_with(io, &persona, &identity(), &env, &options)
            .await
            .expect("handshake");
        let mut buf = [0u8; 64];
        let reading = async { while let Ok(1..) = stream.read(&mut buf).await {} };
        tokio::select! {
            () = reading => {}
            Ok(()) = stopped => {}
        }
        if matches!(leave, Leave::Shutdown) {
            stream.shutdown().await.expect("shutdown");
        }
        // The stream is dropped by the caller, after it has looked at what was reported.
        (stream.renegotiations().len(), stream)
    });
    let mut peer = Peer::new(ours);
    let first = within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
        .await
        .expect("handshake");
    let mut hello = second_hello(&first).encode();
    hello.truncate(keep);
    peer.send(content::HANDSHAKE, &hello).await.expect("send");
    if keep == usize::MAX {
        // The server's flight shows that it has taken the hello.
        within("flight", async {
            loop {
                match peer.next().await.expect("server flight") {
                    Item::Handshake(t, _) if t == hs::SERVER_HELLO_DONE => break,
                    _ => {}
                }
            }
        })
        .await;
        // The start of a further hello does not make a second attempt.
        let start = &hello[..20];
        peer.send(content::HANDSHAKE, start).await.expect("send");
    }
    match leave {
        Leave::Eof | Leave::Reset => drop(peer),
        Leave::CloseNotify => peer.send(content::ALERT, &[1, 0]).await.expect("send"),
        Leave::FatalAlert => peer.send(content::ALERT, &[2, 80]).await.expect("send"),
        Leave::Shutdown | Leave::Drop => stop.send(()).expect("server waiting"),
    }
    let (held, stream) = within("server", server).await.expect("server task");
    // Every way of leaving but a drop has already been reported.
    let early = recorded.0.lock().expect("lock").len();
    assert_eq!(early, held, "{leave:?}");
    drop(stream);
    let events = recorded.0.lock().expect("lock").clone();
    (events, held, hello)
}

#[tokio::test]
async fn an_unfinished_renegotiation_is_still_reported() {
    for (leave, why) in [
        (Leave::Eof, "connection closed"),
        (Leave::Reset, "transport error"),
        (Leave::CloseNotify, "close_notify"),
        (Leave::FatalAlert, "alert"),
        (Leave::Shutdown, "closed by the server"),
        (Leave::Drop, "dropped"),
    ] {
        let (events, held, hello) = abandoned(leave, usize::MAX).await;
        assert_eq!(events.len(), 1, "{leave:?}: {events:?}");
        assert_eq!(events[0].client_hello_raw, hello, "{leave:?}");
        assert!(events[0].client_hello.is_some(), "{leave:?}");
        assert!(
            matches!(
                &events[0].outcome,
                RenegotiationOutcome::Failed { reason } if reason.contains(why)
            ),
            "{leave:?}: {:?}",
            events[0].outcome
        );
        // All but a drop are also on the stream for its owner to read.
        assert_eq!(
            held,
            usize::from(!matches!(leave, Leave::Drop)),
            "{leave:?}"
        );
    }
    // Even half a hello is kept as it came.
    for leave in [Leave::Eof, Leave::FatalAlert] {
        let (events, held, half) = abandoned(leave, 20).await;
        assert_eq!((events.len(), held), (1, 1), "{leave:?}: {events:?}");
        assert_eq!(events[0].client_hello_raw, half, "{leave:?}");
        assert!(events[0].client_hello.is_none(), "{leave:?}");
    }
}

/// Sends `count` hellos that are refused with a warning on one connection. Returns the hello,
/// what the observer was told, and what the stream held: events, ClientHello bytes, all heap
/// bytes, and whether each event still has its parsed hello.
async fn refused_many(
    count: usize,
    extension: Option<(u16, Vec<u8>)>,
) -> (Vec<u8>, Vec<RenegotiationEvent>, usize, usize, Vec<bool>) {
    // The refusal is a warning (the default): the connection stays open for the next one.
    let persona = Arc::new(renegotiating(RenegotiationPolicy::Refuse));
    let recorded = Arc::new(Recorded::default());
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let options =
        AcceptOptions::new().with_observer(recorded.clone(), rsh_base::ConnInfo::for_test());
    let server = tokio::spawn(async move {
        let env = TestEnv::new(T0, 7);
        let (mut stream, _) = accept_with(theirs, &persona, &identity(), &env, &options)
            .await
            .expect("handshake");
        let mut buf = [0u8; 64];
        while let Ok(1..) = stream.read(&mut buf).await {}
        let events = stream.renegotiations();
        let raw: usize = events.iter().map(|e| e.client_hello_raw.len()).sum();
        let heap: usize = events
            .iter()
            .map(|e| {
                let parsed = e.client_hello.as_deref();
                e.client_hello_raw.capacity() + parsed.map_or(0, crate::cost_tests::held)
            })
            .sum();
        let parsed = events.iter().map(|e| e.client_hello.is_some()).collect();
        (raw, heap, parsed)
    });
    let mut peer = Peer::new(ours);
    let first = within("handshake", peer.handshake12(&Hello::tls12(&[SUITE]), None))
        .await
        .expect("handshake");
    let mut hello = second_hello(&first);
    if let Some(extension) = extension {
        hello = hello.set(extension);
    }
    let hello = hello.encode();
    for _ in 0..count {
        for part in hello.chunks(16_000) {
            peer.send(content::HANDSHAKE, part).await.expect("send");
        }
        let answer = within("refusal", peer.next()).await;
        assert_eq!(answer.err(), Some(End::Alert(1, 100)));
    }
    drop(peer);
    let (raw, heap, parsed) = within("server", server).await.expect("server task");
    let events = recorded.0.lock().expect("lock").clone();
    (hello, events, raw, heap, parsed)
}

#[tokio::test]
async fn refused_renegotiations_keep_a_bounded_number_of_bytes() {
    // 31,000 one-byte ALPN names: about as large as a hello gets.
    let names = vec16(&[1, b'a'].repeat(31_000));
    let (hello, told, raw, heap, parsed) = refused_many(32, Some((ext::ALPN, names))).await;
    assert!(hello.len() > 62_000);
    assert_eq!(parsed.len(), 32);
    assert!(raw <= MAX_EVENT_BYTES, "{raw}");
    // Stated in bytes, not by the constant: two megabytes came, and next to none is kept.
    assert!(heap <= 64 * 1024, "{heap}");
    // The observer is told all of every one.
    assert_eq!(told.len(), 32);
    assert!(told.iter().all(|e| e.client_hello_raw == hello));
    assert!(told.iter().all(|e| e.client_hello.is_some()));

    // Hellos of the usual size are kept whole.
    let (hello, _, raw, _, parsed) = refused_many(40, None).await;
    assert_eq!(raw, 32 * hello.len());
    assert_eq!(parsed, [true; 32]);
}

/// A persona without TLS 1.3 takes its version from the legacy field, in the first handshake
/// and in a renegotiation alike.
#[tokio::test]
async fn a_renegotiation_applies_the_version_rule_of_the_first_handshake() {
    let mut persona = renegotiating(RenegotiationPolicy::Secure);
    persona.versions = vec![ProtocolVersion(0x0302), ProtocolVersion(0x0301)];
    let server = Server::new(persona);
    let listing = |h: Hello| h.set((ext::SUPPORTED_VERSIONS, vec8(&u16s(&[0x0304, 0x0303]))));
    let initial = listing(Hello::tls12(&[CBC_SUITE]));
    let (first, second, served) = renegotiate(&server, initial, |first| {
        let mut hello = listing(second_hello(first));
        hello.suites = vec![CBC_SUITE];
        hello
    })
    .await;
    assert_eq!(first.server_hello.version, 0x0302);
    assert_eq!(second.expect("renegotiation").server_hello.version, 0x0302);
    assert_eq!(served.received, b"onetwo");
}

#[test]
fn several_tickets_need_a_nonce() {
    let mut persona = psk_persona();
    persona.sessions.tls13_ticket_nonce_len = 0;
    let problems = |p: &TlsPersona| p.validate().err().map(|e| e.problems.join("; "));
    for (full, resumed) in [(2, None), (1, Some(2)), (0, Some(2))] {
        persona.sessions.tls13_ticket_count = full;
        persona.sessions.tls13_ticket_count_on_resumption = resumed;
        assert!(
            problems(&persona).is_some_and(|p| p.contains("nonce_len")),
            "{full} {resumed:?}"
        );
    }
    persona.sessions.tls13_ticket_count = 1;
    persona.sessions.tls13_ticket_count_on_resumption = None;
    assert_eq!(problems(&persona), None);
    // Nothing is made of the tickets without resumption.
    let mut off = interop();
    off.sessions.tls13_ticket_nonce_len = 0;
    off.sessions.tls13_ticket_count = 2;
    assert_eq!(problems(&off), None);
}
