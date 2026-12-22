//! The durable queue for run-time destinations and the HTTPS client that never reaches an
//! internal address: retries, dead letters, claims, the breaker, pinning against a name that
//! changes its answer, and no redirect.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_publish::Timestamp;
use rsh_publish::delivery::outbox::{
    Attempt, Outbox, OutboxEntry, OutboxPolicy, OutboxStore, Transport,
};
use rsh_publish::delivery::{BreakerPolicy, DeadLetterReason, RetryPolicy};
use rsh_publish::egress::{EgressPolicy, GuardedHttps, Resolver};
use rsh_publish::net::Cidr;
use rsh_publish::sink::http::{HttpConfig, TlsTrust};
use rsh_publish::sink::{DeliveryError, ResponseClass};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

const T0: u64 = 1_765_000_000;

// ---------------------------------------------------------------------------------------------
// the queue

#[derive(Default)]
struct MemoryOutbox(Mutex<BTreeMap<String, (OutboxEntry, u64)>>);

impl MemoryOutbox {
    fn all(&self) -> Vec<OutboxEntry> {
        self.0.lock().values().map(|(e, _)| e.clone()).collect()
    }
    fn one(&self, id: &str) -> Option<OutboxEntry> {
        self.0.lock().get(id).map(|(e, _)| e.clone())
    }
}

impl OutboxStore for MemoryOutbox {
    fn insert<'a>(&'a self, entry: &'a OutboxEntry) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut m = self.0.lock();
            if m.contains_key(&entry.id) {
                return Ok(false);
            }
            m.insert(entry.id.clone(), (entry.clone(), 1));
            Ok(true)
        })
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<(OutboxEntry, u64)>, String>> {
        Box::pin(async move { Ok(self.0.lock().get(id).cloned()) })
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<(OutboxEntry, u64)>, String>> {
        Box::pin(async move { Ok(self.0.lock().values().cloned().collect()) })
    }
    fn update<'a>(
        &'a self,
        entry: &'a OutboxEntry,
        revision: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move {
            let mut m = self.0.lock();
            match m.get_mut(&entry.id) {
                Some(slot) if slot.1 == revision => {
                    *slot = (entry.clone(), revision + 1);
                    Ok(Some(revision + 1))
                }
                _ => Ok(None),
            }
        })
    }
    fn remove<'a>(&'a self, id: &'a str, revision: u64) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut m = self.0.lock();
            match m.get(id) {
                Some(slot) if slot.1 == revision => {
                    m.remove(id);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }
}

/// Answers from a script (then accepts), and records what it was asked to send.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<Attempt>>,
    sent: Mutex<Vec<(String, u32)>>,
    /// A destination that never answers.
    hangs: Option<&'static str>,
}

impl Transport for Scripted {
    fn send<'a>(&'a self, entry: &'a OutboxEntry) -> BoxFuture<'a, Attempt> {
        Box::pin(async move {
            self.sent.lock().push((entry.id.clone(), entry.attempts));
            if self.hangs == Some(entry.destination.as_str()) {
                std::future::pending::<()>().await;
            }
            let next = self.answers.lock().pop_front();
            next.unwrap_or(Attempt::Sent { status: 200 })
        })
    }
}

fn busy_server() -> Attempt {
    Attempt::Failed(DeliveryError::transient(
        ResponseClass::ServerError,
        "server answered 503",
    ))
}

fn policy(max_attempts: u32) -> OutboxPolicy {
    OutboxPolicy {
        retry: RetryPolicy {
            max_attempts,
            initial_delay_ms: 10_000,
            jitter_percent: 0,
            ..RetryPolicy::default()
        },
        breaker: BreakerPolicy {
            failure_threshold: 0,
            open_for_ms: 0,
        },
        ..OutboxPolicy::default()
    }
}

struct Rig {
    env: Arc<TestEnv>,
    store: Arc<MemoryOutbox>,
    transport: Arc<Scripted>,
    outbox: Arc<Outbox>,
}

fn rig(p: OutboxPolicy, answers: Vec<Attempt>) -> Rig {
    let env = Arc::new(TestEnv::new(T0, 1));
    let store = Arc::new(MemoryOutbox::default());
    let transport = Arc::new(Scripted {
        answers: Mutex::new(answers.into()),
        ..Scripted::default()
    });
    let outbox = Outbox::new(store.clone(), transport.clone(), env.clone(), p);
    Rig {
        env,
        store,
        transport,
        outbox,
    }
}

fn entry(env: &TestEnv, id: &str, destination: &str) -> OutboxEntry {
    OutboxEntry::new(
        id.to_owned(),
        destination.to_owned(),
        "alert.raised".to_owned(),
        "{}".to_owned(),
        Timestamp::now(env),
    )
}

#[tokio::test]
async fn a_transient_failure_is_retried_after_its_delay_with_the_same_identifier() {
    let r = rig(policy(5), vec![busy_server()]);
    assert!(r.outbox.enqueue(entry(&r.env, "a", "d")).await.unwrap());
    // Queued once however often it is asked.
    assert!(!r.outbox.enqueue(entry(&r.env, "a", "d")).await.unwrap());
    let report = r.outbox.run_once().await.unwrap();
    assert_eq!((report.sent, report.retried), (0, 1));
    let e = r.store.one("a").unwrap();
    assert_eq!(e.attempts, 1);
    assert_eq!(e.claimed_until, None);
    assert_eq!(e.dead, None);
    assert_eq!(e.last_error.as_deref(), Some("server answered 503"));
    // Not before the backoff has passed.
    r.env.advance(Duration::from_secs(9));
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 0);
    r.env.advance(Duration::from_secs(2));
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 1);
    assert!(r.store.all().is_empty());
    assert_eq!(
        *r.transport.sent.lock(),
        [("a".to_owned(), 1), ("a".to_owned(), 2)]
    );
}

#[tokio::test]
async fn retry_after_is_honoured_and_capped() {
    let mut p = policy(5);
    p.retry.max_retry_after_ms = 60_000;
    let after = |secs| {
        Attempt::Failed(DeliveryError::Transient {
            class: ResponseClass::RateLimited,
            status: Some(429),
            retry_after: Some(Duration::from_secs(secs)),
            detail: "rate limited".into(),
        })
    };
    let r = rig(p, vec![after(3_600)]);
    r.outbox.enqueue(entry(&r.env, "a", "d")).await.unwrap();
    r.outbox.run_once().await.unwrap();
    r.env.advance(Duration::from_secs(59));
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 0);
    r.env.advance(Duration::from_secs(2));
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 1);
}

#[tokio::test]
async fn refused_and_exhausted_deliveries_become_dead_letters_that_can_be_retried() {
    let refused = Attempt::Failed(DeliveryError::permanent(
        ResponseClass::ClientError,
        "destination answered 410",
    ));
    let r = rig(policy(2), vec![refused, busy_server(), busy_server()]);
    r.outbox.enqueue(entry(&r.env, "a", "d")).await.unwrap();
    assert_eq!(r.outbox.run_once().await.unwrap().dead, 1);
    assert_eq!(
        r.store.one("a").unwrap().dead,
        Some(DeadLetterReason::Permanent)
    );

    r.outbox.enqueue(entry(&r.env, "b", "d")).await.unwrap();
    assert_eq!(r.outbox.run_once().await.unwrap().retried, 1);
    r.env.advance(Duration::from_secs(60));
    assert_eq!(r.outbox.run_once().await.unwrap().dead, 1);
    assert_eq!(
        r.store.one("b").unwrap().dead,
        Some(DeadLetterReason::RetriesExhausted)
    );
    // Dead letters are not sent again by themselves.
    r.env.advance(Duration::from_secs(3_600));
    assert_eq!(r.outbox.run_once().await.unwrap(), Default::default());

    assert!(r.outbox.retry("b").await.unwrap());
    assert!(!r.outbox.retry("b").await.unwrap(), "not dead any more");
    assert!(!r.outbox.retry("nope").await.unwrap());
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 1);
    assert!(r.store.one("b").is_none());
}

#[tokio::test]
async fn the_oldest_dead_letters_go_first_when_there_are_too_many() {
    let mut p = policy(1);
    p.max_dead = 2;
    let r = rig(p, vec![busy_server(), busy_server(), busy_server()]);
    for id in ["a", "b", "c"] {
        r.outbox.enqueue(entry(&r.env, id, "d")).await.unwrap();
        r.outbox.run_once().await.unwrap();
        r.env.advance(Duration::from_secs(1));
    }
    let left: Vec<String> = r.store.all().into_iter().map(|e| e.id).collect();
    assert_eq!(left, ["b", "c"]);
}

#[tokio::test]
async fn a_claim_keeps_others_away_and_runs_out() {
    let r = rig(policy(3), vec![]);
    let mut held = entry(&r.env, "a", "d");
    held.claimed_until = Some(Timestamp::now(&*r.env).saturating_add(Duration::from_secs(60)));
    held.attempts = 1;
    r.store.insert(&held).await.unwrap();
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 0);
    // The sender that held it died: after the claim, it is sent again.
    r.env.advance(Duration::from_secs(61));
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 1);

    // One whose every attempt was started and never finished is given up, not sent for ever.
    let mut poison = entry(&r.env, "p", "d");
    poison.attempts = 3;
    r.store.insert(&poison).await.unwrap();
    assert_eq!(r.outbox.run_once().await.unwrap().dead, 1);
    assert_eq!(r.transport.sent.lock().len(), 1);
}

#[tokio::test]
async fn a_failing_destination_is_left_alone_and_does_not_hold_the_others() {
    let mut p = policy(10);
    p.retry.initial_delay_ms = 0;
    p.retry.max_delay_ms = 0;
    p.breaker = BreakerPolicy {
        failure_threshold: 2,
        open_for_ms: 30_000,
    };
    let r = rig(p, vec![busy_server(), busy_server()]);
    r.outbox.enqueue(entry(&r.env, "a", "down")).await.unwrap();
    r.outbox.run_once().await.unwrap();
    r.outbox.run_once().await.unwrap();
    assert_eq!(r.transport.sent.lock().len(), 2);
    // Open: nothing is sent there, others go out.
    r.outbox.enqueue(entry(&r.env, "b", "up")).await.unwrap();
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 1);
    assert!(r.store.one("a").is_some());
    r.env.advance(Duration::from_secs(31));
    assert_eq!(r.outbox.run_once().await.unwrap().sent, 1);
    assert!(r.store.all().is_empty());
}

#[tokio::test]
async fn a_receiver_that_never_answers_delays_only_itself() {
    let env = Arc::new(TestEnv::new(T0, 1));
    let store = Arc::new(MemoryOutbox::default());
    let transport = Arc::new(Scripted {
        hangs: Some("stuck"),
        ..Scripted::default()
    });
    let outbox = Outbox::new(store.clone(), transport.clone(), env.clone(), policy(3));
    outbox.enqueue(entry(&env, "a", "stuck")).await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(outbox.clone().run(Duration::from_millis(20), async {
        let _ = stopped.await;
    }));
    tokio::time::sleep(Duration::from_millis(60)).await;
    outbox.enqueue(entry(&env, "b", "fine")).await.unwrap();
    for _ in 0..200 {
        if store.one("b").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(store.one("b").is_none(), "held back by the stuck one");
    // The stuck one is claimed, and was tried once only.
    assert!(store.one("a").unwrap().claimed_until.is_some());
    assert_eq!(
        transport.sent.lock().iter().filter(|s| s.0 == "a").count(),
        1
    );
    stop.send(()).unwrap();
    task.await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// the guarded client

/// Headers and body of one received request.
type Seen = (Vec<(String, String)>, Vec<u8>);

#[derive(Clone, Default)]
struct Receiver {
    seen: Arc<Mutex<Vec<Seen>>>,
    redirect_to: Arc<Mutex<Option<String>>>,
}

async fn receive(State(r): State<Receiver>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    let headers = parts
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
        .collect();
    r.seen.lock().push((headers, bytes.to_vec()));
    match r.redirect_to.lock().clone() {
        Some(to) => (StatusCode::FOUND, [("location", to)]).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

struct TlsListener {
    tcp: tokio::net::TcpListener,
    tls: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((stream, addr)) = self.tcp.accept().await else {
                continue;
            };
            if let Ok(tls) = self.tls.accept(stream).await {
                return (tls, addr);
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

/// An HTTPS receiver certified for `hooks.zz`, and the certificate to trust it with.
async fn receiver() -> (Receiver, SocketAddr, String) {
    let ck = rcgen::generate_simple_self_signed(vec!["hooks.zz".to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = TlsListener {
        tcp,
        tls: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
    };
    let r = Receiver::default();
    let app = Router::new().fallback(receive).with_state(r.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (r, addr, ck.cert.pem())
}

/// Answers from a script, then the last answer again; counts how often it is asked.
struct Names(Mutex<VecDeque<Vec<SocketAddr>>>, Mutex<usize>);

impl Resolver for Names {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            *self.1.lock() += 1;
            let mut q = self.0.lock();
            let next = if q.len() > 1 {
                q.pop_front()
            } else {
                q.front().cloned()
            };
            next.ok_or_else(|| std::io::Error::other("no such name"))
        })
    }
}

fn names(answers: &[&[SocketAddr]]) -> Arc<Names> {
    Arc::new(Names(
        Mutex::new(answers.iter().map(|a| a.to_vec()).collect()),
        Mutex::new(0),
    ))
}

fn client(policy: EgressPolicy, resolver: Arc<Names>, pem: &str) -> GuardedHttps {
    let http = HttpConfig {
        tls: TlsTrust {
            builtin_roots: false,
            extra_root_pems: vec![pem.to_owned()],
        },
        connect_timeout_ms: 2_000,
        request_timeout_ms: 2_000,
        ..HttpConfig::default()
    };
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    GuardedHttps::new(policy, resolver, http, env).unwrap()
}

fn loopback_open() -> EgressPolicy {
    EgressPolicy::default().allow(Cidr::parse("127.0.0.0/8").unwrap())
}

#[tokio::test]
async fn it_delivers_over_https_to_the_address_it_checked() {
    let (seen, addr, pem) = receiver().await;
    let resolver = names(&[&[addr]]);
    let c = client(loopback_open(), resolver.clone(), &pem);
    let url = format!("https://hooks.zz:{}/in", addr.port());
    let status = c
        .post(&url, &[("RSH-Event".into(), "ping".into())], b"{}".to_vec())
        .await
        .unwrap();
    assert_eq!(status, 204);
    let got = seen.seen.lock().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, b"{}");
    assert!(
        got[0]
            .0
            .iter()
            .any(|(k, v)| k == "rsh-event" && v == "ping")
    );
    // Resolved once: the connection used that answer and asked nobody again.
    assert_eq!(*resolver.1.lock(), 1);
}

#[tokio::test]
async fn internal_addresses_plain_http_and_redirects_are_refused() {
    let (seen, addr, pem) = receiver().await;
    let url = format!("https://hooks.zz:{}/in", addr.port());

    // The name resolves to loopback: refused before anything is connected.
    let c = client(EgressPolicy::default(), names(&[&[addr]]), &pem);
    let e = c.post(&url, &[], b"{}".to_vec()).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Local);
    assert!(!e.is_retryable());
    assert!(!e.detail().contains("hooks.zz"), "{}", e.detail());
    // An address written in the URL is checked too, in any spelling.
    for url in [
        format!("https://127.0.0.1:{}/in", addr.port()),
        format!("https://2130706433:{}/in", addr.port()),
        format!("https://[::ffff:127.0.0.1]:{}/in", addr.port()),
        format!("https://[::1]:{}/in", addr.port()),
    ] {
        let e = c.post(&url, &[], b"{}".to_vec()).await.unwrap_err();
        assert_eq!(e.class(), ResponseClass::Local, "{url}");
    }
    // One internal address among public ones refuses the name.
    let public: SocketAddr = "93.184.215.14:443".parse().unwrap();
    let c = client(EgressPolicy::default(), names(&[&[public, addr]]), &pem);
    let e = c.post(&url, &[], b"{}".to_vec()).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Local);

    let c = client(loopback_open(), names(&[&[addr]]), &pem);
    for bad in [
        format!("http://hooks.zz:{}/in", addr.port()),
        format!("https://user:pw@hooks.zz:{}/in", addr.port()),
        "file:///etc/passwd".to_owned(),
    ] {
        let e = c.post(&bad, &[], b"{}".to_vec()).await.unwrap_err();
        assert_eq!(e.class(), ResponseClass::Local, "{bad}");
        assert!(!e.detail().contains("pw"), "{}", e.detail());
    }
    assert!(seen.seen.lock().is_empty());

    // A redirect is not followed, wherever it points.
    *seen.redirect_to.lock() = Some(format!("https://hooks.zz:{}/other", addr.port()));
    let e = c.post(&url, &[], b"{}".to_vec()).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Redirect);
    assert!(!e.is_retryable());
    assert_eq!(seen.seen.lock().len(), 1);
}

#[tokio::test]
async fn a_name_that_changes_its_answer_changes_nothing() {
    let (seen, addr, pem) = receiver().await;
    // Checked address first, then an internal one: the second answer is never used by the
    // same delivery, and is refused by the next.
    let other: SocketAddr = "10.0.0.1:443".parse().unwrap();
    let resolver = names(&[&[addr], &[other]]);
    let c = client(loopback_open(), resolver.clone(), &pem);
    let url = format!("https://hooks.zz:{}/in", addr.port());
    assert_eq!(c.post(&url, &[], b"1".to_vec()).await.unwrap(), 204);
    let e = c.post(&url, &[], b"2".to_vec()).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Local);
    assert_eq!(seen.seen.lock().len(), 1);
}

#[tokio::test]
async fn an_unknown_name_and_an_untrusted_certificate_are_failures() {
    let (_seen, addr, _pem) = receiver().await;
    let other = rcgen::generate_simple_self_signed(vec!["hooks.zz".to_owned()]).unwrap();
    let c = client(loopback_open(), names(&[&[addr]]), &other.cert.pem());
    let url = format!("https://hooks.zz:{}/in", addr.port());
    let e = c.post(&url, &[], b"{}".to_vec()).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Connect);
    let c = client(loopback_open(), names(&[]), &other.cert.pem());
    let e = c.post(&url, &[], b"{}".to_vec()).await.unwrap_err();
    assert!(e.is_retryable());
    assert_eq!(e.class(), ResponseClass::Connect);
}

/// A receiver that is down keeps its own newest entries; the rest become dead letters that can
/// be sent again, and the other destinations keep the queue.
#[tokio::test]
async fn one_destination_cannot_take_the_whole_queue() {
    let p = OutboxPolicy {
        max_waiting: 3,
        ..policy(5)
    };
    let r = rig(p, vec![busy_server()]);
    for n in 0..10 {
        r.outbox
            .enqueue(entry(&r.env, &format!("d{n}"), "down"))
            .await
            .unwrap();
        r.env.advance(Duration::from_secs(1));
    }
    r.outbox.run_once().await.unwrap();
    let all = r.store.all();
    let waiting: Vec<&str> = all
        .iter()
        .filter(|e| e.dead.is_none())
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(waiting, ["d7", "d8", "d9"]);
    assert!(
        all.iter()
            .filter(|e| e.dead.is_some())
            .all(|e| e.dead == Some(DeadLetterReason::QueueFull))
    );
}

/// After a failure the other entries for that receiver wait for the next pass.
#[tokio::test]
async fn a_failing_receiver_gets_one_attempt_per_pass() {
    let r = rig(policy(5), vec![busy_server()]);
    for id in ["a", "b", "c"] {
        r.outbox.enqueue(entry(&r.env, id, "hook")).await.unwrap();
    }
    r.outbox.run_once().await.unwrap();
    assert_eq!(r.transport.sent.lock().len(), 1);
}

/// An urgent event is sent before the others, outlives a flood that makes the destination give
/// entries up, and is the last dead letter to be dropped.
#[tokio::test]
async fn urgent_events_are_not_lost_in_a_flood() {
    let p = OutboxPolicy {
        max_waiting: 3,
        max_dead: 2,
        urgent_events: vec!["urgent".to_owned()],
        ..policy(1)
    };
    let r = rig(p, vec![busy_server()]);
    let mut urgent = entry(&r.env, "u", "down");
    urgent.event = "urgent".to_owned();
    r.outbox.enqueue(urgent).await.unwrap();
    for n in 0..10 {
        r.env.advance(Duration::from_secs(1));
        r.outbox
            .enqueue(entry(&r.env, &format!("d{n}"), "down"))
            .await
            .unwrap();
    }
    // The oldest entry of all, and still the one that is tried.
    r.outbox.run_once().await.unwrap();
    assert_eq!(r.transport.sent.lock().first(), Some(&("u".to_owned(), 1)));
    // Its only attempt failed: it is a dead letter, and stays while older ones are dropped.
    let all = r.store.all();
    let u = all.iter().find(|e| e.id == "u").expect("the urgent entry");
    assert_eq!(u.dead, Some(DeadLetterReason::RetriesExhausted));
    assert_eq!(all.iter().filter(|e| e.dead.is_some()).count(), 2);
}

#[tokio::test]
async fn a_destination_written_as_a_refused_address_is_known_before_delivery() {
    let pem = receiver().await.2;
    let refused = |policy: EgressPolicy, url: &str| {
        client(policy, names(&[]), &pem).refuses_literal(&url.parse().unwrap())
    };
    for url in [
        "https://127.0.0.1/in",
        "https://2130706433/in",
        "https://10.0.0.5/in",
        "https://169.254.169.254/in",
        "https://[::1]/in",
        "https://[::ffff:10.0.0.5]/in",
        "https://localhost/in",
        "https://LOCALHOST./in",
        "https://api.localhost/in",
    ] {
        assert!(refused(EgressPolicy::default(), url), "{url}");
    }
    // A name is judged when it is resolved; a public address is fine.
    for url in ["https://hooks.zz/in", "https://45.155.205.1/in"] {
        assert!(!refused(EgressPolicy::default(), url), "{url}");
    }
    for url in ["https://127.0.0.1/in", "https://localhost/in"] {
        assert!(!refused(loopback_open(), url), "{url}");
    }
    assert!(refused(loopback_open(), "https://10.0.0.5/in"));
}

/// A store that refuses more than `room` entries, as a full table does.
struct Bounded {
    held: MemoryOutbox,
    room: usize,
}

impl OutboxStore for Bounded {
    fn insert<'a>(&'a self, entry: &'a OutboxEntry) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if self.held.all().len() >= self.room {
                return Err("full".into());
            }
            self.held.insert(entry).await
        })
    }
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<(OutboxEntry, u64)>, String>> {
        self.held.get(id)
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<(OutboxEntry, u64)>, String>> {
        self.held.list()
    }
    fn update<'a>(
        &'a self,
        entry: &'a OutboxEntry,
        revision: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, String>> {
        self.held.update(entry, revision)
    }
    fn remove<'a>(&'a self, id: &'a str, revision: u64) -> BoxFuture<'a, Result<bool, String>> {
        self.held.remove(id, revision)
    }
    fn capacity(&self) -> Option<usize> {
        Some(self.room)
    }
}

/// Entries for a store with four places, one of them a dead letter.
async fn full(env: &Arc<TestEnv>) -> (Arc<Bounded>, Arc<Outbox>) {
    let store = Arc::new(Bounded {
        held: MemoryOutbox::default(),
        room: 4,
    });
    let outbox = Outbox::new(
        store.clone(),
        Arc::new(Scripted::default()),
        env.clone(),
        OutboxPolicy {
            urgent_events: vec!["stop".into()],
            ..policy(1)
        },
    );
    for id in ["w1", "w2", "d1", "w3"] {
        let mut e = entry(env, id, "down");
        e.dead = id.starts_with('d').then_some(DeadLetterReason::Permanent);
        store.insert(&e).await.unwrap();
        env.advance(Duration::from_secs(1));
    }
    (store, outbox)
}

#[tokio::test]
async fn an_urgent_entry_finds_a_place_in_a_full_store() {
    let env = Arc::new(TestEnv::new(T0, 1));
    let (store, outbox) = full(&env).await;
    let ids = |s: &Bounded| -> Vec<String> { s.held.all().into_iter().map(|e| e.id).collect() };
    // Nothing gives way to an ordinary one.
    assert!(outbox.enqueue(entry(&env, "x", "up")).await.is_err());
    assert_eq!(ids(&store), ["d1", "w1", "w2", "w3"]);
    // The dead letter goes first, then the oldest that waits.
    let stop = |id: &str| {
        let mut e = entry(&env, id, "operators");
        e.event = "stop".into();
        e
    };
    assert!(outbox.enqueue(stop("s1")).await.unwrap());
    assert!(
        outbox
            .enqueue(entry(&env, "c1", "up").urgent(true))
            .await
            .unwrap()
    );
    assert_eq!(ids(&store), ["c1", "s1", "w2", "w3"]);
    // An urgent entry gives way to an urgent event only, and that to nothing.
    for id in ["s2", "s3", "s4"] {
        assert!(outbox.enqueue(stop(id)).await.unwrap());
    }
    assert_eq!(ids(&store), ["s1", "s2", "s3", "s4"]);
    assert!(outbox.enqueue(stop("s5")).await.is_err());
    assert_eq!(ids(&store), ["s1", "s2", "s3", "s4"]);
}

#[tokio::test]
async fn many_receivers_that_are_down_share_the_room() {
    let r = rig(
        OutboxPolicy {
            max_waiting: 10,
            max_waiting_total: 20,
            ..policy(8)
        },
        (0..50).map(|_| busy_server()).collect(),
    );
    for d in ["a", "b", "c"] {
        for i in 0..10 {
            r.store
                .insert(&entry(&r.env, &format!("{d}{i}"), d))
                .await
                .unwrap();
        }
    }
    for i in 0..2 {
        r.store
            .insert(&entry(&r.env, &format!("quiet{i}"), "quiet"))
            .await
            .unwrap();
    }
    r.outbox.run_once().await.unwrap();
    let mut waiting: BTreeMap<String, usize> = BTreeMap::new();
    for e in r.store.all() {
        if e.dead.is_none() {
            *waiting.entry(e.destination).or_default() += 1;
        }
    }
    let waiting: Vec<(&str, usize)> = waiting.iter().map(|(d, n)| (d.as_str(), *n)).collect();
    assert_eq!(waiting, [("a", 6), ("b", 6), ("c", 6), ("quiet", 2)]);
}

#[tokio::test]
async fn what_is_urgent_is_sent_first_however_late_it_came() {
    let p = OutboxPolicy {
        urgent_events: vec!["stop".into()],
        ..policy(1)
    };
    let r = rig(p, Vec::new());
    for id in ["n0", "n1", "critical", "stop"] {
        let mut e = entry(&r.env, id, "up").urgent(id == "critical");
        if id == "stop" {
            e.event = "stop".into();
        }
        r.store.insert(&e).await.unwrap();
        r.env.advance(Duration::from_secs(1));
    }
    r.outbox.run_once().await.unwrap();
    let sent = r.transport.sent.lock().clone();
    let order: Vec<&str> = sent.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(order, ["stop", "critical", "n0", "n1"]);
}

#[tokio::test]
async fn what_another_process_is_sending_is_not_given_up() {
    let p = OutboxPolicy {
        max_waiting: 1,
        ..policy(1)
    };
    let r = rig(p, Vec::new());
    for id in ["claimed", "old", "new"] {
        let mut e = entry(&r.env, id, "down");
        e.claimed_until = (id == "claimed")
            .then(|| Timestamp::now(&*r.env).saturating_add(Duration::from_secs(60)));
        r.store.insert(&e).await.unwrap();
        r.env.advance(Duration::from_secs(1));
    }
    r.outbox.run_once().await.unwrap();
    assert_eq!(r.store.one("claimed").unwrap().dead, None);
    assert_eq!(
        r.store.one("old").unwrap().dead,
        Some(DeadLetterReason::QueueFull)
    );
}

#[tokio::test]
async fn an_urgent_entry_outlives_a_flood() {
    let r = rig(
        OutboxPolicy {
            max_waiting: 5,
            max_dead: 5,
            ..policy(1)
        },
        (0..200).map(|_| busy_server()).collect(),
    );
    r.store
        .insert(&entry(&r.env, "critical", "down").urgent(true))
        .await
        .unwrap();
    for i in 0..40 {
        r.env.advance(Duration::from_secs(1));
        r.store
            .insert(&entry(&r.env, &format!("n{i}"), "down"))
            .await
            .unwrap();
        r.outbox.run_once().await.unwrap();
    }
    let kept = r.store.one("critical").expect("dropped");
    assert!(kept.dead.is_some());
}
