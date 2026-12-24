//! Outbound delivery through the application: signed webhooks over HTTPS to the address that
//! was checked, the events the watcher announces, dead letters and who may act on them,
//! notifications, and a queue that survives a restart. The receiver is a local TLS server that
//! `hooks.zz` resolves to; loopback is opened for it as an operator would open an internal
//! network.

use super::common;

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode as Status;
use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use parking_lot::Mutex;
use rsh_api::audit::AuditOutcome;
use rsh_api::backend::StoreBackend;
use rsh_api::ids::TokenTripId;
use rsh_api::modules::artifacts::model::{
    ArrivalKind, Artifact, ArtifactCatalog, DetonationState, MemoryArtifactCatalog, StoredArtifact,
};
use rsh_api::modules::detection::alerts::Alert;
use rsh_api::modules::detection::webhooks::{
    MemorySender, WebhookRecord, WebhookSender, signature,
};
use rsh_api::modules::fleet::model::{KillSwitch, KillSwitchNotifier};
use rsh_api::modules::honeytokens::model::{
    MemoryTripStore, ObservedOn, TokenTrip, TripMethod, TripSource, TripStore,
};
use rsh_api::modules::live::pins::notify_pins;
use rsh_api::modules::live::{LiveEvent, LiveKind};
use rsh_api::modules::profiles::model::Miss;
use rsh_api::modules::reports::schedule::ReportNotifier;
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_api::outbound::{
    DeliveryConfig, EventWatcher, MAX_QUEUED, NotificationTarget, Outbound, WatchReport, watch,
};
use rsh_api::store::{MemoryRepository, Repository};
use rsh_base::{BoxFuture, ConnInfo, Env, TestEnv};
use rsh_core::event::{Dataset, Event, HoneytokenKind};
use rsh_core::{AlertId, HoneytokenId, SessionId, Sha256Digest, Timestamp, TransactionId};
use rsh_publish::delivery::outbox::{OutboxEntry, OutboxPolicy, PassReport};
use rsh_publish::egress::{EgressPolicy, GuardedHttps, Resolver};
use rsh_publish::net::Cidr;
use rsh_publish::sink::http::{HttpConfig, TlsTrust};
use rsh_store::state::model::{
    Honeytoken, ObjectKind, ObjectRecord, Setting, TokenState, TokenTrip as TripRow,
};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    AlertDetails, ChangeSet, Entity as _, ListQuery as StateQuery, Op, StateStoreExt as _,
};
use serde_json::{Value, json};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

const NOTIFY_SECRET: &[u8] = b"notify-SECRET-0123456789";

// ---------------------------------------------------------------------------------------------
// the receiver

#[derive(Clone)]
pub(crate) struct Got {
    pub(crate) path: String,
    headers: BTreeMap<String, String>,
    pub(crate) body: Vec<u8>,
}

impl Got {
    pub(crate) fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
    /// Signed with `secret` over the timestamp and the body as sent.
    fn signed_with(&self, secret: &[u8]) -> bool {
        let ts: i64 = self.header("rsh-timestamp").parse().unwrap();
        let body = std::str::from_utf8(&self.body).unwrap();
        self.header("rsh-signature") == signature(secret, ts, body)
    }
}

#[derive(Clone, Default)]
pub(crate) struct Receiver {
    seen: Arc<Mutex<Vec<Got>>>,
    pub(crate) answers: Arc<Mutex<VecDeque<u16>>>,
}

impl Receiver {
    pub(crate) fn take(&self) -> Vec<Got> {
        std::mem::take(&mut self.seen.lock())
    }
}

async fn receive(State(r): State<Receiver>, req: Request) -> Status {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    r.seen.lock().push(Got {
        path: parts.uri.path().to_owned(),
        headers: parts
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
            .collect(),
        body: body.to_vec(),
    });
    let code = r.answers.lock().pop_front().unwrap_or(204);
    Status::from_u16(code).unwrap()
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

#[derive(Clone)]
pub(crate) struct Net {
    pub(crate) receiver: Receiver,
    pub(crate) addr: SocketAddr,
    pub(crate) pem: String,
}

pub(crate) async fn network() -> Net {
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
    let receiver = Receiver::default();
    let app = Router::new().fallback(receive).with_state(receiver.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Net {
        receiver,
        addr,
        pem: ck.cert.pem(),
    }
}

/// `hooks.zz` is the receiver, `inside.zz` an internal address.
struct Names(SocketAddr);

impl Resolver for Names {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            match host {
                "hooks.zz" => Ok(vec![self.0]),
                "inside.zz" => Ok(vec!["10.1.2.3:443".parse().unwrap()]),
                _ => Err(std::io::Error::other("no such name")),
            }
        })
    }
}

impl Net {
    pub(crate) fn url(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.addr.port())
    }

    pub(crate) fn delivery(&self, notify: bool) -> DeliveryConfig {
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 3));
        let http = HttpConfig {
            tls: TlsTrust {
                builtin_roots: false,
                extra_root_pems: vec![self.pem.clone()],
            },
            connect_timeout_ms: 2_000,
            request_timeout_ms: 2_000,
            ..HttpConfig::default()
        };
        let policy = EgressPolicy::default().allow(Cidr::parse("127.0.0.0/8").unwrap());
        DeliveryConfig {
            client: Arc::new(
                GuardedHttps::new(policy, Arc::new(Names(self.addr)), http, env).unwrap(),
            ),
            notifications: notify.then(|| NotificationTarget {
                url: self.url("hooks.zz", "/notify"),
                secret: zeroize::Zeroizing::new(NOTIFY_SECRET.to_vec()),
            }),
            policy: OutboxPolicy::default(),
            miss_surge: 3,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// helpers

fn outbound(h: &Harness) -> Arc<Outbound> {
    h.app.port::<Outbound>().expect("delivery is wired")
}

async fn send(h: &Harness) -> PassReport {
    outbound(h).outbox().run_once().await.unwrap()
}

async fn look(h: &Harness) -> WatchReport {
    outbound(h)
        .watcher(h.app.state().clone())
        .unwrap()
        .poll_once()
        .await
}

fn now(h: &Harness) -> Timestamp {
    Timestamp::now(h.env.as_ref())
}

async fn subscribe(h: &Harness, url: &str, events: &[&str]) -> (String, String) {
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/webhooks",
            &ada,
            json!({"name": "SOAR", "url": url, "events": events}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    (
        r.json["id"].as_str().unwrap().to_owned(),
        r.json["secret"].as_str().unwrap().to_owned(),
    )
}

async fn ping(h: &Harness, hook: &str) -> Resp {
    let ada = h.token("ada", &["admin"]);
    let r = h
        .call(
            Method::POST,
            &format!("/api/v1/webhooks/{hook}/test"),
            Some(&ada),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    r
}

async fn raise(h: &Harness, title: &str) -> String {
    let id = AlertId::generate(h.env.as_ref());
    let alert: Alert = serde_json::from_value(json!({
        "id": id, "title": title, "severity": "high", "status": "open",
        "raised_at": now(h), "decoy_id": "dcy_x"
    }))
    .unwrap();
    h.app
        .port::<dyn Repository<Alert>>()
        .unwrap()
        .insert(&id.to_string(), alert)
        .await
        .unwrap();
    id.to_string()
}

async fn deliveries(h: &Harness, q: &str) -> Vec<Value> {
    let ada = h.token("ada", &["admin"]);
    let r = h.get(&format!("/api/v1/deliveries{q}"), &ada).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("listDeliveries", &r);
    r.json["items"].as_array().unwrap().clone()
}

/// A ping and a new alert through the queue, the cursor and the queries of the stores `h`
/// runs on (the Docker test runs this on PostgreSQL).
#[allow(dead_code)] // Called in the `store::` copy of this file only.
pub(crate) async fn round_trip(h: &Harness, net: &Net) {
    let (hook, secret) = subscribe(h, &net.url("hooks.zz", "/pg"), &["ping", "alert.raised"]).await;
    ping(h, &hook).await;
    assert_eq!(look(h).await, WatchReport::default());
    h.env.advance(Duration::from_secs(5));
    let alert = raise(h, "On real stores").await;
    h.env.advance(Duration::from_secs(1));
    assert_eq!(
        look(h).await,
        WatchReport {
            queued: 1,
            failed: 0
        }
    );
    assert_eq!(look(h).await.queued, 0);
    // Both go to one destination, in the order they were queued.
    assert_eq!(send(h).await.sent, 2);
    let got = net.receiver.take();
    assert!(got.iter().all(|g| g.signed_with(secret.as_bytes())));
    let events: Vec<&str> = got.iter().map(|g| g.header("rsh-event")).collect();
    assert_eq!(events, ["ping", "alert.raised"]);
    assert_eq!(got[1].json()["alert"]["id"], alert);
    assert!(deliveries(h, "").await.is_empty());
}

// ---------------------------------------------------------------------------------------------
// tests

#[tokio::test]
async fn webhooks_are_delivered_signed_to_the_checked_address() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(false))).await;
    let (hook, secret) = subscribe(&h, &net.url("hooks.zz", "/in"), &["ping"]).await;
    let queued = ping(&h, &hook).await;
    let id = queued.json["delivery"]["id"].as_str().unwrap().to_owned();
    // Queued, not sent from the request.
    assert!(net.receiver.take().is_empty());
    assert_eq!(deliveries(&h, "").await.len(), 1);

    // Sent an hour later, it is signed with the time it is sent.
    h.env.advance(Duration::from_secs(3_600));
    assert_eq!(send(&h).await.sent, 1);
    let got = net.receiver.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].path, "/in");
    assert_eq!(got[0].header("rsh-event"), "ping");
    assert_eq!(got[0].header("rsh-delivery-id"), id);
    assert_eq!(got[0].header("rsh-webhook-id"), hook);
    assert_eq!(got[0].header("content-type"), "application/json");
    assert_eq!(got[0].json()["event"], "ping");
    assert!(got[0].signed_with(secret.as_bytes()), "bad signature");
    assert_eq!(
        got[0].header("rsh-timestamp"),
        now(&h).unix_seconds().to_string()
    );
    assert!(deliveries(&h, "").await.is_empty());
}

/// A honeytoken trip on a production system and a captured file, as the workers write them:
/// rows of the store when the application runs on one, the stand-ins otherwise.
async fn trip_and_capture(
    h: &Harness,
    trips: &MemoryTripStore,
    catalog: &MemoryArtifactCatalog,
    sha: Sha256Digest,
) {
    let env: &dyn Env = h.env.as_ref();
    if let Some(backend) = h.backend() {
        let state = backend.shared().state().clone();
        let token = Honeytoken {
            id: rsh_core::ids::Id::generate(env),
            kind: "api_key".into(),
            label: "deploy key".into(),
            decoy_id: None,
            placement: None,
            fingerprint: "ab".repeat(32),
            state: TokenState::Tripped,
        };
        state.create("system:ingest", &token).await.unwrap();
        let trip = TripRow {
            id: rsh_core::ids::Id::generate(env),
            token_id: token.id,
            tripped_at: now(h),
            source_ip: None,
            event_key: None,
            detail: json!({"class": "api_key", "observed_on": "production",
                           "trip_source": "siem", "method": "siem_match",
                           "observed": {"system": "files-01"}}),
        };
        state.create("system:ingest", &trip).await.unwrap();
        let object = ObjectRecord {
            id: rsh_core::ids::Id::generate(env),
            kind: ObjectKind::Artifact,
            sha256: sha.to_hex(),
            size: 7,
            session_id: None,
            severity: None,
            flagged: false,
            legal_hold: false,
            source_ip: None,
        };
        state.create("system:ingest", &object).await.unwrap();
    } else {
        trips
            .insert(TokenTrip {
                id: TokenTripId::generate(env),
                token_id: HoneytokenId::generate(env),
                kind: HoneytokenKind::ApiKey,
                at: now(h),
                observed_on: ObservedOn::Production,
                observed_system: "files-01".into(),
                trip_source: TripSource::Siem,
                method: TripMethod::SiemMatch,
                key_standing: None,
                placement_id: None,
                session_id: None,
                decoy_id: None,
                source_ip: None,
                transformations: vec![],
                context: None,
                field: None,
                alert_id: None,
            })
            .unwrap();
    }
    catalog
        .upsert(StoredArtifact {
            artifact: Artifact {
                sha256: sha,
                sha1: "a".repeat(40),
                md5: "b".repeat(32),
                size: 7,
                tlsh: None,
                file_type: "script:sh".into(),
                mime: None,
                names: vec!["x.sh".into()],
                family: None,
                family_confidence: None,
                capabilities: vec![],
                detonation: DetonationState::NotSubmitted,
                verdict: None,
                first_seen: now(h),
                last_seen: now(h),
                sightings: 1,
                decoys: vec![],
                source_ips: vec![],
                channels: vec![ArrivalKind::FetchAttempt],
                tags: vec![],
                sample_held: true,
            },
            analysis: None,
            sandbox: None,
            recent_sightings: vec![],
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn new_alerts_trips_artifacts_and_miss_surges_are_announced_once() {
    let net = network().await;
    let trips = Arc::new(MemoryTripStore::new(100));
    let catalog = Arc::new(MemoryArtifactCatalog::new(100));
    let (t, c) = (trips.clone(), catalog.clone());
    let h = Harness::build(relaxed(), |b| {
        b.with_delivery(net.delivery(false))
            .with_port::<dyn TripStore>(t)
            .with_port::<dyn ArtifactCatalog>(c)
    })
    .await;

    // What happened before anybody subscribed is not sent.
    raise(&h, "before").await;
    assert_eq!(look(&h).await, WatchReport::default());
    h.env.advance(Duration::from_secs(5));
    let (_, secret) = subscribe(
        &h,
        &net.url("hooks.zz", "/events"),
        &[
            "alert.raised",
            "honeytoken.tripped",
            "artifact.captured",
            "fidelity.event",
        ],
    )
    .await;
    assert_eq!(look(&h).await, WatchReport::default());
    h.env.advance(Duration::from_secs(5));

    let alert = raise(&h, "Exploit attempt").await;
    let sha = Sha256Digest::of(b"dropped");
    trip_and_capture(&h, &trips, &catalog, sha).await;
    // Two new request shapes are no surge; the third makes one.
    let misses = h.app.port::<dyn Repository<Miss>>().unwrap();
    let miss = |n: u32| -> (String, Miss) {
        let id = rsh_api::ids::MissId::generate(h.env.as_ref());
        let miss: Miss = serde_json::from_value(json!({
            "id": id, "profile": "example-app@1.0.0", "reason": "no_route", "basis": "none",
            "first_seen": now(&h), "last_seen": now(&h), "count": 1,
            "request": {"protocol": "http", "target": format!("/p{n}")}, "status": "open"
        }))
        .unwrap();
        (id.to_string(), miss)
    };
    for n in 0..2 {
        let (id, m) = miss(n);
        misses.insert(&id, m).await.unwrap();
    }
    h.env.advance(Duration::from_secs(1));
    let first = look(&h).await;
    assert_eq!((first.queued, first.failed), (3, 0));
    let (id, m) = miss(2);
    misses.insert(&id, m).await.unwrap();
    h.env.advance(Duration::from_secs(1));
    assert_eq!(look(&h).await.queued, 1);
    // Looking again announces nothing twice, within reach of the look back or not.
    assert_eq!(look(&h).await.queued, 0);
    h.env.advance(Duration::from_secs(3_600));
    assert_eq!(look(&h).await.queued, 0);

    assert_eq!(send(&h).await.sent, 4);
    let got = net.receiver.take();
    let by_event: BTreeMap<String, Value> = got
        .iter()
        .map(|g| {
            assert!(g.signed_with(secret.as_bytes()));
            (g.header("rsh-event").to_owned(), g.json())
        })
        .collect();
    assert_eq!(by_event["alert.raised"]["alert"]["id"], alert);
    assert_eq!(
        by_event["honeytoken.tripped"]["trip"]["observed_system"],
        "files-01"
    );
    assert_eq!(
        by_event["artifact.captured"]["artifact"]["sha256"],
        sha.to_hex()
    );
    assert_eq!(by_event["fidelity.event"]["kind"], "miss_surge");
    assert_eq!(by_event["fidelity.event"]["new_misses"], 3);
}

#[tokio::test]
async fn what_cannot_be_delivered_is_a_dead_letter_an_admin_resends_or_drops() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(false))).await;
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let c = h.contract();

    // An internal receiver is refused at sending time, whatever its name says.
    let (inside, _) = subscribe(&h, &net.url("inside.zz", "/"), &["ping"]).await;
    ping(&h, &inside).await;
    assert_eq!(send(&h).await.dead, 1);
    assert!(net.receiver.take().is_empty());
    let dead = deliveries(&h, "?q=dead:permanent").await;
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0]["destination"], inside);
    let why = dead[0]["last_error"].as_str().unwrap();
    assert!(why.contains("not sent to"), "{why}");

    // A receiver that refuses the delivery.
    let (hook, _) = subscribe(&h, &net.url("hooks.zz", "/gone"), &["ping"]).await;
    net.receiver.answers.lock().push_back(410);
    ping(&h, &hook).await;
    assert_eq!(send(&h).await.dead, 1);
    let dead = deliveries(&h, &format!("?q=destination:{hook}")).await;
    assert_eq!(dead[0]["last_status"], 410);
    let id = dead[0]["id"].as_str().unwrap().to_owned();
    let retry = format!("/api/v1/deliveries/{id}/retry");
    let one = format!("/api/v1/deliveries/{id}");

    // Only administrators see the queue or act on it.
    for (method, path) in [
        (Method::GET, "/api/v1/deliveries".to_owned()),
        (Method::POST, retry.clone()),
        (Method::DELETE, one.clone()),
    ] {
        let r = h.call(method.clone(), &path, Some(&ann), None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    assert_eq!(deliveries(&h, "").await.len(), 2);

    net.receiver.take();
    let r = h.call(Method::POST, &retry, Some(&ada), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("retryDelivery", &r);
    // Waiting again, so no longer a dead letter.
    let r = h.call(Method::DELETE, &one, Some(&ada), None).await;
    assert_eq!(r.code(), "conflict");
    c.check("discardDelivery", &r);
    assert_eq!(send(&h).await.sent, 1);
    assert_eq!(net.receiver.take()[0].header("rsh-delivery-id"), id);
    let r = h.call(Method::POST, &retry, Some(&ada), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let other = deliveries(&h, "?q=dead:permanent").await;
    let other = other[0]["id"].as_str().unwrap().to_owned();
    let r = h
        .call(
            Method::DELETE,
            &format!("/api/v1/deliveries/{other}"),
            Some(&ada),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    c.check("discardDelivery", &r);
    assert!(deliveries(&h, "").await.is_empty());
    let records = h.audit.records();
    for action in ["detection.delivery.retry", "detection.delivery.discard"] {
        assert_eq!(
            records
                .iter()
                .filter(|r| r.action == action
                    && r.actor.id == "user:ada"
                    && r.outcome == AuditOutcome::Success)
                .count(),
            1,
            "{action}"
        );
    }
}

#[tokio::test]
async fn pins_and_kill_switches_notify_the_configured_receiver() {
    let net = network().await;
    let sessions = Arc::new(MemorySessionStore::default());
    let s = sessions.clone();
    let h = Harness::build(relaxed(), |b| {
        b.with_delivery(net.delivery(true))
            .with_port::<dyn SessionStore>(s)
    })
    .await;
    let ann = h.token("ann", &["analyst"]);
    let ids = TestEnv::new(common::START, 8);
    let sid = SessionId::generate(&ids);
    let mut e = Event::new(now(&h), Dataset::Http);
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new("203.0.113.7".parse::<IpAddr>().unwrap(), 50_000);
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    let record = record_from_events(sid, vec![(TransactionId::generate(&ids), e)]).unwrap();
    let summary = record.summary.clone();
    sessions.insert(record).unwrap();

    let r = h
        .post(
            "/api/v1/live/pins",
            &ann,
            json!({"target": "session", "target_id": sid}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let event = LiveEvent {
        kind: LiveKind::SessionUpdated,
        at: now(&h),
        session: summary,
    };
    assert_eq!(notify_pins(h.app.state(), &event).await, 1);
    let r = h
        .post(
            "/api/v1/kill-switches",
            &ann,
            json!({"scope": "twin_farm", "reason": "INC-9"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(send(&h).await.sent, 2);
    let got = net.receiver.take();
    let by_event: BTreeMap<String, &Got> = got
        .iter()
        .map(|g| (g.header("rsh-event").to_owned(), g))
        .collect();
    for g in by_event.values() {
        assert_eq!(g.path, "/notify");
        assert!(g.signed_with(NOTIFY_SECRET));
        assert!(g.header("rsh-webhook-id").is_empty());
    }
    let pin = by_event["pin.matched"].json();
    assert_eq!(pin["data"]["owner"], "user:ann");
    assert_eq!(pin["data"]["session"], sid.to_string());
    assert_eq!(
        by_event["kill_switch.changed"].json()["data"]["reason"],
        "INC-9"
    );
}

#[tokio::test]
async fn what_is_queued_survives_a_restart() {
    let net = network().await;
    let env = Arc::new(TestEnv::new(common::START, 7));
    let backend = Arc::new(StoreBackend::memory(env));
    let delivery = net.delivery(false);
    let h = Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_delivery(delivery)
    })
    .await;
    let sbox = h.app.port::<dyn rsh_core::ports::SecretBox>().unwrap();
    let (hook, secret) = subscribe(&h, &net.url("hooks.zz", "/in"), &["ping"]).await;
    ping(&h, &hook).await;
    drop(h);

    // A new process on the same stores and keys.
    let delivery = net.delivery(false);
    let h = Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<dyn rsh_core::ports::SecretBox>(sbox)
            .with_delivery(delivery)
    })
    .await;
    assert_eq!(send(&h).await.sent, 1);
    let got = net.receiver.take();
    assert!(got[0].signed_with(secret.as_bytes()));
}

/// A queue with room for `room` entries, so that it refuses as a full one does.
fn small_queue(room: usize) -> Arc<dyn Repository<OutboxEntry>> {
    Arc::new(MemoryRepository::<OutboxEntry>::new(room))
}

/// Puts `n` entries waiting for `destination` into the queue.
async fn backlog(h: &Harness, destination: &str, n: usize) {
    let queue = h.app.port::<dyn Repository<OutboxEntry>>().unwrap();
    let t = rsh_publish::Timestamp::now(h.env.as_ref());
    for i in 0..n {
        let id = format!("backlog{i:05}");
        let e = OutboxEntry::new(
            id.clone(),
            destination.to_owned(),
            "alert.raised".into(),
            "{}".into(),
            t,
        );
        queue.insert(&id, e).await.unwrap();
    }
}

/// What a healthy receiver got already is not queued for it again while the queue refuses
/// others.
#[tokio::test]
async fn a_full_queue_does_not_repeat_what_was_delivered() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| {
        b.with_port::<dyn Repository<OutboxEntry>>(small_queue(4))
            .with_delivery(net.delivery(true))
    })
    .await;
    subscribe(&h, &net.url("hooks.zz", "/ok"), &["alert.raised"]).await;
    // Subscriptions are served in the order of their identifiers: the later one sorts after.
    h.env.advance(Duration::from_millis(2));
    let (down, _) = subscribe(&h, &net.url("nosuch.zz", "/down"), &["alert.raised"]).await;
    look(&h).await;
    h.env.advance(Duration::from_secs(5));
    // Exactly one more fits.
    backlog(&h, &down, 3).await;
    raise(&h, "one alert").await;
    let mut copies = 0;
    for _ in 0..4 {
        look(&h).await;
        h.env.advance(Duration::from_secs(2));
        send(&h).await;
        copies += net
            .receiver
            .take()
            .iter()
            .filter(|g| g.path == "/ok")
            .count();
    }
    assert_eq!(copies, 1);
}

/// What the queue refused is announced once there is room, by a look after the one it failed.
#[tokio::test]
async fn an_alert_the_queue_refused_is_announced_when_there_is_room() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| {
        b.with_port::<dyn Repository<OutboxEntry>>(small_queue(3))
            .with_delivery(net.delivery(true))
    })
    .await;
    subscribe(&h, &net.url("hooks.zz", "/ok"), &["alert.raised"]).await;
    look(&h).await;
    h.env.advance(Duration::from_secs(5));
    backlog(&h, "nobody", 3).await;
    raise(&h, "one alert").await;
    raise(&h, "another alert").await;
    assert_eq!(look(&h).await.failed, 1);
    // What waits has no subscription behind it, and goes.
    assert_eq!(send(&h).await.discarded, 3);
    assert!(net.receiver.take().is_empty());
    h.env.advance(Duration::from_secs(2));
    assert_eq!(look(&h).await.failed, 0);
    assert_eq!(send(&h).await.sent, 2);
    assert_eq!(net.receiver.take().len(), 2);
}

#[tokio::test]
async fn a_sealed_secret_opens_only_in_its_own_webhook() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(false))).await;
    let (a, _) = subscribe(&h, &net.url("hooks.zz", "/a"), &["ping"]).await;
    let (b, _) = subscribe(&h, &net.url("hooks.zz", "/b"), &["ping"]).await;
    let repo = h.app.port::<dyn Repository<WebhookRecord>>().unwrap();
    let from = repo.get(&a).await.unwrap().unwrap();
    let to = repo.get(&b).await.unwrap().unwrap();
    let mut moved = to.value.clone();
    moved.secret = from.value.secret.clone();
    repo.update(&b, to.revision, moved).await.unwrap();
    let ada = h.token("ada", &["admin"]);
    h.call(
        Method::POST,
        &format!("/api/v1/webhooks/{b}/test"),
        Some(&ada),
        None,
    )
    .await;
    send(&h).await;
    assert!(
        net.receiver.take().is_empty(),
        "sent with another webhook's secret"
    );
}

#[tokio::test]
async fn a_record_dated_in_the_future_does_not_hide_the_next_ones() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(false))).await;
    subscribe(&h, &net.url("hooks.zz", "/e"), &["alert.raised"]).await;
    look(&h).await;
    h.env.advance(Duration::from_secs(5));
    let id = AlertId::generate(h.env.as_ref());
    let tomorrow = now(&h).checked_add(Duration::from_secs(86_400)).unwrap();
    let alert: Alert = serde_json::from_value(json!({
        "id": id, "title": "A sensor with a wrong clock", "severity": "high", "status": "open",
        "raised_at": tomorrow, "decoy_id": "dcy_x"
    }))
    .unwrap();
    h.app
        .port::<dyn Repository<Alert>>()
        .unwrap()
        .insert(&id.to_string(), alert)
        .await
        .unwrap();
    assert_eq!(look(&h).await.queued, 1);
    for _ in 0..3 {
        h.env.advance(Duration::from_secs(3_600));
        raise(&h, "Right clock").await;
        assert_eq!(look(&h).await.queued, 1);
    }
}

#[tokio::test]
async fn a_disabled_webhook_is_not_pinged() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(false))).await;
    let ada = h.token("ada", &["admin"]);
    let made = h
        .post(
            "/api/v1/webhooks",
            &ada,
            json!({"name": "off", "url": net.url("hooks.zz", "/off"), "events": ["ping"], "enabled": false}),
        )
        .await;
    let id = made.json["id"].as_str().unwrap().to_owned();
    let r = h
        .call(
            Method::POST,
            &format!("/api/v1/webhooks/{id}/test"),
            Some(&ada),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(deliveries(&h, "").await.is_empty());
}

/// The key file lost a key: what happened meanwhile is sent once the key is back.
#[tokio::test]
async fn events_wait_while_a_secret_cannot_be_opened() {
    use rsh_api::secrets::KeyFileSecretBox;
    let net = network().await;
    let backend = Arc::new(StoreBackend::memory(Arc::new(TestEnv::new(
        common::START,
        7,
    ))));
    let start = |key: &str| {
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 11));
        let text = format!("{key} {}01\n", key.repeat(31));
        let keys: Arc<dyn rsh_core::ports::SecretBox> =
            Arc::new(KeyFileSecretBox::parse(&text, env).unwrap());
        let delivery = net.delivery(false);
        Harness::build_on(backend.clone(), relaxed(), move |b| {
            b.with_port::<dyn rsh_core::ports::SecretBox>(keys)
                .with_delivery(delivery)
        })
    };
    let h = start("aa").await;
    subscribe(&h, &net.url("hooks.zz", "/s"), &["alert.raised"]).await;
    look(&h).await;
    drop(h);
    let h = start("bb").await;
    h.env.advance(Duration::from_secs(5));
    raise(&h, "During the mistake").await;
    look(&h).await;
    drop(h);
    let h = start("aa").await;
    h.env.advance(Duration::from_secs(60));
    look(&h).await;
    send(&h).await;
    assert_eq!(net.receiver.take().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Events are read by the time their row was written. These run on the store adapters, whose
// writer's clock the test sets.

/// The clock of whoever writes the rows.
struct WriterClock {
    at: Mutex<SystemTime>,
    rest: TestEnv,
}

impl Env for WriterClock {
    fn now(&self) -> SystemTime {
        *self.at.lock()
    }
    fn monotonic(&self) -> Duration {
        self.rest.monotonic()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.rest.fill_random(buf);
    }
}

struct Written {
    clock: Arc<WriterClock>,
    backend: Arc<StoreBackend>,
    sent: Arc<MemorySender>,
    h: Harness,
}

/// An application on the store adapters with one subscription to new alerts, already looked at
/// once, and the writer's clock five seconds past that.
async fn written() -> Written {
    let w = unsubscribed().await;
    subscribe(&w.h, "https://soar.example.test/in", &["alert.raised"]).await;
    assert!(w.announced().await.is_empty());
    w.tick(Duration::from_secs(5));
    w
}

async fn unsubscribed() -> Written {
    let clock = Arc::new(WriterClock {
        at: Mutex::new(SystemTime::UNIX_EPOCH + Duration::from_secs(common::START)),
        rest: TestEnv::new(common::START, 11),
    });
    let backend = Arc::new(StoreBackend::memory(clock.clone()));
    let sent = Arc::new(MemorySender::default());
    let sender = sent.clone();
    let h = Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<dyn WebhookSender>(sender)
    })
    .await;
    Written {
        clock,
        backend,
        sent,
        h,
    }
}

impl Written {
    /// Both clocks move on.
    fn tick(&self, d: Duration) {
        *self.clock.at.lock() += d;
        self.h.env.advance(d);
    }

    /// Writes an alert whose own time is `raised_at`.
    async fn alert(&self, title: &str, raised_at: Timestamp) {
        let id = AlertId::generate(self.h.env.as_ref());
        let alert: Alert = serde_json::from_value(json!({
            "id": id, "title": title, "severity": "high", "status": "open",
            "raised_at": raised_at, "decoy_id": "dcy_x"
        }))
        .unwrap();
        self.h
            .app
            .port::<dyn Repository<Alert>>()
            .unwrap()
            .insert(&id.to_string(), alert)
            .await
            .unwrap();
    }

    /// Looks once; the title and `raised_at` of every alert queued by it.
    async fn announced(&self) -> Vec<(String, String)> {
        let watcher = EventWatcher::new(self.h.app.state().clone(), 1_000).unwrap();
        assert_eq!(watcher.poll_once().await.failed, 0);
        std::mem::take(&mut *self.sent.queued.lock())
            .into_iter()
            .map(|d| {
                let body: Value = serde_json::from_str(&d.body).unwrap();
                let text = |k: &str| body["alert"][k].as_str().unwrap().to_owned();
                (text("title"), text("raised_at"))
            })
            .collect()
    }
}

fn titles(mut got: Vec<(String, String)>) -> Vec<String> {
    got.sort();
    got.into_iter().map(|(t, _)| t).collect()
}

#[tokio::test]
async fn an_alert_is_announced_however_old_or_new_its_own_time_is() {
    let w = written().await;
    let at = |back: i64| Timestamp::from_unix_seconds(common::START as i64 + 5 - back).unwrap();
    let cases = [
        ("5 days late", at(5 * 86_400)),
        ("24 hours late", at(86_400)),
        ("30 minutes late", at(1_800)),
        ("dated a day ahead", at(-86_400)),
        ("on time", at(0)),
    ];
    for (title, raised_at) in cases {
        w.alert(title, raised_at).await;
    }
    let mut got = w.announced().await;
    got.sort();
    let mut want: Vec<(String, String)> = cases
        .iter()
        .map(|(t, at)| ((*t).to_owned(), at.to_string()))
        .collect();
    want.sort();
    assert_eq!(got, want);
    // Once: not at the next look, and not after the look-back has passed them.
    assert!(w.announced().await.is_empty());
    w.tick(Duration::from_secs(3_600));
    assert!(w.announced().await.is_empty());
    // The one dated ahead did not move the reading past what comes after it.
    w.alert("later", at(0)).await;
    assert_eq!(titles(w.announced().await), ["later"]);
}

#[tokio::test]
async fn a_row_that_becomes_visible_after_a_newer_one_is_announced() {
    let w = written().await;
    let at = Timestamp::from_unix_seconds(common::START as i64).unwrap();
    w.tick(Duration::from_secs(1_000));
    w.alert("newer", at).await;
    assert_eq!(titles(w.announced().await), ["newer"]);
    // Committed now, written (by its row) a minute before the newer one.
    *w.clock.at.lock() -= Duration::from_secs(60);
    w.alert("committed late", at).await;
    assert_eq!(titles(w.announced().await), ["committed late"]);
    assert!(w.announced().await.is_empty());
    // The stated limit: further behind than the look-back, it is not seen.
    *w.clock.at.lock() -= watch::LOOKBACK * 2;
    w.alert("too far behind", at).await;
    assert!(w.announced().await.is_empty());
}

#[tokio::test]
async fn more_than_a_batch_written_at_once_is_announced_across_looks_and_restarts() {
    let w = written().await;
    let at = Timestamp::from_unix_seconds(common::START as i64).unwrap();
    let total = watch::BATCH + 25;
    // All rows carry the same write time: the clock does not move between them.
    for n in 0..total {
        w.alert(&format!("a{n:04}"), at).await;
    }
    let mut got = titles(w.announced().await);
    assert_eq!(got.len(), watch::BATCH);

    // Another process on the same stores takes over in the middle.
    let secrets = w.h.app.port::<dyn rsh_core::ports::SecretBox>().unwrap();
    let Written {
        clock,
        backend,
        sent,
        h,
    } = w;
    let elapsed = h.env.monotonic();
    drop(h);
    let sender = sent.clone();
    let h = Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<dyn WebhookSender>(sender)
            .with_port::<dyn rsh_core::ports::SecretBox>(secrets)
    })
    .await;
    h.env.advance(elapsed + Duration::from_secs(1));
    let w = Written {
        clock,
        backend,
        sent,
        h,
    };
    got.extend(titles(w.announced().await));
    assert!(w.announced().await.is_empty());
    got.sort();
    let want: Vec<String> = (0..total).map(|n| format!("a{n:04}")).collect();
    assert_eq!(got, want);
}

#[tokio::test]
async fn a_new_subscription_gets_no_history() {
    let w = unsubscribed().await;
    let now = Timestamp::from_unix_seconds(common::START as i64).unwrap();
    let old = Timestamp::from_unix_seconds(common::START as i64 - 5 * 86_400).unwrap();
    w.alert("before", now).await;
    w.alert("before, delivered late", old).await;
    w.tick(Duration::from_secs(1));
    subscribe(&w.h, "https://soar.example.test/in", &["alert.raised"]).await;
    assert!(w.announced().await.is_empty());
    w.tick(Duration::from_secs(1));
    w.alert("after, delivered late", old).await;
    assert_eq!(titles(w.announced().await), ["after, delivered late"]);
}

/// A subscription that could only ever fail is refused while somebody is there to read why.
#[tokio::test]
async fn a_receiver_nothing_is_sent_to_is_refused_while_it_is_configured() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(false))).await;
    let ada = h.token("ada", &["admin"]);
    let spec = |url: &str| json!({"name": "SOAR", "url": url, "events": ["ping"]});
    let refused = |r: &Resp, what: &str| {
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{what}: {}",
            r.text()
        );
        assert!(r.text().contains("allow_networks"), "{what}: {}", r.text());
    };
    // Loopback is opened for this deployment; nothing else internal is.
    for url in [
        "https://10.0.0.5/in",
        "https://192.168.1.10/in",
        "https://169.254.169.254/latest",
        "https://2852039166/latest",
        "https://0.0.0.0/in",
        "https://[fe80::1]/in",
        "https://[fd00::5]/in",
        "https://[::ffff:10.0.0.5]/in",
    ] {
        refused(&h.post("/api/v1/webhooks", &ada, spec(url)).await, url);
    }
    let (hook, _) = subscribe(&h, "https://127.0.0.1:1/in", &["ping"]).await;
    subscribe(&h, "https://45.155.205.1/in", &["ping"]).await;

    let one = format!("/api/v1/webhooks/{hook}");
    let etag = h.get(&one, &ada).await.etag();
    let r = h
        .call_with(
            Method::PUT,
            &one,
            Some(&ada),
            Some(spec("https://10.0.0.5/in")),
            &[("if-match", &etag)],
        )
        .await;
    refused(&r, "replace");
    assert_eq!(
        h.get(&one, &ada).await.json["url"],
        "https://127.0.0.1:1/in"
    );
}

// ---------------------------------------------------------------------------------------------
// What must not get lost

/// Twenty receivers that are down fill the queue; whoever throws a kill switch still has it
/// announced.
#[tokio::test]
async fn a_kill_switch_is_announced_while_the_queue_is_full() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| {
        b.with_port::<dyn Repository<OutboxEntry>>(small_queue(MAX_QUEUED))
            .with_delivery(net.delivery(true))
    })
    .await;
    backlog(&h, "down", MAX_QUEUED).await;
    let ann = h.token("ann", &["analyst"]);
    let r = h
        .post(
            "/api/v1/kill-switches",
            &ann,
            json!({"scope": "twin_farm", "reason": "INC-9"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json["notification_failure"], Value::Null, "{}", r.text());
    send(&h).await;
    let got = net.receiver.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].header("rsh-event"), "kill_switch.changed");
    assert_eq!(got[0].json()["data"]["notification_failure"], Value::Null);
}

/// A server that stops between storing a kill switch and queueing its notification leaves a
/// record that says so.
#[tokio::test]
async fn a_kill_switch_says_nobody_was_told_until_somebody_is() {
    #[derive(Default)]
    struct Stops(
        Mutex<Option<Arc<dyn Repository<KillSwitch>>>>,
        Mutex<Vec<KillSwitch>>,
    );
    impl KillSwitchNotifier for Stops {
        fn notify<'a>(&'a self, _: &'a KillSwitch) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                let repo = self.0.lock().clone().unwrap();
                let held = repo.scan(10).await.unwrap();
                self.1.lock().extend(held.into_iter().map(|(_, v)| v.value));
                Ok(())
            })
        }
    }
    let notifier = Arc::new(Stops::default());
    let n = notifier.clone();
    let h = Harness::build(relaxed(), |b| b.with_port::<dyn KillSwitchNotifier>(n)).await;
    *notifier.0.lock() = h.app.port::<dyn Repository<KillSwitch>>();
    let ann = h.token("ann", &["analyst"]);
    let r = h
        .post(
            "/api/v1/kill-switches",
            &ann,
            json!({"scope": "twin_farm", "reason": "INC-9"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    // What another process would have read while the notification was not queued.
    let then = std::mem::take(&mut *notifier.1.lock());
    assert!(then[0].notification_failure.is_some());
    assert_eq!(r.json["notification_failure"], Value::Null);
    let id = r.json["id"].as_str().unwrap();
    let r = h.get(&format!("/api/v1/kill-switches/{id}"), &ann).await;
    assert_eq!(r.json["notification_failure"], Value::Null, "{}", r.text());
}

/// A critical alert is sent before the others and outlives them while the receiver is down.
#[tokio::test]
async fn a_critical_alert_outlives_a_flood() {
    let net = network().await;
    let mut delivery = net.delivery(false);
    delivery.policy.max_waiting = 5;
    delivery.policy.max_dead = 5;
    let h = Harness::build(relaxed(), |b| b.with_delivery(delivery)).await;
    let url = net.url("nosuch.zz", "/in");
    subscribe(&h, &url, &["alert.raised"]).await;
    look(&h).await;
    h.env.advance(Duration::from_secs(5));
    let alerts = h.app.port::<dyn Repository<Alert>>().unwrap();
    for i in 0..30 {
        let id = AlertId::generate(h.env.as_ref());
        let alert: Alert = serde_json::from_value(json!({
            "id": id, "title": format!("alert {i}"), "status": "open",
            "severity": if i == 0 { "critical" } else { "low" },
            "raised_at": now(&h), "decoy_id": "dcy_x"
        }))
        .unwrap();
        alerts.insert(&id.to_string(), alert).await.unwrap();
        h.env.advance(Duration::from_secs(1));
        look(&h).await;
        send(&h).await;
    }
    let queue = h.app.port::<dyn Repository<OutboxEntry>>().unwrap();
    let held = queue.scan(100).await.unwrap();
    assert!(held.len() <= 10);
    assert!(held.iter().any(|(_, e)| e.value.body.contains("alert 0\"")));
}

/// The notification of a kill switch stays when the receiver is no longer configured.
#[tokio::test]
async fn a_kill_switch_notification_is_kept_without_a_receiver() {
    let net = network().await;
    let clock = Arc::new(TestEnv::new(common::START, 11));
    let backend = Arc::new(StoreBackend::memory(clock));
    let (told, untold) = (net.delivery(true), net.delivery(false));
    let h = Harness::build_on(backend.clone(), relaxed(), |b| b.with_delivery(told)).await;
    let ann = h.token("ann", &["analyst"]);
    let body = json!({"scope": "twin_farm", "reason": "INC-9"});
    let r = h.post("/api/v1/kill-switches", &ann, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let h = Harness::build_on(backend, relaxed(), |b| b.with_delivery(untold)).await;
    let pass = send(&h).await;
    assert_eq!((pass.discarded, pass.retried), (0, 1));
    let queue = h.app.port::<dyn Repository<OutboxEntry>>().unwrap();
    assert_eq!(queue.scan(10).await.unwrap().len(), 1);
}

/// An entry of the queue a later version wrote does not hold back the others.
#[tokio::test]
async fn a_queue_entry_that_cannot_be_read_does_not_stop_the_others() {
    let net = network().await;
    let backend = Arc::new(StoreBackend::memory(Arc::new(TestEnv::new(
        common::START,
        11,
    ))));
    let delivery = net.delivery(false);
    let h = Harness::build_on(backend.clone(), relaxed(), |b| b.with_delivery(delivery)).await;
    let queue = h.app.port::<dyn Repository<OutboxEntry>>().unwrap();
    let at = rsh_publish::Timestamp::now(h.env.as_ref());
    for id in ["unreadable", "readable"] {
        let e = OutboxEntry::new(id.into(), id.into(), "alert.raised".into(), "{}".into(), at);
        queue.insert(id, e).await.unwrap();
    }
    let state = backend.shared().state().clone();
    let page = state
        .list_rows(Setting::TABLE, &StateQuery::new(100))
        .await
        .unwrap();
    let row = page
        .rows
        .iter()
        .find(|r| matches!(&r.values[0], SqlValue::Text(k) if k.ends_with("/unreadable")))
        .unwrap();
    let mut values = row.values.clone();
    let SqlValue::Json(entry) = &mut values[1] else {
        panic!("a record is JSON");
    };
    entry["dead"] = json!("a_reason_of_a_later_version");
    let mut cs = ChangeSet::new("test");
    cs.ops.push(Op::Update {
        table: Setting::TABLE,
        id: row.id,
        expected_revision: row.meta.revision,
        values,
    });
    state.apply(&cs).await.unwrap();
    assert!(queue.scan(10).await.is_err());
    // Its subscription is gone: it was looked at, and discarded.
    let outbound = h.app.port::<Outbound>().unwrap();
    let pass = outbound.outbox().run_once().await.unwrap();
    assert_eq!(pass.discarded, 1);
}

/// An alert row a later version wrote does not hold back the alerts after it.
#[tokio::test]
async fn a_row_that_cannot_be_read_does_not_stop_the_others() {
    let w = written().await;
    w.alert("before", Timestamp::now(w.h.env.as_ref())).await;
    let state = w.backend.shared().state().clone();
    let page = state
        .list_rows(AlertDetails::TABLE, &StateQuery::new(10))
        .await
        .unwrap();
    let mut values = page.rows[0].values.clone();
    let source = AlertDetails::TABLE
        .columns
        .iter()
        .position(|c| c.name == "source_ip")
        .unwrap();
    // A network where one address is expected.
    values[source] = SqlValue::Inet("198.51.100.0/24".parse().unwrap());
    let mut cs = ChangeSet::new("test");
    cs.ops.push(Op::Insert {
        table: AlertDetails::TABLE,
        id: AlertId::generate(w.h.env.as_ref()).uuid(),
        values,
    });
    state.apply(&cs).await.unwrap();
    w.tick(Duration::from_secs(5));
    w.alert("after", Timestamp::now(w.h.env.as_ref())).await;
    assert_eq!(titles(w.announced().await), ["after", "before"]);
    assert!(w.announced().await.is_empty());
}

/// Who subscribes after everybody else left is a new subscriber.
#[tokio::test]
async fn who_comes_after_everybody_left_gets_no_history() {
    let w = unsubscribed().await;
    let url = "https://soar.example.test/in";
    let (id, _) = subscribe(&w.h, url, &["alert.raised"]).await;
    assert!(w.announced().await.is_empty());
    let ada = w.h.token("ada", &["admin"]);
    let path = format!("/api/v1/webhooks/{id}");
    let tag = w.h.get(&path, &ada).await.etag();
    let r =
        w.h.call_with(
            Method::DELETE,
            &path,
            Some(&ada),
            None,
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    w.tick(watch::LOOKBACK + Duration::from_secs(60));
    assert!(w.announced().await.is_empty());
    w.alert("nobody listens", Timestamp::now(w.h.env.as_ref()))
        .await;
    w.tick(Duration::from_secs(5));
    subscribe(&w.h, url, &["alert.raised"]).await;
    assert!(w.announced().await.is_empty());
    w.tick(Duration::from_secs(5));
    w.alert("somebody does", Timestamp::now(w.h.env.as_ref()))
        .await;
    assert_eq!(titles(w.announced().await), ["somebody does"]);
}

/// More rows of one instant than are remembered: each is announced once.
#[tokio::test]
async fn more_rows_at_one_instant_than_are_remembered_are_announced_once() {
    let w = written().await;
    for i in 0..5_600 {
        w.alert(&format!("{i:04}"), Timestamp::now(w.h.env.as_ref()))
            .await;
    }
    let mut got = Vec::new();
    for _ in 0..14 {
        got.extend(titles(w.announced().await));
    }
    assert_eq!(got.len(), 5_600);
    got.sort();
    got.dedup();
    assert_eq!(got.len(), 5_600);
    let cursors =
        w.h.app
            .port::<dyn Repository<watch::WatchCursor>>()
            .unwrap();
    let (_, cursor) = cursors.scan(1).await.unwrap().remove(0);
    assert!(cursor.value.seen.len() <= 5_000);
}

/// Rows dated ahead that are there when somebody subscribes are history like the others, and
/// more of them than are remembered do not hide what is written on time.
#[tokio::test]
async fn a_writer_far_ahead_hides_nothing_and_leaves_no_history() {
    let w = unsubscribed().await;
    let day = Duration::from_secs(86_400);
    *w.clock.at.lock() += day;
    w.alert("old", Timestamp::now(w.h.env.as_ref())).await;
    *w.clock.at.lock() -= day;
    subscribe(&w.h, "https://soar.example.test/in", &["alert.raised"]).await;
    assert!(w.announced().await.is_empty());
    w.tick(Duration::from_secs(5));
    *w.clock.at.lock() += day;
    for i in 0..5_100 {
        w.alert(&format!("ahead {i}"), Timestamp::now(w.h.env.as_ref()))
            .await;
    }
    *w.clock.at.lock() -= day;
    // Some at once, the others when their time comes; nothing twice.
    let mut ahead = Vec::new();
    for _ in 0..8 {
        ahead.extend(titles(w.announced().await));
    }
    assert!((1..5_100).contains(&ahead.len()), "{}", ahead.len());
    w.tick(Duration::from_secs(5));
    w.alert("on time", Timestamp::now(w.h.env.as_ref())).await;
    assert_eq!(titles(w.announced().await), ["on time"]);
    w.tick(day);
    for _ in 0..8 {
        ahead.extend(titles(w.announced().await));
    }
    ahead.sort();
    assert_eq!(ahead.len(), 5_100);
    ahead.dedup();
    assert_eq!(ahead.len(), 5_100);
}

/// The alerts raised because a delivery was given up.
async fn give_ups(h: &Harness) -> Vec<Value> {
    let ann = h.token("ann", &["analyst"]);
    let r = h.get("/api/v1/alerts?limit=100", &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["rule"] == "delivery.dead_letter")
        .cloned()
        .collect()
}

/// A delivery given up is announced through the alert path, once per destination and day;
/// the announcement of that alert, given up in its turn, raises no further one.
#[tokio::test]
async fn a_delivery_given_up_raises_an_alert() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(false))).await;
    let (gone, _) = subscribe(&h, &net.url("hooks.zz", "/gone"), &["ping"]).await;
    let (down, _) = subscribe(&h, &net.url("inside.zz", "/"), &["alert.raised"]).await;
    look(&h).await;
    for _ in 0..2 {
        net.receiver.answers.lock().push_back(410);
        ping(&h, &gone).await;
        assert_eq!(send(&h).await.dead, 1);
        let raised = give_ups(&h).await;
        assert_eq!(raised.len(), 1, "{raised:?}");
        assert_eq!(raised[0]["severity"], "high");
        assert!(
            raised[0]["title"].as_str().unwrap().contains(&gone),
            "{raised:?}"
        );
    }
    // The alert goes to who listens for alerts; that delivery fails too, and ends it.
    h.env.advance(Duration::from_secs(5));
    assert_eq!(look(&h).await.queued, 1);
    h.env.advance(Duration::from_secs(1));
    assert_eq!(send(&h).await.dead, 1);
    let dead = deliveries(&h, &format!("?q=destination:{down}")).await;
    assert_eq!(dead.len(), 1, "{dead:?}");
    assert_eq!(give_ups(&h).await.len(), 1);
}

/// An alert raised earlier in the day for the same receiver stands for no kill switch: each
/// one that could not be told raises its own critical alert, whichever was given up first.
#[tokio::test]
async fn every_kill_switch_that_could_not_be_told_raises_its_own_alert() {
    for report_first in [true, false] {
        let net = network().await;
        let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(true))).await;
        let ann = h.token("ann", &["analyst"]);
        let report = async || {
            let payload = serde_json::from_value(json!({
                "event": "report.ready", "at": now(&h),
                "report_id": rsh_api::ids::ReportId::generate(h.env.as_ref()),
                "schedule_id": rsh_api::ids::ReportScheduleId::generate(h.env.as_ref()),
                "kind": "weekly_soc_digest", "format": "html", "recipients": [],
                "period": {"from": now(&h), "to": now(&h)},
            }))
            .unwrap();
            net.receiver.answers.lock().push_back(410);
            h.app
                .port::<dyn ReportNotifier>()
                .unwrap()
                .report_ready(payload)
                .await
                .unwrap();
            assert_eq!(send(&h).await.dead, 1);
        };
        let engage = async |scope: &str| {
            net.receiver.answers.lock().push_back(410);
            let r = h
                .post(
                    "/api/v1/kill-switches",
                    &ann,
                    json!({"scope": scope, "reason": "INC-9"}),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
            assert_eq!(send(&h).await.dead, 1);
            r.json["id"].as_str().unwrap().to_owned()
        };
        if report_first {
            report().await;
        }
        let switches = [engage("twin_farm").await, engage("global").await];
        if !report_first {
            report().await;
        }
        let raised = give_ups(&h).await;
        assert_eq!(raised.len(), 3, "{raised:?}");
        for id in &switches {
            assert!(
                raised.iter().any(|a| a["severity"] == "critical"
                    && a["title"].as_str().unwrap().contains(id)
                    && a["title"].as_str().unwrap().contains("engaged")),
                "{id}: {raised:?}"
            );
        }
        let other: Vec<&Value> = raised.iter().filter(|a| a["severity"] == "high").collect();
        assert_eq!(other.len(), 1, "{raised:?}");
        assert!(other[0]["title"].as_str().unwrap().contains("report.ready"));
    }
}

/// A kill switch says whether its notification arrived, and one that did not is an alert.
#[tokio::test]
async fn a_kill_switch_says_whether_its_notification_arrived() {
    let net = network().await;
    let h = Harness::build(relaxed(), |b| b.with_delivery(net.delivery(true))).await;
    let ann = h.token("ann", &["analyst"]);
    let engage = async |scope: &str| {
        let r = h
            .post(
                "/api/v1/kill-switches",
                &ann,
                json!({"scope": scope, "reason": "INC-9"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        h.contract().check("engageKillSwitch", &r);
        assert_eq!(r.json["notification"]["state"], "queued", "{}", r.text());
        assert_eq!(r.json["notification"]["of"], "engaged");
        r.json["id"].as_str().unwrap().to_owned()
    };
    let notification = async |id: &str| {
        let r = h.get(&format!("/api/v1/kill-switches/{id}"), &ann).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        h.contract().check("getKillSwitch", &r);
        r.json["notification"].clone()
    };
    let told = engage("twin_farm").await;
    assert_eq!(send(&h).await.sent, 1);
    let shown = notification(&told).await;
    assert_eq!(shown["state"], "delivered", "{shown}");
    assert_eq!(shown["of"], "engaged");
    assert!(give_ups(&h).await.is_empty());

    net.receiver.answers.lock().push_back(410);
    let untold = engage("global").await;
    assert_eq!(send(&h).await.dead, 1);
    let shown = notification(&untold).await;
    assert_eq!(shown["state"], "given_up", "{shown}");
    assert!(shown["detail"].is_string(), "{shown}");
    assert_eq!(notification(&told).await["state"], "delivered");
    let raised = give_ups(&h).await;
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(raised[0]["severity"], "critical", "{raised:?}");
}
