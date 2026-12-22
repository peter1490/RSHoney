//! The audit log forwarded to the integrations that ask for it: over HTTPS to a local
//! receiver and over syslog TLS, at least once, resumed from a cursor, only to addresses
//! delivery may reach.

use super::common;
use super::delivery::network;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, relaxed};
use http::StatusCode;
use parking_lot::Mutex;
use rsh_api::backend::StoreBackend;
use rsh_api::backend::audit_forward::{AuditCursor, AuditDestinations, StoreAuditForwarder};
use rsh_api::backend::lease::{Lease, LeaseRecord};
use rsh_api::modules::admin::integrations::AuditForwarder;
use rsh_api::store::Repository;
use rsh_base::{Env, TestEnv};
use rsh_publish::egress::EgressPolicy;
use rsh_publish::net::Cidr;
use rsh_publish::sink::http::TlsTrust;
use rsh_publish::sink::syslog::{parse_octet_counted, parse_sd_params};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

const INT: &str = "/api/v1/admin/integrations";
const TOKEN: &str = "hec-TOKEN-0123456789";

struct World {
    env: Arc<TestEnv>,
    h: Harness,
    forwarder: Arc<StoreAuditForwarder>,
}

/// An application on the store doubles whose forwarder reaches destinations through `out`.
async fn world(out: AuditDestinations) -> World {
    let env = Arc::new(TestEnv::new(common::START, 21));
    let backend = Arc::new(StoreBackend::memory(env.clone()));
    let forwarder = Arc::new(StoreAuditForwarder::new(
        backend.audit_log().clone(),
        out,
        env.clone(),
    ));
    let port = forwarder.clone();
    let h = Harness::build_on(backend, relaxed(), move |b| {
        b.with_port::<dyn AuditForwarder>(port)
    })
    .await;
    World { env, h, forwarder }
}

impl World {
    fn lease(&self) -> Lease {
        let repo = self.h.app.port::<dyn Repository<LeaseRecord>>().unwrap();
        Lease::new(repo, "audit_forward", self.env.as_ref())
    }

    async fn pass(&self, lease: &Lease) -> (u64, usize) {
        let p = self.forwarder.pass(self.h.app.state(), lease).await;
        (p.sent, p.failed)
    }

    async fn integration(&self, endpoint: &str, secrets: Value) -> String {
        let admin = self.h.token("ada", &["admin"]);
        let r = self
            .h
            .post(
                INT,
                &admin,
                json!({"name": format!("SIEM {endpoint}"), "kind": "siem", "endpoint": endpoint,
                       "forward_audit": true, "secrets": secrets}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        r.json["id"].as_str().unwrap().to_owned()
    }

    /// An audited action, so that there is something new to send.
    async fn act(&self, name: &str) {
        let admin = self.h.token("ada", &["admin"]);
        let r = self
            .h
            .post(INT, &admin, json!({"name": name, "kind": "soar"}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }

    async fn cursor(&self, id: &str) -> AuditCursor {
        let repo = self.h.app.port::<dyn Repository<AuditCursor>>().unwrap();
        repo.get(id).await.unwrap().unwrap().value
    }
}

fn lines(body: &[u8]) -> Vec<Value> {
    std::str::from_utf8(body)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The records follow each other: every sequence number once, each carrying the hash before.
fn chained(records: &[Value], mut seq: u64, mut hash: String) -> (u64, String) {
    for r in records {
        seq += 1;
        assert_eq!(r["seq"].as_u64(), Some(seq), "{r}");
        assert_eq!(r["prev_hash"].as_str(), Some(hash.as_str()), "{r}");
        hash = r["hash"].as_str().unwrap().to_owned();
    }
    (seq, hash)
}

fn zero() -> String {
    "0".repeat(64)
}

#[tokio::test]
async fn https_receivers_get_the_chain_at_least_once_from_where_they_stand() {
    let net = network().await;
    let out = AuditDestinations {
        https: net.delivery(false).client,
        policy: EgressPolicy::default(),
        trust: TlsTrust::default(),
    };
    let w = world(out).await;
    let id = w
        .integration(&net.url("hooks.zz", "/audit"), json!({"token": TOKEN}))
        .await;
    let lease = w.lease();
    let (sent, failed) = w.pass(&lease).await;
    assert!(sent >= 1 && failed == 0, "{sent} {failed}");
    let got = net.receiver.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].path, "/audit");
    assert_eq!(got[0].header("content-type"), "application/x-ndjson");
    assert_eq!(got[0].header("authorization"), format!("Bearer {TOKEN}"));
    let records = lines(&got[0].body);
    let (seq, hash) = chained(&records, 0, zero());
    assert_eq!(got[0].header("x-audit-last-seq"), seq.to_string());
    assert!(
        records
            .iter()
            .any(|r| r["action"] == "createIntegration" && r["object"]["id"] == id.as_str())
    );
    assert!(!String::from_utf8_lossy(&got[0].body).contains(TOKEN));

    // Nothing new, nothing sent.
    assert_eq!(w.pass(&lease).await, (0, 0));
    assert!(net.receiver.take().is_empty());
    // Another process leaves it to the holder.
    w.act("one").await;
    assert_eq!(w.pass(&w.lease()).await, (0, 0));

    // A receiver that fails gets the same records again, after a pause.
    net.receiver.answers.lock().push_back(503);
    assert_eq!(w.pass(&lease).await, (0, 1));
    let refused = net.receiver.take();
    let cursor = w.cursor(&id).await;
    assert_eq!(cursor.seq, seq, "not moved");
    assert!(cursor.problem.is_some(), "{cursor:?}");
    assert_eq!(w.pass(&lease).await, (0, 0), "backing off");
    w.env.advance(Duration::from_secs(3));
    let (sent, failed) = w.pass(&lease).await;
    assert!(sent >= 1 && failed == 0);
    let again = net.receiver.take();
    assert_eq!(again[0].body, refused[0].body);
    let (next, _) = chained(&lines(&again[0].body), seq, hash);
    let cursor = w.cursor(&id).await;
    assert_eq!(
        (cursor.seq, cursor.failures, cursor.problem),
        (next, 0, None)
    );
}

#[tokio::test]
async fn nothing_goes_where_delivery_may_not_and_a_destination_is_required() {
    let net = network().await;
    let out = AuditDestinations {
        https: net.delivery(false).client,
        policy: EgressPolicy::default(),
        trust: TlsTrust::default(),
    };
    let w = world(out).await;
    let inside = w.integration("https://inside.zz/in", json!({})).await;
    let loopback = w.integration("tls://127.0.0.1:1", json!({})).await;
    let lease = w.lease();
    assert_eq!(w.pass(&lease).await, (0, 2));
    assert!(net.receiver.take().is_empty());
    for id in [inside, loopback] {
        let c = w.cursor(&id).await;
        assert_eq!(c.seq, 0);
        assert!(c.problem.unwrap().contains("not sent"), "{id}");
    }

    let admin = w.h.token("ada", &["admin"]);
    let r =
        w.h.post(
            INT,
            &admin,
            json!({"name": "nowhere", "kind": "siem", "forward_audit": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
}

/// A TLS collector on loopback, keeping what is written to it.
async fn collector() -> (u16, String, Arc<Mutex<Vec<u8>>>) {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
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
    let port = tcp.local_addr().unwrap().port();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let into = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            let Ok(mut s) = tls.accept(stream).await else {
                continue;
            };
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = s.read(&mut buf).await {
                into.lock().extend_from_slice(&buf[..n]);
            }
        }
    });
    (port, ck.cert.pem(), seen)
}

#[tokio::test]
async fn syslog_receivers_get_one_rfc5424_message_a_record_over_tls() {
    let (port, pem, seen) = collector().await;
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 22));
    let policy = EgressPolicy::default().allow(Cidr::parse("127.0.0.0/8").unwrap());
    let trust = TlsTrust {
        builtin_roots: false,
        extra_root_pems: vec![pem],
    };
    let https = rsh_publish::egress::GuardedHttps::new(
        policy.clone(),
        Arc::new(rsh_publish::egress::SystemResolver),
        rsh_publish::sink::http::HttpConfig::default(),
        env,
    )
    .unwrap();
    let w = world(AuditDestinations {
        https: Arc::new(https),
        policy,
        trust,
    })
    .await;
    let id = w
        .integration(&format!("tls://127.0.0.1:{port}"), json!({}))
        .await;
    let lease = w.lease();
    let (sent, failed) = w.pass(&lease).await;
    assert_eq!(failed, 0, "{:?}", w.cursor(&id).await);
    let mut messages = Vec::new();
    for _ in 0..200 {
        let got = seen.lock().clone();
        messages = parse_octet_counted(&got).unwrap().0;
        if messages.len() as u64 >= sent {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(messages.len() as u64, sent);
    let mut previous = zero();
    for (i, m) in messages.iter().enumerate() {
        // <13 * 8 + 6>: facility "log audit", informational.
        assert!(m.starts_with("<110>1 "), "{m}");
        let (sd_id, params) = parse_sd_params(m).unwrap();
        assert_eq!(sd_id, "audit@32473");
        assert_eq!(params["seq"], (i + 1).to_string());
        assert_eq!(params["prev_hash"], previous);
        previous = params["hash"].clone();
        let record: Value = serde_json::from_str(&m[m.find(" {").unwrap() + 1..]).unwrap();
        assert_eq!(record["hash"], params["hash"].as_str());
    }
}
