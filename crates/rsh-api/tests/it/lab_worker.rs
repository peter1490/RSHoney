//! `rsh-lab serve` against the real routes: the worker takes a job from this API over
//! loopback HTTP, does it in this checkout, and the result is read back where the console
//! reads it. Runs on the store adapters only (the lab ports are theirs).
//!
//! The replay against a reference needs Docker and the pinned images, and skips without them.
//! It starts its own containers, with no network, and never touches a lab stack.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::Method;
use rsh_api::backend::StoreBackend;
use rsh_api::config::ApiConfig;
use rsh_api::error::ApiError;
use rsh_api::ids::{LabReplayId, MissId};
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::profiles::lab::model::{DriftSummary, LabQueueJob, LabSessionRecord};
use rsh_api::modules::profiles::model::{DiffReport, LabJob, Miss, Scorecard};
use rsh_api::modules::profiles::ports::FidelityLab;
use rsh_api::modules::sessions::model::record_from_events;
use rsh_api::store::{Keyed, MemoryRepository, Repository, StoreError, Versioned};
use rsh_base::{BoxFuture, ConnInfo, SystemEnv, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::ports::ObjectStore;
use rsh_core::{ProfileRef, SessionId, Sha256Digest, Timestamp, TransactionId};
use rsh_lab::runner::client::Token;
use rsh_lab::runner::{Done, Options, Worker};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::common::{self, Harness, Resp};

fn checkout() -> PathBuf {
    std::fs::canonicalize(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

/// One test with containers at a time: each requires that this checkout leaves none behind.
static CONTAINERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Fx {
    h: Harness,
    server: String,
    token: String,
    /// Holds `deception`: asks for replays.
    dee: String,
}

async fn setup() -> Fx {
    let h = Harness::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let router = h.app.router();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let adm = h.token("adm", &["admin"]);
    let r = h
        .post("/api/v1/lab/workers", &adm, json!({"name": "lab-1"}))
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let token = r.json["token"].as_str().unwrap().to_owned();
    let dee = h.token("dee", &["deception"]);
    Fx {
        h,
        server,
        token,
        dee,
    }
}

/// Records a miss of `nginx@1.30.9` whose stored request is `request`.
async fn record_miss(h: &Harness, request: &[u8]) -> String {
    let sha256 = Sha256Digest::of(request);
    let objects = h.app.port::<dyn ObjectStore>().unwrap();
    objects.put(Bytes::copy_from_slice(request)).await.unwrap();
    let id = MissId::generate(&TestEnv::new(common::START, 4242)).to_string();
    let miss: Miss = serde_json::from_value(json!({
        "id": id,
        "profile": "nginx@1.30.9",
        "reason": "no_route",
        "basis": "none",
        "first_seen": "2025-12-31T23:00:00Z",
        "last_seen": "2025-12-31T23:30:00Z",
        "count": 3,
        "request": {"protocol": "http", "request_sha256": sha256.to_hex()},
        "status": "open",
    }))
    .unwrap();
    let misses = h.app.port::<dyn Repository<Miss>>().unwrap();
    misses.insert(&id, miss).await.unwrap();
    id
}

impl Fx {
    /// A recorded miss with a replay queued.
    async fn queued_miss(&self, request: &[u8]) -> String {
        let id = record_miss(&self.h, request).await;
        let r = self
            .h
            .post(&format!("/api/v1/misses/{id}/replay"), &self.dee, json!({}))
            .await;
        assert_eq!(r.status, 202, "{}", r.text());
        id
    }

    async fn run_worker(&self) -> Option<Done> {
        let options = Options::new(&self.server, Token::new(&self.token).unwrap(), checkout());
        let worker = Worker::new(options, Arc::new(SystemEnv::new())).unwrap();
        worker.run_once().await.unwrap()
    }

    async fn miss(&self, id: &str) -> Value {
        let r = self
            .h
            .get(&format!("/api/v1/misses?q=id:{id}"), &self.dee)
            .await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.json["items"][0].clone()
    }
}

/// A session of one request per row (request digest, response digest) in the events store, as
/// the pipeline leaves it.
async fn a_session(h: &Harness, rows: &[(Option<&str>, Option<&str>)]) -> (SessionId, Vec<String>) {
    let ids = TestEnv::new(common::START, 777);
    let session = SessionId::generate(&ids);
    let mut transactions = Vec::new();
    let events = rows
        .iter()
        .zip(0..)
        .map(|((request, response), at)| {
            let at = Timestamp::from_unix_seconds(common::START as i64 - 60 + at).unwrap();
            let mut e = Event::new(at, Dataset::Http);
            let mut conn = ConnInfo::for_test();
            conn.session_id = session.to_string();
            e.set_conn(&conn);
            let mut doc = serde_json::to_value(&e).unwrap();
            doc["network"]["protocol"] = json!("http");
            doc["rshoney"]["decoy"]["profile"] = json!("nginx@1.30.9");
            doc["rshoney"]["capture"] = json!({
                "request_sha256": request,
                "request_form": "exact",
                "request_truncated": false,
                "response_body_sha256": response,
            });
            let e: Event = serde_json::from_value(doc).expect("event shape");
            let id = TransactionId::generate(&ids);
            transactions.push(id.to_string());
            (id, e)
        })
        .collect();
    let record = record_from_events(session, events).unwrap();
    common::insert_events(h.backend().unwrap().events().as_ref(), &record).await;
    (session, transactions)
}

impl Fx {
    async fn replay_session(&self, session: SessionId) -> Resp {
        self.h
            .post(
                &format!("/api/v1/sessions/{session}/actions/replay_in_lab"),
                &self.dee,
                json!({}),
            )
            .await
    }

    /// The replays the session page shows.
    async fn replays_of(&self, session: SessionId) -> Value {
        let r = self
            .h
            .get(&format!("/api/v1/sessions/{session}/lab"), &self.dee)
            .await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.json["replays"].clone()
    }

    async fn cancel(&self, token: &str, job: &str) -> Resp {
        self.h
            .call(
                Method::DELETE,
                &format!("/api/v1/lab/jobs/{job}"),
                Some(token),
                None,
            )
            .await
    }

    async fn jobs(&self, token: &str) -> Vec<Value> {
        let r = self.h.get("/api/v1/lab/jobs", token).await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.json["items"].as_array().unwrap().clone()
    }

    async fn sweep(&self) {
        rsh_api::modules::profiles::lab::sweep(self.h.app.state())
            .await
            .unwrap();
    }

    /// The kinds a claim of `key` would find work for.
    async fn waiting(&self, key: &str) -> Value {
        let r = self.h.get("/api/v1/lab/worker/waiting", key).await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.json["kinds"].clone()
    }

    /// Records of `action` in the audit log.
    fn audited(&self, action: &str) -> usize {
        let records = self.h.audit.records();
        records.iter().filter(|r| r.action == action).count()
    }

    /// A call of the worker routes with `key`.
    async fn worker(&self, key: &str, path: &str, body: Value) -> Resp {
        self.h
            .post(&format!("/api/v1/lab/worker/{path}"), key, body)
            .await
    }

    async fn new_key(&self, name: &str) -> (String, String) {
        let adm = self.h.token("adm", &["admin"]);
        let r = self
            .h
            .post("/api/v1/lab/workers", &adm, json!({"name": name}))
            .await;
        assert_eq!(r.status, 201, "{}", r.text());
        (
            r.json["worker"]["id"].as_str().unwrap().to_owned(),
            r.json["token"].as_str().unwrap().to_owned(),
        )
    }
}

#[tokio::test]
async fn without_a_worker_key_nothing_waits_for_a_worker() {
    let h = Harness::new().await;
    let dee = h.token("dee", &["deception"]);
    let id = record_miss(&h, b"GET / HTTP/1.1\r\n\r\n").await;
    let r = h
        .post(&format!("/api/v1/misses/{id}/replay"), &dee, json!({}))
        .await;
    assert_eq!(r.code(), "not_configured", "{}", r.text());
    let r = h.get(&format!("/api/v1/misses?q=id:{id}"), &dee).await;
    assert_eq!(r.json["items"][0]["status"], "open", "{}", r.text());
    assert_eq!(r.json["items"][0]["replays"], json!([]));
    let digest = "ab".repeat(32);
    common::seed_profile_version(&h, &dee, "nginx@1.30.9", &digest, "development").await;
    let r = h
        .post(
            "/api/v1/profiles/nginx/lab-jobs",
            &dee,
            json!({"version": "1.30.9", "kind": "score"}),
        )
        .await;
    assert_eq!(r.code(), "not_configured", "{}", r.text());
    let r = h.get("/api/v1/lab/jobs", &dee).await;
    assert_eq!(r.json["items"], json!([]), "{}", r.text());
}

#[tokio::test]
async fn the_worker_routes_hold_their_leases_and_bounds() {
    let fx = setup().await;
    let first = fx.token.clone();
    let (second_id, second) = fx.new_key("lab-2").await;
    let request = b"GET / HTTP/1.1\r\n\r\n";
    let miss = fx.queued_miss(request).await;

    // A person is not a worker, and a worker is nothing else.
    let r = fx.worker(&fx.dee, "claim", json!({})).await;
    assert_eq!(r.status, 401, "{}", r.text());
    for path in ["/api/v1/misses", "/api/v1/lab/jobs", "/api/v1/sessions"] {
        let r = fx.h.get(path, &first).await;
        assert!(
            matches!(r.status.as_u16(), 401 | 403),
            "{path}: {}",
            r.text()
        );
    }

    let r = fx.h.get("/api/v1/lab/worker/waiting", &fx.dee).await;
    assert_eq!(r.status, 401, "{}", r.text());

    // Looking for work changes nothing and leaves no record.
    let records = fx.h.audit.records().len();
    assert_eq!(fx.waiting(&first).await, json!(["miss_replay"]));
    assert_eq!(fx.h.audit.records().len(), records);

    // One job, one holder.
    let r = fx
        .worker(&first, "claim", json!({"lease_seconds": 60}))
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let job = r.json["job"]["id"].as_str().unwrap().to_owned();
    let lease = r.json["job"]["lease"].as_str().unwrap().to_owned();
    assert_eq!(r.json["job"]["attempt"], 1);
    assert_eq!(fx.waiting(&second).await, json!([]));
    // A claim is on the record, also one that finds nothing.
    let r = fx.worker(&second, "claim", json!({})).await;
    assert_eq!(r.json, json!({}), "{}", r.text());
    assert_eq!(fx.audited("lab.job.claim"), 2);
    let r = fx.worker(&first, "claim", json!({})).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    let beat = format!("jobs/{job}/heartbeat");
    let r = fx.worker(&first, &beat, json!({"lease": "guess"})).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    let r = fx.worker(&second, &beat, json!({"lease": lease})).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    let renewals = fx.audited("lab.job.renew");
    let r = fx.worker(&first, &beat, json!({"lease": lease})).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(fx.audited("lab.job.renew"), renewals + 1);

    // Only what the job names, and only so much of it.
    let inputs = format!("jobs/{job}/inputs");
    let other =
        fx.h.app
            .port::<dyn ObjectStore>()
            .unwrap()
            .put(Bytes::from_static(b"another object"))
            .await
            .unwrap();
    let r = fx
        .worker(
            &first,
            &inputs,
            json!({"lease": lease, "sha256": other.sha256.to_hex()}),
        )
        .await;
    assert_eq!(r.status, 404, "{}", r.text());
    let named = Sha256Digest::of(request).to_hex();
    let r = fx
        .worker(&first, &inputs, json!({"lease": lease, "sha256": named}))
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.json["data_b64"], STANDARD.encode(request));
    let artifacts = format!("jobs/{job}/artifacts");
    let too_long = STANDARD.encode(vec![b'x'; 64 * 1024 + 1]);
    let r = fx
        .worker(
            &first,
            &artifacts,
            json!({"lease": lease, "data_b64": too_long}),
        )
        .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());

    // A result is checked against its job.
    let result = format!("jobs/{job}/result");
    let provenance = json!({
        "reference": "nginx-1.30.9", "image": "nginx",
        "image_digest": format!("sha256:{}", "00".repeat(32)),
        "capture_ids": ["c1"], "corpora": [],
    });
    let report = |kind: &str, response: Value| {
        json!({"lease": lease, "report": {
            "kind": kind, "provenance": provenance, "responses": [response],
        }})
    };
    let honest = json!({"length": 0});
    let r = fx
        .worker(&first, &result, report("session_replay", honest.clone()))
        .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    let never_uploaded = json!({"length": 3, "response_sha256": other.sha256.to_hex()});
    let r = fx
        .worker(&first, &result, report("miss_replay", never_uploaded))
        .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    let r = fx
        .worker(
            &first,
            &result,
            report("miss_replay", json!({"length": 0, "approved": true})),
        )
        .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());

    // A lease that lapsed is gone: another worker takes the job, the first is refused.
    fx.h.env.advance(Duration::from_secs(61));
    assert_eq!(fx.waiting(&second).await, json!(["miss_replay"]));
    let r = fx.worker(&first, &beat, json!({"lease": lease})).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    let r = fx.worker(&second, "claim", json!({})).await;
    assert_eq!(r.json["job"]["attempt"], 2, "{}", r.text());
    let lease_2 = r.json["job"]["lease"].as_str().unwrap().to_owned();
    let r = fx
        .worker(&first, &result, report("miss_replay", honest))
        .await;
    assert_eq!(r.code(), "conflict", "{}", r.text());

    // Three tries, then it has failed, and the miss says so.
    let failed = |lease: &str| {
        json!({"lease": lease, "report": {
            "kind": "failed", "reason": "the reference was busy", "retryable": true,
        }})
    };
    let r = fx.worker(&second, &result, failed(&lease_2)).await;
    assert_eq!(r.json["state"], "queued", "{}", r.text());
    assert_eq!(fx.miss(&miss).await["replays"][0]["state"], "queued");
    // Not at once: whatever was busy gets time to stop being so.
    fx.h.env.advance(Duration::from_secs(1799));
    assert_eq!(fx.waiting(&second).await, json!([]));
    let r = fx.worker(&second, "claim", json!({})).await;
    assert_eq!(r.json, json!({}), "{}", r.text());
    fx.h.env.advance(Duration::from_secs(1));
    let r = fx.worker(&second, "claim", json!({})).await;
    assert_eq!(r.json["job"]["attempt"], 3, "{}", r.text());
    let lease_3 = r.json["job"]["lease"].as_str().unwrap().to_owned();
    let r = fx.worker(&second, &result, failed(&lease_3)).await;
    assert_eq!(r.json["state"], "failed", "{}", r.text());
    assert_eq!(fx.miss(&miss).await["replays"][0]["state"], "failed");
    assert_eq!(fx.waiting(&second).await, json!([]));
    let r = fx.worker(&second, "claim", json!({})).await;
    assert_eq!(r.json, json!({}), "{}", r.text());

    // A revoked key is nothing.
    let adm = fx.h.token("adm", &["admin"]);
    let r =
        fx.h.call(
            Method::DELETE,
            &format!("/api/v1/lab/workers/{second_id}"),
            Some(&adm),
            None,
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text());
    let r = fx.worker(&second, "claim", json!({})).await;
    assert_eq!(r.status, 401, "{}", r.text());
}

fn job_dir(job: &str) -> PathBuf {
    checkout().join("lab/out/runner/jobs").join(job)
}

#[tokio::test]
async fn a_miss_that_kept_only_its_body_is_refused() {
    let fx = setup().await;
    assert!(fx.run_worker().await.is_none(), "nothing queued yet");
    let id = fx.queued_miss(b"username=admin&password=hunter2").await;
    let done = fx.run_worker().await.expect("a job");
    assert_eq!(done.state, "failed", "{done:?}");
    let miss = fx.miss(&id).await;
    assert_eq!(miss["replays"][0]["state"], "failed", "{miss}");
    assert!(
        miss["replays"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("request line"),
        "{miss}"
    );
    assert_eq!(miss["status"], "open");
    assert!(miss.get("proposed").is_none(), "{miss}");
    assert!(fx.run_worker().await.is_none(), "not tried again");
    let _ = std::fs::remove_dir_all(job_dir(&done.job));
}

/// The Docker daemon answers and holds `image`.
fn has_image(image: &str) -> bool {
    Command::new("docker")
        .args(["image", "inspect", image])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[tokio::test]
async fn a_session_is_replayed_against_its_reference() {
    if !has_image(NGINX) || !has_image(rsh_lab::isolation::RELAY_IMAGE) {
        eprintln!("skipped: needs Docker with the nginx 1.30.9 and relay images");
        return;
    }
    let _one = CONTAINERS.lock().await;
    let fx = setup().await;
    let objects = fx.h.app.port::<dyn ObjectStore>().unwrap();
    let request = b"GET /robots.txt HTTP/1.1\r\nHost: www.northwind-trading.example\r\n\
                    Connection: close\r\n\r\n";
    // What a decoy that is not quite nginx answered, and a request of which only the body
    // was kept.
    let decoy = b"HTTP/1.1 200 OK\r\nServer: nginx/9.9.9\r\nContent-Length: 0\r\n\r\n";
    let mut digests = Vec::new();
    for bytes in [&request[..], &decoy[..], &b"a=1"[..]] {
        let stored = objects.put(Bytes::copy_from_slice(bytes)).await.unwrap();
        digests.push(stored.sha256.to_hex());
    }
    // What the console does: ask the lab to replay a session of the events store.
    let (session, transactions) = a_session(
        &fx.h,
        &[
            (Some(&digests[0]), Some(&digests[1])),
            (Some(&digests[2]), None),
            (None, None),
        ],
    )
    .await;
    let r = fx.replay_session(session).await;
    assert_eq!(r.status, 202, "{}", r.text());

    let done = fx.run_worker().await.expect("a job");
    assert_eq!(done.state, "done", "{done:?}");
    let records = fx.h.app.port::<dyn Repository<LabSessionRecord>>().unwrap();
    let record = records
        .get(&session.to_string())
        .await
        .unwrap()
        .expect("the session has lab evidence")
        .value;
    let record = serde_json::to_value(record).unwrap();
    let reference = &record["references"][0];
    assert_eq!(reference["reference"], "nginx-1.30.9", "{record}");
    assert_eq!(reference["comparison"], "different", "{record}");
    let differences = reference["differences"].to_string();
    assert!(
        differences.contains("header Server: reference ` nginx/1.30.9` / decoy ` nginx/9.9.9`"),
        "{record}"
    );
    assert_eq!(
        record["references"].as_array().unwrap().len(),
        1,
        "{record}"
    );
    let replay = &record["replays"][0];
    assert_eq!(replay["status"], "completed", "{record}");
    assert_eq!(replay["provenance"]["reference"], "nginx-1.30.9");
    // The two requests that could not be sent say why.
    let rows = replay["transactions"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{record}");
    let why = |t: &str| {
        rows.iter()
            .find(|r| r["transaction"] == t)
            .map(|r| r["detail"].as_str().unwrap_or("").to_owned())
            .unwrap_or_default()
    };
    assert!(why(&transactions[1]).contains("request line"), "{record}");
    assert!(why(&transactions[2]).contains("not kept"), "{record}");
    assert_eq!(replay_containers(), BTreeSet::new(), "containers left over");
    let _ = std::fs::remove_dir_all(job_dir(&done.job));
}

/// Scores a published bundle and checks it for drift, each against a reference stack the
/// worker starts with `lab/up.sh` and removes. It takes minutes and needs the reference's
/// published ports, so it runs when asked for: `RSH_LAB_E2E_MEASURE=1`.
#[tokio::test]
async fn a_published_profile_is_scored_and_checked_for_drift() {
    const HTTPD: &str = "httpd:2.4.72-alpine@sha256:d56f7c9ec6781bb0b96170115dab2dc88bebfa6e24122594622af19877fc3175";
    if std::env::var_os("RSH_LAB_E2E_MEASURE").is_none() {
        eprintln!("skipped: set RSH_LAB_E2E_MEASURE=1 to run it");
        return;
    }
    if !has_image(HTTPD) || !has_image(rsh_lab::isolation::RELAY_IMAGE) {
        eprintln!("skipped: needs Docker with the httpd 2.4.72 and gateway images");
        return;
    }
    // A stack someone else started is left alone.
    if !containers_of("label=com.docker.compose.project=rshlab-httpd-2-4-72").is_empty() {
        eprintln!("skipped: the httpd 2.4.72 reference is already in use");
        return;
    }
    let _one = CONTAINERS.lock().await;
    let fx = setup().await;
    let manifest = checkout().join("profiles/apache-httpd/2.4.72/bundle/manifest.yaml");
    let digest = Sha256Digest::of(&std::fs::read(manifest).unwrap()).to_hex();
    let profile = "apache-httpd@2.4.72";
    common::seed_profile_version(&fx.h, &fx.dee, profile, &digest, "development").await;
    for body in [
        json!({"version": "2.4.72", "kind": "score"}),
        json!({"version": "2.4.72", "kind": "drift", "reference": "httpd-2.4.72"}),
    ] {
        let r =
            fx.h.post("/api/v1/profiles/apache-httpd/lab-jobs", &fx.dee, body)
                .await;
        assert_eq!(r.status, 202, "{}", r.text());
    }
    let mut options = Options::new(&fx.server, Token::new(&fx.token).unwrap(), checkout());
    options.measure_reps = Some(2);
    let worker = Worker::new(options, Arc::new(SystemEnv::new())).unwrap();
    for _ in 0..2 {
        let done = worker.run_once().await.unwrap().expect("a job");
        eprintln!("{done:?}");
        assert_eq!(done.state, "done", "{done:?}");
    }
    let r =
        fx.h.get(
            "/api/v1/profiles/apache-httpd/scorecard?version=2.4.72",
            &fx.dee,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let version = &r.json["versions"][0];
    let scorecard = &version["scorecard"];
    eprintln!("scorecard: {scorecard}\ndrift: {}", version["drift"]);
    let layer = |name: &str| {
        scorecard["layers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"] == name)
            .unwrap_or_else(|| panic!("no {name} layer: {scorecard}"))
    };
    assert_eq!(layer("timing")["state"], "not-measured");
    assert_eq!(layer("fingerprints")["state"], "not-measured");
    assert_ne!(scorecard["verdict"], "pass", "timing was not measured");
    assert_eq!(scorecard["provenance"]["reference"], "httpd-2.4.72");
    assert!(version["drift"]["compared"].as_u64().unwrap() > 100);
    assert!(
        containers_of("label=com.docker.compose.project=rshlab-httpd-2-4-72").is_empty(),
        "the reference was left running"
    );
}

fn containers_of(filter: &str) -> Vec<String> {
    let out = Command::new("docker")
        .args(["ps", "-aq", "--filter", filter])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The containers of replays left running.
fn replay_containers() -> BTreeSet<String> {
    let out = Command::new("docker")
        .args(["ps", "-a", "--filter", "name=rshlab-misses-", "--filter"])
        .arg(format!("label=rshlab.checkout={}", checkout().display()))
        .args(["--format", "{{.Names}}"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

const NGINX: &str =
    "nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce";

#[tokio::test]
async fn a_miss_is_replayed_against_its_reference() {
    if !has_image(NGINX) || !has_image(rsh_lab::isolation::RELAY_IMAGE) {
        eprintln!("skipped: needs Docker with the nginx 1.30.9 and relay images");
        return;
    }
    let _one = CONTAINERS.lock().await;
    let fx = setup().await;
    let id = fx
        .queued_miss(
            b"GET /no-such-page HTTP/1.1\r\nHost: www.northwind-trading.example\r\n\
              Connection: close\r\n\r\n",
        )
        .await;
    let done = fx.run_worker().await.expect("a job");
    assert_eq!(done.state, "done", "{done:?}");
    let miss = fx.miss(&id).await;
    let replay = &miss["replays"][0];
    assert_eq!(replay["state"], "done", "{miss}");
    assert_eq!(miss["status"], "replayed", "{miss}");
    let provenance = &replay["provenance"];
    assert_eq!(provenance["reference"], "nginx-1.30.9", "{miss}");
    assert_eq!(provenance["image"], NGINX);
    assert!(
        provenance["image_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert_eq!(provenance["capture_ids"].as_array().unwrap().len(), 1);
    assert_eq!(provenance["corpora"][0]["set"], "misses");
    // The reference's answer is in the object store, and it is nginx's.
    let answer = replay["response"]["response_sha256"]
        .as_str()
        .unwrap_or_else(|| panic!("the replay names the answer: {miss}"));
    let objects = fx.h.app.port::<dyn ObjectStore>().unwrap();
    let bytes = objects
        .get(&Sha256Digest::parse(answer).unwrap())
        .await
        .unwrap()
        .expect("the answer is kept");
    assert!(
        bytes.starts_with(b"HTTP/1.1 404 Not Found\r\nServer: nginx/1.30.9\r\n"),
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    // A candidate is never approved by the lab; without one, the reason is said.
    match miss.get("proposed") {
        Some(route) => assert_eq!(route["approved"], false, "{miss}"),
        None => assert!(
            replay["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("no candidate route:")),
            "{miss}"
        ),
    }
    eprintln!(
        "proposed: {}; detail: {}",
        miss["proposed"], replay["detail"]
    );
    assert_eq!(replay_containers(), BTreeSet::new(), "containers left over");
    let _ = std::fs::remove_dir_all(job_dir(&done.job));
}

// ---------------------------------------------------------------------------------------------
// What a worker key cannot do, and what happens when no worker answers. No Docker: the reports
// are posted to the worker routes.

/// A `sha256:` image digest as the lab writes it.
fn image_digest() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

fn provenance(reference: &str) -> Value {
    json!({"reference": reference, "image": "nginx", "image_digest": image_digest(),
           "capture_ids": ["c1"], "corpora": [{"set": "http-core", "version": 1}]})
}

/// A score or drift report: `passed` and `failed` probes, and the layers as `states`.
fn measured(
    kind: &str,
    reference: &str,
    passed: u64,
    failed: u64,
    states: &[(&str, &str)],
) -> Value {
    let total = passed + failed;
    let ratio = if total == 0 {
        0.0
    } else {
        passed as f64 / total as f64
    };
    let layers: Vec<Value> = states
        .iter()
        .map(|(name, state)| json!({"name": name, "state": state, "detail": ""}))
        .collect();
    let probes: Vec<Value> = (0..total.min(20))
        .map(|i| json!({"probe": format!("http-core/p{i}"), "passed": i >= failed}))
        .collect();
    json!({
        "kind": kind, "provenance": provenance(reference), "score": 99.0, "layers": layers,
        "sets": [{"set": "http-core", "probes": total, "byte_parity": ratio,
                  "verdict": if failed == 0 && total > 0 { "pass" } else { "fail" }}],
        "byte_parity": {"passed": passed, "failed": failed, "total": total, "ratio": ratio},
        "probes": probes, "omitted": 0,
    })
}

const ALL_PASSED: &[(&str, &str)] = &[
    ("bytes", "passed"),
    ("timing", "passed"),
    ("fingerprints", "passed"),
    ("tools", "waived"),
];

impl Fx {
    /// Registers `nginx@1.30.9` and asks for a measurement of it.
    async fn measure(&self, kind: &str, reference: Option<&str>) -> Resp {
        let mut body = json!({"version": "1.30.9", "kind": kind});
        if let Some(r) = reference {
            body["reference"] = json!(r);
        }
        self.h
            .post("/api/v1/profiles/nginx/lab-jobs", &self.dee, body)
            .await
    }

    async fn register_version(&self) {
        let digest = "ab".repeat(32);
        common::seed_profile_version(&self.h, &self.dee, "nginx@1.30.9", &digest, "development")
            .await;
    }

    /// The job and lease of a claim that finds something.
    async fn take(&self, key: &str) -> (String, String) {
        let r = self
            .worker(key, "claim", json!({"lease_seconds": 60}))
            .await;
        assert_eq!(r.status, 200, "{}", r.text());
        let job = &r.json["job"];
        (
            job["id"].as_str().unwrap().to_owned(),
            job["lease"].as_str().unwrap().to_owned(),
        )
    }

    async fn report(&self, key: &str, job: &str, lease: &str, report: Value) -> Resp {
        self.worker(
            key,
            &format!("jobs/{job}/result"),
            json!({"lease": lease, "report": report}),
        )
        .await
    }

    async fn scorecard(&self) -> Value {
        let r = self
            .h
            .get("/api/v1/profiles/nginx/scorecard?version=1.30.9", &self.dee)
            .await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.json["versions"][0].clone()
    }
}

fn layer<'a>(card: &'a Value, name: &str) -> &'a str {
    card["layers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == name)
        .and_then(|l| l["state"].as_str())
        .unwrap_or_else(|| panic!("no {name} layer: {card}"))
}

/// A stolen key writes reports; it does not write verdicts.
#[tokio::test]
async fn a_worker_cannot_raise_a_verdict() {
    let fx = setup().await;
    let key = fx.token.clone();
    fx.register_version().await;
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;

    // Numbers that are not numbers of a measurement are refused, one at a time.
    let honest = measured("score", "nginx-1.30.9", 0, 10, ALL_PASSED);
    type Forge = fn(&mut Value);
    let forgeries: [(&str, Forge); 14] = [
        ("digest", |r| {
            r["provenance"]["image_digest"] = json!("sha256:not-hex!")
        }),
        ("reference name", |r| {
            r["provenance"]["reference"] = json!("Not A Name")
        }),
        ("abstract reference", |r| {
            r["provenance"]["reference"] = json!("patched")
        }),
        ("score", |r| r["score"] = json!(999.0)),
        ("ratio", |r| r["byte_parity"]["ratio"] = json!(1.0)),
        ("set ratio", |r| r["sets"][0]["byte_parity"] = json!(7.0)),
        ("counts", |r| r["byte_parity"]["total"] = json!(3)),
        ("probes", |r| {
            r["probes"] = json!([{"probe": "http-core/p0", "passed": true}]);
        }),
        ("layers", |r| {
            r["layers"] = json!([{"name": "tools", "state": "failed"},
                                 {"name": "tools", "state": "passed"}]);
        }),
        ("a score of nothing", |r| {
            r["byte_parity"] = json!({"passed": 0, "failed": 0, "total": 0, "ratio": 0.0});
            r["sets"] = json!([]);
            r["probes"] = json!([]);
            r["score"] = json!(100.0);
        }),
        ("a set that passed beside counts that failed", |r| {
            r["sets"][0]["byte_parity"] = json!(1.0);
            r["sets"][0]["verdict"] = json!("pass");
        }),
        ("a pass with differences", |r| {
            r["sets"][0]["verdict"] = json!("pass")
        }),
        ("sets that miss probes", |r| {
            r["sets"][0]["probes"] = json!(9)
        }),
        ("a part of a probe", |r| {
            r["sets"][0]["byte_parity"] = json!(0.05)
        }),
    ];
    for (what, forge) in forgeries {
        let mut report = honest.clone();
        forge(&mut report);
        let r = fx.report(&key, &job, &lease, report).await;
        assert_eq!(r.code(), "validation_failed", "{what}: {}", r.text());
    }

    // Nothing compared, and saying so: kept, with no score.
    let mut nothing = honest.clone();
    nothing["byte_parity"] = json!({"passed": 0, "failed": 0, "total": 0, "ratio": 0.0});
    nothing["sets"] = json!([{"set": "http-core", "probes": 0, "byte_parity": 0.0,
                              "verdict": "incomplete"}]);
    nothing["probes"] = json!([]);
    nothing.as_object_mut().unwrap().remove("score");
    let r = fx.report(&key, &job, &lease, nothing).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let card = fx.scorecard().await["scorecard"].clone();
    assert_eq!(card["verdict"], "incomplete", "{card}");
    assert!(card.get("score").is_none(), "{card}");
    fx.h.env.advance(Duration::from_secs(1));
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;

    // Layers said to have passed over ten failed probes: the counts decide.
    let r = fx.report(&key, &job, &lease, honest).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let card = fx.scorecard().await["scorecard"].clone();
    assert_eq!(card["verdict"], "fail", "{card}");
    assert_eq!(layer(&card, "bytes"), "failed");
    assert_eq!(layer(&card, "timing"), "not-measured");
    assert_eq!(layer(&card, "fingerprints"), "not-measured");

    // Every probe passed and every layer claimed: still not a pass, timing was never measured.
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    let mut report = measured("score", "nginx-1.30.9", 10, 0, ALL_PASSED);
    report["detail"] = json!("one set was replayed in part");
    report["omitted"] = json!(7);
    report["sets"].as_array_mut().unwrap().push(json!(
        {"set": "http-held", "probes": 3, "byte_parity": 1.0, "verdict": "pass",
         "held_out": true}
    ));
    let r = fx.report(&key, &job, &lease, report).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let card = fx.scorecard().await["scorecard"].clone();
    assert_eq!(card["verdict"], "incomplete", "{card}");
    assert_eq!(layer(&card, "bytes"), "passed");
    assert_eq!(
        layer(&card, "tools"),
        "not-measured",
        "no waiver from the lab"
    );
    // What the lab noted is kept and shown.
    assert_eq!(card["detail"], "one set was replayed in part", "{card}");
    let r =
        fx.h.get("/api/v1/profiles/nginx/diff?version=1.30.9", &fx.dee)
            .await;
    assert_eq!(r.json["not_reported"], 7, "{}", r.text());
    assert_eq!(r.json["detail"], "one set was replayed in part");
    let shown = fx.jobs(&fx.dee).await;
    assert!(
        shown
            .iter()
            .any(|j| j["detail"] == "one set was replayed in part"),
        "{shown:?}"
    );
}

/// A drift check says what it compared and against what was asked; a difference is alerted.
#[tokio::test]
async fn a_drift_report_is_held_to_its_job_and_raises_an_alert() {
    let fx = setup().await;
    let key = fx.token.clone();
    fx.register_version().await;
    let r = fx.measure("drift", None).await;
    assert_eq!(r.status, 422, "{}", r.text());
    let alerts = || async {
        let r = fx.h.get("/api/v1/alerts?q=rule:lab.drift", &fx.dee).await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.json["items"].as_array().unwrap().clone()
    };

    let changed = [("bytes", "failed")];
    for round in 0..2 {
        assert_eq!(fx.measure("drift", Some("nginx-1.30.9")).await.status, 202);
        let (job, lease) = fx.take(&key).await;
        // Nothing compared is not "nothing changed", and another reference is another check.
        let empty = measured("drift", "nginx-1.30.9", 0, 0, &[]);
        let r = fx.report(&key, &job, &lease, empty).await;
        assert_eq!(r.code(), "validation_failed", "{}", r.text());
        let elsewhere = measured("drift", "nginx-1.28.3", 10, 0, &[]);
        let r = fx.report(&key, &job, &lease, elsewhere).await;
        assert_eq!(r.code(), "validation_failed", "{}", r.text());
        assert!(r.text().contains("nginx-1.30.9"), "{}", r.text());
        assert_eq!(alerts().await.len(), usize::from(round > 0));
        let report = measured("drift", "nginx-1.30.9", 8, 2, &changed);
        let r = fx.report(&key, &job, &lease, report).await;
        assert_eq!(r.status, 200, "{}", r.text());
        // The same difference is not alerted twice.
        let raised = alerts().await;
        assert_eq!(raised.len(), 1, "round {round}: {raised:?}");
        assert!(
            raised[0]["title"]
                .as_str()
                .unwrap()
                .contains("on 2 of 10 probes"),
            "{raised:?}"
        );
        let drift = fx.scorecard().await["drift"].clone();
        assert_eq!(drift["changed"], 2, "{drift}");
        assert_eq!(drift["alert"], raised[0]["id"], "{drift}");
    }
}

/// Every result says which job and which worker made it, after the lease is gone.
#[tokio::test]
async fn every_result_says_which_worker_made_it() {
    let fx = setup().await;
    let (id, key) = fx.new_key("lab host 7").await;
    let by = json!({"id": id, "name": "lab host 7"});
    let provenance = json!({
        "reference": "nginx-1.30.9", "image": "nginx", "image_digest": image_digest(),
        "capture_ids": ["c1"], "corpora": [],
    });
    let replayed = |kind: &str, response: Value| {
        json!({"kind": kind, "provenance": provenance, "responses": [response],
               "proposed": {"route_id": "r1", "tier": "exact"}})
    };

    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;
    let r =
        fx.h.post(&format!("/api/v1/misses/{miss}/replay"), &fx.dee, json!({}))
            .await;
    assert_eq!(r.status, 202, "{}", r.text());
    assert!(r.json["job"].get("worker").is_none(), "{}", r.text());
    let (job, lease) = fx.take(&key).await;
    assert_eq!(fx.miss(&miss).await["replays"][0]["worker"], by);
    let report = replayed("miss_replay", json!({"length": 0}));
    assert_eq!(fx.report(&key, &job, &lease, report).await.status, 200);
    let m = fx.miss(&miss).await;
    assert_eq!(m["replays"][0]["worker"], by, "{m}");
    assert_eq!(m["proposed"]["worker"], by, "{m}");
    assert_eq!(m["proposed"]["job"], job.as_str(), "{m}");
    let listed = fx.jobs(&fx.dee).await;
    assert_eq!(listed[0]["state"], "done");
    assert_eq!(listed[0]["worker"], by, "{listed:?}");

    fx.h.env.advance(Duration::from_secs(1));
    let request = "11".repeat(32);
    let (session, transactions) = a_session(&fx.h, &[(Some(&request), None)]).await;
    assert_eq!(fx.replay_session(session).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    assert_eq!(fx.replays_of(session).await[0]["worker"], by);
    let answer = json!({"transaction": transactions[0], "length": 0});
    let mut report = replayed("session_replay", answer);
    report.as_object_mut().unwrap().remove("proposed");
    assert_eq!(fx.report(&key, &job, &lease, report).await.status, 200);
    let shown = fx.replays_of(session).await;
    assert_eq!(shown[0]["status"], "completed", "{shown}");
    assert_eq!(shown[0]["worker"], by, "{shown}");

    fx.register_version().await;
    for (kind, reference) in [("score", None), ("drift", Some("nginx-1.30.9"))] {
        fx.h.env.advance(Duration::from_secs(1));
        assert_eq!(fx.measure(kind, reference).await.status, 202);
        let (job, lease) = fx.take(&key).await;
        let report = measured(kind, "nginx-1.30.9", 10, 0, ALL_PASSED);
        let r = fx.report(&key, &job, &lease, report).await;
        assert_eq!(r.status, 200, "{}", r.text());
        let card = fx.scorecard().await;
        let made = &card[if kind == "score" {
            "scorecard"
        } else {
            "drift"
        }];
        assert_eq!(made["job"], job.as_str(), "{card}");
        assert_eq!(made["worker"], by, "{card}");
        if kind == "score" {
            let r =
                fx.h.get("/api/v1/profiles/nginx/diff?version=1.30.9", &fx.dee)
                    .await;
            assert_eq!(r.json["job"], job.as_str(), "{}", r.text());
            assert_eq!(r.json["worker"], by, "{}", r.text());
        }
    }
}

/// A store whose next write can be made to fail, or never to end.
struct Faulty<V> {
    inner: Arc<dyn Repository<V>>,
    stall: AtomicBool,
    fail: AtomicBool,
    /// Writes that go through before the fault.
    pass: AtomicUsize,
}

impl<V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static> Faulty<V> {
    fn new(inner: Arc<dyn Repository<V>>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            stall: AtomicBool::new(false),
            fail: AtomicBool::new(false),
            pass: AtomicUsize::new(0),
        })
    }

    async fn fault(&self) -> Result<(), StoreError> {
        let armed = self.stall.load(Ordering::SeqCst) || self.fail.load(Ordering::SeqCst);
        let through = |n: usize| n.checked_sub(1);
        if armed
            && self
                .pass
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, through)
                .is_ok()
        {
            return Ok(());
        }
        if self.stall.swap(false, Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.fail.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Unavailable("injected".into()));
        }
        Ok(())
    }
}

impl<V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static> Repository<V> for Faulty<V> {
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Versioned<V>>, StoreError>> {
        self.inner.get(id)
    }
    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<V>>, StoreError>> {
        self.inner.list(query)
    }
    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        Box::pin(async move {
            self.fault().await?;
            self.inner.insert(id, value).await
        })
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        Box::pin(async move {
            self.fault().await?;
            self.inner.update(id, expected, value).await
        })
    }
    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.delete(id, expected)
    }
    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
        self.inner.scan(limit)
    }
}

/// The lab, whose next release of a queued replay never ends.
struct CutLab {
    inner: Arc<dyn FidelityLab>,
    stall_release: AtomicBool,
}

impl FidelityLab for CutLab {
    fn scorecard<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<Scorecard>, ApiError>> {
        self.inner.scorecard(profile)
    }
    fn diff<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<DiffReport>, ApiError>> {
        self.inner.diff(profile)
    }
    fn enqueue_replay(&self, job: LabJob) -> BoxFuture<'_, Result<LabJob, ApiError>> {
        self.inner.enqueue_replay(job)
    }
    fn release_replay(&self, job: LabReplayId) -> BoxFuture<'_, Result<(), ApiError>> {
        Box::pin(async move {
            if self.stall_release.swap(false, Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.inner.release_replay(job).await
        })
    }
    fn drop_replay(&self, job: LabReplayId) -> BoxFuture<'_, Result<(), ApiError>> {
        self.inner.drop_replay(job)
    }
    fn available(&self) -> BoxFuture<'_, Result<bool, ApiError>> {
        self.inner.available()
    }
    fn worker_last_seen(&self) -> BoxFuture<'_, Result<Option<Timestamp>, ApiError>> {
        self.inner.worker_last_seen()
    }
}

/// An application whose misses and lab can be made to fail, over one state store, with requests
/// cut after half a second.
struct Cut {
    fx: Fx,
    misses: Arc<Faulty<Miss>>,
    jobs: Arc<Faulty<LabQueueJob>>,
    lab: Arc<CutLab>,
}

async fn cut_setup() -> Cut {
    let backend = Arc::new(StoreBackend::memory(Arc::new(TestEnv::new(
        common::START,
        11,
    ))));
    let config = ApiConfig {
        request_timeout: Duration::from_millis(500),
        ..common::relaxed()
    };
    let plain = Harness::build_on(backend.clone(), config.clone(), |b| b).await;
    let misses = Faulty::new(plain.app.port::<dyn Repository<Miss>>().unwrap());
    let jobs = Faulty::new(plain.app.port::<dyn Repository<LabQueueJob>>().unwrap());
    let lab = Arc::new(CutLab {
        inner: plain.app.port::<dyn FidelityLab>().unwrap(),
        stall_release: AtomicBool::new(false),
    });
    let (misses_port, jobs_port, lab_port) = (misses.clone(), jobs.clone(), lab.clone());
    let h = Harness::build_on(backend, config, |b| {
        b.with_port::<dyn Repository<Miss>>(misses_port)
            .with_port::<dyn Repository<LabQueueJob>>(jobs_port)
            .with_port::<dyn FidelityLab>(lab_port)
    })
    .await;
    let adm = h.token("adm", &["admin"]);
    let r = h
        .post("/api/v1/lab/workers", &adm, json!({"name": "lab-1"}))
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let token = r.json["token"].as_str().unwrap().to_owned();
    let dee = h.token("dee", &["deception"]);
    let fx = Fx {
        h,
        server: String::new(),
        token,
        dee,
    };
    Cut {
        fx,
        misses,
        jobs,
        lab,
    }
}

impl Fx {
    async fn replay(&self, miss: &str) -> Resp {
        let path = format!("/api/v1/misses/{miss}/replay");
        self.h.post(&path, &self.dee, json!({})).await
    }

    /// The id of the newest job, and its state.
    async fn newest_job(&self) -> (String, String) {
        let job = self.jobs(&self.dee).await[0].clone();
        (
            job["id"].as_str().unwrap().to_owned(),
            job["state"].as_str().unwrap().to_owned(),
        )
    }

    /// The miss's status and the state of its last replay.
    async fn shown(&self, miss: &str) -> (String, String) {
        let m = self.miss(miss).await;
        let last = m["replays"].as_array().unwrap().last().cloned();
        (
            m["status"].as_str().unwrap().to_owned(),
            last.map_or_else(String::new, |j| j["state"].as_str().unwrap().to_owned()),
        )
    }
}

fn pair(a: &str, b: &str) -> (String, String) {
    (a.to_owned(), b.to_owned())
}

/// A cancel cut, or failed, between the job and the miss: the sweep or a second cancel writes
/// the miss, and it can be replayed again.
#[tokio::test]
async fn a_cancel_cut_short_is_finished_by_the_sweep_or_a_second_cancel() {
    let Cut { fx, misses, .. } = cut_setup().await;
    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;
    for round in 0..3 {
        // Each job is queued later than the last, so that the list starts with it.
        fx.h.env.advance(Duration::from_secs(1));
        assert_eq!(fx.replay(&miss).await.status, 202, "round {round}");
        let (job, _) = fx.newest_job().await;
        if round == 2 {
            misses.fail.store(true, Ordering::SeqCst);
            // The job is cancelled: that is what was asked for.
            assert_eq!(fx.cancel(&fx.dee, &job).await.status, 204);
        } else {
            misses.stall.store(true, Ordering::SeqCst);
            let r = fx.cancel(&fx.dee, &job).await;
            assert!(r.status.is_server_error(), "{}", r.text());
        }
        assert_eq!(fx.newest_job().await.1, "failed");
        assert_eq!(fx.shown(&miss).await, pair("replaying", "queued"));
        if round == 1 {
            let r = fx.cancel(&fx.dee, &job).await;
            assert_eq!(r.code(), "conflict", "{}", r.text());
        } else {
            fx.sweep().await;
        }
        assert_eq!(
            fx.shown(&miss).await,
            pair("open", "failed"),
            "round {round}"
        );
    }
    // The two the sweep wrote late are on the record.
    assert_eq!(fx.audited("lab.job.settle"), 2);
    fx.sweep().await;
    assert_eq!(fx.audited("lab.job.settle"), 2, "once each");
}

/// A sweep cut between the job and the miss is redone by the next.
#[tokio::test]
async fn a_sweep_cut_short_is_redone() {
    let Cut { fx, misses, .. } = cut_setup().await;
    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(fx.replay(&miss).await.status, 202);
    fx.h.env.advance(Duration::from_secs(7 * 86_400));
    misses.stall.store(true, Ordering::SeqCst);
    let swept = tokio::time::timeout(
        Duration::from_millis(300),
        rsh_api::modules::profiles::lab::sweep(fx.h.app.state()),
    )
    .await;
    assert!(swept.is_err(), "the sweep was cut");
    let dee = fx.h.token("dee", &["deception"]);
    let fx = Fx { dee, ..fx };
    assert_eq!(fx.newest_job().await.1, "failed");
    assert_eq!(fx.shown(&miss).await, pair("replaying", "queued"));
    fx.sweep().await;
    assert_eq!(fx.shown(&miss).await, pair("open", "failed"));
    assert_eq!(fx.audited("lab.job.settle"), 1);
    assert_eq!(fx.replay(&miss).await.status, 202);
}

/// A claim that gives a job up and is cut, or fails, before the miss is written: the sweep
/// writes it.
#[tokio::test]
async fn a_give_up_at_claim_cut_short_is_finished_by_the_sweep() {
    let Cut { fx, misses, .. } = cut_setup().await;
    let key = fx.token.clone();
    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;
    for failing in [false, true] {
        fx.h.env.advance(Duration::from_secs(1));
        assert_eq!(fx.replay(&miss).await.status, 202);
        for _ in 0..3 {
            fx.take(&key).await;
            fx.h.env.advance(Duration::from_secs(61));
        }
        assert_eq!(fx.shown(&miss).await, pair("replaying", "running"));
        let fault = if failing { &misses.fail } else { &misses.stall };
        fault.store(true, Ordering::SeqCst);
        let r = fx.worker(&key, "claim", json!({})).await;
        if failing {
            // The worker is answered: the record waits for the sweep.
            assert_eq!(r.json, json!({}), "{}", r.text());
        } else {
            assert!(r.status.is_server_error(), "{}", r.text());
        }
        assert_eq!(fx.newest_job().await.1, "failed");
        assert_eq!(fx.shown(&miss).await, pair("replaying", "running"));
        fx.sweep().await;
        assert_eq!(fx.shown(&miss).await, pair("open", "failed"), "{failing}");
    }
}

/// Records are written and the job cannot be ended: a failure said later, by a new try or a
/// cancel, leaves the finished miss and session as they are.
#[tokio::test]
async fn a_finished_miss_and_session_are_not_turned_into_failures() {
    let Cut { fx, jobs, .. } = cut_setup().await;
    let key = fx.token.clone();
    let provenance = json!({
        "reference": "nginx-1.30.9", "image": "nginx", "image_digest": image_digest(),
        "capture_ids": ["c1"], "corpora": [],
    });
    let done = |kind: &str, response: Value| json!({"kind": kind, "provenance": provenance, "responses": [response]});
    let failed = json!({"kind": "failed", "reason": "no reference", "retryable": false});
    // The reservation is written, the end of the job is not.
    let cut_the_end = || {
        jobs.pass.store(1, Ordering::SeqCst);
        jobs.fail.store(true, Ordering::SeqCst);
    };

    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(fx.replay(&miss).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    assert_eq!(fx.shown(&miss).await, pair("replaying", "running"));
    cut_the_end();
    let report = done("miss_replay", json!({"length": 0}));
    let r = fx.report(&key, &job, &lease, report).await;
    assert_eq!(r.code(), "unavailable", "{}", r.text());
    assert_eq!(fx.newest_job().await.1, "leased");
    assert_eq!(fx.shown(&miss).await, pair("replayed", "done"));
    // The worker goes silent: the next try starts, and fails for good.
    fx.h.env.advance(Duration::from_secs(61));
    let (again, lease) = fx.take(&key).await;
    assert_eq!(again, job);
    assert_eq!(
        fx.shown(&miss).await,
        pair("replayed", "done"),
        "not started again"
    );
    let r = fx.report(&key, &job, &lease, failed).await;
    assert_eq!(r.json["state"], "failed", "{}", r.text());
    assert_eq!(fx.shown(&miss).await, pair("replayed", "done"));

    fx.h.env.advance(Duration::from_secs(1));
    let request = "11".repeat(32);
    let (session, transactions) = a_session(&fx.h, &[(Some(&request), None)]).await;
    let r = fx.replay_session(session).await;
    assert_eq!(r.status, 202, "{}", r.text());
    let (job, lease) = fx.take(&key).await;
    cut_the_end();
    let answer = json!({"transaction": transactions[0], "length": 0});
    let r = fx
        .report(&key, &job, &lease, done("session_replay", answer))
        .await;
    assert_eq!(r.code(), "unavailable", "{}", r.text());
    fx.h.env.advance(Duration::from_secs(61));
    fx.sweep().await;
    assert_eq!(fx.replays_of(session).await[0]["status"], "completed");
    assert_eq!(fx.cancel(&fx.dee, &job).await.status, 204);
    let shown = fx.replays_of(session).await;
    assert_eq!(shown[0]["status"], "completed", "{shown}");
}

/// A drift report taken twice, the first time cut after its alert, raises one alert.
#[tokio::test]
async fn a_repeated_drift_report_raises_one_alert() {
    let summaries = Faulty::new(Arc::new(MemoryRepository::<DriftSummary>::new(100)) as _);
    let port = summaries.clone();
    let h = Harness::build(common::relaxed(), |b| {
        b.with_port::<dyn Repository<DriftSummary>>(port)
    })
    .await;
    let adm = h.token("adm", &["admin"]);
    let r = h
        .post("/api/v1/lab/workers", &adm, json!({"name": "lab-1"}))
        .await;
    let key = r.json["token"].as_str().unwrap().to_owned();
    let dee = h.token("dee", &["deception"]);
    let fx = Fx {
        h,
        server: String::new(),
        token: key.clone(),
        dee,
    };
    fx.register_version().await;
    let r = fx.measure("drift", Some("nginx-1.30.9")).await;
    assert_eq!(r.status, 202, "{}", r.text());
    let (job, lease) = fx.take(&key).await;
    let report = measured("drift", "nginx-1.30.9", 9, 1, ALL_PASSED);
    summaries.fail.store(true, Ordering::SeqCst);
    let r = fx.report(&key, &job, &lease, report.clone()).await;
    assert_eq!(r.code(), "unavailable", "{}", r.text());
    let r = fx.report(&key, &job, &lease, report).await;
    assert_eq!(r.json["state"], "done", "{}", r.text());
    let r = fx.h.get("/api/v1/alerts?q=rule:lab.drift", &fx.dee).await;
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1, "{}", r.text());
    assert_eq!(fx.audited("lab.drift.alert"), 1);
}

/// A replay request cut before the miss names its job: the job is never offered, and is dropped.
#[tokio::test]
async fn a_replay_cut_before_the_miss_is_written_leaves_nothing_waiting() {
    let Cut { fx, misses, .. } = cut_setup().await;
    let key = fx.token.clone();
    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;

    // A store that says no: the job is taken back at once.
    misses.fail.store(true, Ordering::SeqCst);
    let r = fx.replay(&miss).await;
    assert_eq!(r.code(), "unavailable", "{}", r.text());
    assert_eq!(fx.newest_job().await.1, "failed");

    fx.h.env.advance(Duration::from_secs(1));
    misses.stall.store(true, Ordering::SeqCst);
    let r = fx.replay(&miss).await;
    assert!(r.status.is_server_error(), "{}", r.text());
    let (job, state) = fx.newest_job().await;
    assert_eq!(state, "queued");
    assert_eq!(fx.shown(&miss).await, pair("open", ""));
    // Held back: no worker takes it, and there is nothing to cancel yet.
    assert_eq!(fx.waiting(&key).await, json!([]));
    let r = fx.worker(&key, "claim", json!({})).await;
    assert_eq!(r.json, json!({}), "{}", r.text());
    let r = fx.cancel(&fx.dee, &job).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    // A request that may still be running is left alone.
    fx.sweep().await;
    assert_eq!(fx.newest_job().await.1, "queued");
    fx.h.env.advance(Duration::from_secs(60));
    fx.sweep().await;
    assert_eq!(fx.newest_job().await.1, "failed");
    assert_eq!(fx.replay(&miss).await.status, 202);
    assert_eq!(fx.miss(&miss).await["replays"].as_array().unwrap().len(), 1);
}

/// A replay request cut after the miss names its job: the sweep offers it.
#[tokio::test]
async fn a_replay_cut_before_its_release_is_released_by_the_sweep() {
    let Cut { fx, lab, .. } = cut_setup().await;
    let key = fx.token.clone();
    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;
    lab.stall_release.store(true, Ordering::SeqCst);
    let r = fx.replay(&miss).await;
    assert!(r.status.is_server_error(), "{}", r.text());
    assert_eq!(fx.shown(&miss).await, pair("replaying", "queued"));
    let r = fx.worker(&key, "claim", json!({})).await;
    assert_eq!(r.json, json!({}), "{}", r.text());
    fx.h.env.advance(Duration::from_secs(60));
    fx.sweep().await;
    let (job, _) = fx.take(&key).await;
    assert_eq!(job, fx.newest_job().await.0);
    assert_eq!(fx.shown(&miss).await, pair("replaying", "running"));
}

/// An application whose scorecard writes can be made to hang, with requests cut after half a
/// second.
async fn scoring_setup() -> (Fx, Arc<Faulty<Scorecard>>) {
    let scores = Faulty::new(Arc::new(MemoryRepository::<Scorecard>::new(100)) as _);
    let port = scores.clone();
    let config = ApiConfig {
        request_timeout: Duration::from_millis(500),
        ..common::relaxed()
    };
    let h = Harness::build(config, |b| b.with_port::<dyn Repository<Scorecard>>(port)).await;
    let adm = h.token("adm", &["admin"]);
    let r = h
        .post("/api/v1/lab/workers", &adm, json!({"name": "lab-1"}))
        .await;
    let key = r.json["token"].as_str().unwrap().to_owned();
    let dee = h.token("dee", &["deception"]);
    let fx = Fx {
        h,
        server: String::new(),
        token: key,
        dee,
    };
    (fx, scores)
}

/// The request is cut while the result is being written: the job stays with its worker, the same
/// report is taken again, and nothing says `done` before the result is there.
#[tokio::test]
async fn a_report_cut_short_is_taken_again() {
    let (fx, scores) = scoring_setup().await;
    let key = fx.token.clone();
    fx.register_version().await;
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    let report = measured("score", "nginx-1.30.9", 10, 0, ALL_PASSED);

    scores.stall.store(true, Ordering::SeqCst);
    let r = fx.report(&key, &job, &lease, report.clone()).await;
    assert!(r.status.is_server_error(), "{}", r.text());
    assert_eq!(fx.jobs(&fx.dee).await[0]["state"], "leased");

    let r = fx.report(&key, &job, &lease, report).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.json["state"], "done");
    assert_eq!(fx.jobs(&fx.dee).await[0]["state"], "done");
    let written = scores.inner.get("nginx@1.30.9").await.unwrap();
    assert!(written.is_some(), "the scorecard is there");
}

/// A cancel and a report cannot both win: the one that comes first does, and the other is
/// told so.
#[tokio::test]
async fn a_cancel_and_a_report_cannot_both_win() {
    let (fx, scores) = scoring_setup().await;
    let key = fx.token.clone();
    fx.register_version().await;
    let report = measured("score", "nginx-1.30.9", 10, 0, ALL_PASSED);

    // The cancel first: the report is refused and nothing of it is written.
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    assert_eq!(fx.cancel(&fx.dee, &job).await.status, 204);
    let r = fx.report(&key, &job, &lease, report.clone()).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    assert!(r.text().contains("cancelled by"), "{}", r.text());
    assert!(scores.inner.get("nginx@1.30.9").await.unwrap().is_none());

    // The report first: the cancel is refused while it is written, and after a cut.
    fx.h.env.advance(Duration::from_secs(1));
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    scores.stall.store(true, Ordering::SeqCst);
    let (reported, cancelled) =
        tokio::join!(fx.report(&key, &job, &lease, report.clone()), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            fx.cancel(&fx.dee, &job).await
        });
    assert!(reported.status.is_server_error(), "{}", reported.text());
    assert_eq!(cancelled.code(), "conflict", "{}", cancelled.text());
    assert!(
        cancelled.text().contains("being recorded"),
        "{}",
        cancelled.text()
    );
    let r = fx.cancel(&fx.dee, &job).await;
    assert!(r.text().contains("being recorded"), "{}", r.text());
    assert_eq!(
        fx.audited("lab.job.cancel"),
        1,
        "a refused cancel cancels nothing"
    );
    let r = fx.report(&key, &job, &lease, report).await;
    assert_eq!(r.json["state"], "done", "{}", r.text());

    // A worker that goes silent after its report gives the job back: it can be cancelled.
    fx.h.env.advance(Duration::from_secs(1));
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    scores.stall.store(true, Ordering::SeqCst);
    let cut = measured("score", "nginx-1.30.9", 10, 0, ALL_PASSED);
    let r = fx.report(&key, &job, &lease, cut).await;
    assert!(r.status.is_server_error(), "{}", r.text());
    fx.h.env.advance(Duration::from_secs(61));
    fx.sweep().await;
    assert_eq!(fx.newest_job().await.1, "queued");
    assert_eq!(fx.cancel(&fx.dee, &job).await.status, 204);
}

/// With no worker to take it, a job is shown as waiting, can be cancelled and ends by itself.
#[tokio::test]
async fn a_job_no_worker_takes_is_waiting_then_given_up() {
    let fx = setup().await;
    let key = fx.token.clone();
    let miss = record_miss(&fx.h, b"GET / HTTP/1.1\r\n\r\n").await;
    let ask = format!("/api/v1/misses/{miss}/replay");
    let r = fx.h.post(&ask, &fx.dee, json!({})).await;
    assert_eq!(r.status, 202, "{}", r.text());
    // The key never called: the answer and the job list say so.
    assert_eq!(
        r.json["lab"],
        json!({"worker_last_seen": null}),
        "{}",
        r.text()
    );
    assert_eq!(
        fx.jobs(&fx.dee).await[0]["lab"]["worker_last_seen"],
        Value::Null
    );

    let (job, _) = fx.take(&key).await;
    assert!(
        fx.jobs(&fx.dee).await[0]["lab"]["worker_last_seen"].is_string(),
        "it has called now"
    );
    // The worker dies: the job goes back to waiting, without a claim from anyone.
    fx.h.env.advance(Duration::from_secs(61));
    fx.sweep().await;
    assert_eq!(fx.miss(&miss).await["replays"][0]["state"], "queued");
    assert_eq!(fx.audited("lab.job.requeue"), 1);
    assert_eq!(fx.jobs(&fx.dee).await[0]["state"], "queued");
    let r = fx.h.post(&ask, &fx.dee, json!({})).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());

    // A week later nobody waits for it: the miss can be replayed again.
    fx.h.env.advance(Duration::from_secs(7 * 86_400));
    fx.sweep().await;
    let dee = fx.h.token("dee", &["deception"]);
    let fx = Fx { dee, ..fx };
    let m = fx.miss(&miss).await;
    assert_eq!(m["status"], "open", "{m}");
    assert_eq!(m["replays"][0]["state"], "failed");
    assert!(
        m["replays"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("7 days"),
        "{m}"
    );
    assert_eq!(fx.audited("lab.job.expire"), 1);
    let listed = fx.jobs(&fx.dee).await;
    assert_eq!(listed[0]["id"], job.as_str());
    assert_eq!(listed[0]["state"], "failed");
    let r = fx.h.post(&ask, &fx.dee, json!({})).await;
    assert_eq!(r.status, 202, "{}", r.text());

    // Or it is cancelled, by whoever may ask for it.
    let job = r.json["job"]["id"].as_str().unwrap().to_owned();
    for (who, roles) in [("vic", ["viewer"]), ("ann", ["analyst"])] {
        let token = fx.h.token(who, &roles);
        let r = fx.cancel(&token, &job).await;
        assert_eq!(r.status, 403, "{who}: {}", r.text());
    }
    let r = fx.cancel(&fx.dee, &job).await;
    assert_eq!(r.status, 204, "{}", r.text());
    assert_eq!(fx.audited("lab.job.cancel"), 1);
    let m = fx.miss(&miss).await;
    assert_eq!(m["status"], "open", "{m}");
    assert_eq!(m["replays"][1]["state"], "failed", "{m}");
    let r = fx.cancel(&fx.dee, &job).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    let unknown = LabReplayId::generate(&TestEnv::new(1, 1)).to_string();
    let r = fx.cancel(&fx.dee, &unknown).await;
    assert_eq!(r.status, 404, "{}", r.text());
    assert_eq!(fx.waiting(&key).await, json!([]));
}

/// The console's replay action reaches a worker with the session's requests, and the session
/// page follows it: queued, running, waiting again when the lease lapses, cancelled.
#[tokio::test]
async fn a_session_replay_is_shown_from_the_action_to_its_end() {
    let fx = setup().await;
    let key = fx.token.clone();
    let (request, response) = ("11".repeat(32), "22".repeat(32));
    let (session, transactions) = a_session(
        &fx.h,
        &[
            (Some(&request), Some(&response)),
            (Some(&response), None),
            (None, None),
        ],
    )
    .await;
    let r = fx.replay_session(session).await;
    assert_eq!(r.status, 202, "{}", r.text());
    assert_eq!(
        r.json["lab"],
        json!({"worker_last_seen": null}),
        "{}",
        r.text()
    );
    assert_eq!(fx.replays_of(session).await[0]["status"], "queued");

    let r = fx.worker(&key, "claim", json!({"lease_seconds": 60})).await;
    let spec = &r.json["job"]["spec"];
    assert_eq!(spec["kind"], "session_replay", "{}", r.text());
    assert_eq!(spec["session"], session.to_string());
    let asked = spec["requests"].as_array().unwrap();
    assert_eq!(asked.len(), 3, "{}", r.text());
    assert_eq!(asked[0]["transaction"], transactions[0].as_str());
    assert_eq!(asked[0]["request_sha256"], request.as_str());
    assert_eq!(asked[0]["decoy_response_sha256"], response.as_str());
    let job = r.json["job"]["id"].as_str().unwrap().to_owned();
    assert_eq!(fx.replays_of(session).await[0]["status"], "running");

    // Lapsed: waiting again, at once, before anything swept the queue.
    fx.h.env.advance(Duration::from_secs(61));
    let shown = fx.replays_of(session).await;
    assert_eq!(shown[0]["status"], "queued", "{shown}");
    assert_eq!(shown[0]["id"], job.as_str());

    let ann = fx.h.token("ann", &["analyst"]);
    let r = fx.cancel(&ann, &job).await;
    assert_eq!(r.status, 204, "{}", r.text());
    let shown = fx.replays_of(session).await;
    assert_eq!(shown[0]["status"], "failed", "{shown}");
    assert_eq!(shown[0]["detail"], "cancelled by user:ann", "{shown}");
    // A finished job no longer carries the request list.
    assert_eq!(fx.jobs(&fx.dee).await[0]["spec"]["requests"], json!([]));
}

/// Everyone who reads data learns whether a worker is there, and nothing else.
#[tokio::test]
async fn presence_says_only_whether_a_worker_is_there() {
    let fx = setup().await;
    let c = fx.h.contract();
    let vic = fx.h.token("vic", &["viewer"]);
    let presence = async || {
        let r = fx.h.get("/api/v1/lab/presence", &vic).await;
        assert_eq!(r.status, 200, "{}", r.text());
        c.check("getLabPresence", &r);
        assert_eq!(r.json.as_object().unwrap().len(), 2, "{}", r.text());
        r.json.clone()
    };
    assert_eq!(
        presence().await,
        json!({"connected": false, "last_seen": null})
    );
    fx.waiting(&fx.token.clone()).await;
    let seen = presence().await;
    assert_eq!(seen["connected"], true, "{seen}");
    assert!(seen["last_seen"].is_string(), "{seen}");
    fx.h.env.advance(Duration::from_secs(600));
    let gone = presence().await;
    assert_eq!(gone["connected"], false, "{gone}");
    assert_eq!(gone["last_seen"], seen["last_seen"]);
    let r =
        fx.h.call(Method::GET, "/api/v1/lab/presence", None, None)
            .await;
    assert_eq!(r.status, 401);
}

/// An upload is counted before it is stored.
#[tokio::test]
async fn a_job_stores_no_more_answers_than_it_replays() {
    let fx = setup().await;
    let key = fx.token.clone();
    let objects = fx.h.app.port::<dyn ObjectStore>().unwrap();
    let upload = |job: &str, lease: &str, bytes: &'static [u8]| {
        (
            format!("jobs/{job}/artifacts"),
            json!({"lease": lease, "data_b64": STANDARD.encode(bytes)}),
        )
    };
    // A measurement uploads nothing.
    fx.register_version().await;
    assert_eq!(fx.measure("score", None).await.status, 202);
    let (job, lease) = fx.take(&key).await;
    let (path, body) = upload(&job, &lease, b"not an answer");
    let r = fx.worker(&key, &path, body).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    let stored = objects
        .get(&Sha256Digest::of(b"not an answer"))
        .await
        .unwrap();
    assert!(stored.is_none(), "refused and not kept");
    let done = json!({"kind": "failed", "reason": "enough", "retryable": false});
    assert_eq!(fx.report(&key, &job, &lease, done).await.status, 200);

    // A miss replay has one request, so one answer.
    fx.queued_miss(b"GET / HTTP/1.1\r\n\r\n").await;
    let (job, lease) = fx.take(&key).await;
    for (bytes, status) in [(&b"first"[..], 201), (b"second", 422), (b"first", 201)] {
        let (path, body) = upload(&job, &lease, bytes);
        let r = fx.worker(&key, &path, body).await;
        assert_eq!(r.status, status, "{}", r.text());
        let kept = objects.get(&Sha256Digest::of(bytes)).await.unwrap();
        assert_eq!(kept.is_some(), status == 201);
    }
}

/// A key writes probe sets only under a job it holds, and never over a published version.
#[tokio::test]
async fn probe_sets_are_published_under_a_job_and_kept() {
    let fx = setup().await;
    let key = fx.token.clone();
    let set = |job: &str, lease: &str, version: u32, probes: u64| {
        json!({"job": job, "lease": lease,
               "sets": [{"set": "http-core", "version": version, "probes": probes}]})
    };
    let listed = || async {
        let r = fx.h.get("/api/v1/corpora", &fx.dee).await;
        assert_eq!(r.status, 200, "{}", r.text());
        r.json["items"].as_array().unwrap().clone()
    };
    let nobody = LabReplayId::generate(&TestEnv::new(1, 1)).to_string();
    let r = fx.worker(&key, "corpora", set(&nobody, "x", 1, 40)).await;
    assert_eq!(r.status, 404, "{}", r.text());
    fx.queued_miss(b"GET / HTTP/1.1\r\n\r\n").await;
    let (job, lease) = fx.take(&key).await;
    let r = fx.worker(&key, "corpora", set(&job, "guess", 1, 40)).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    assert!(listed().await.is_empty());

    let r = fx.worker(&key, "corpora", set(&job, &lease, 1, 40)).await;
    assert_eq!(
        r.json,
        json!({"sets": 1, "kept": [], "not_stored": []}),
        "{}",
        r.text()
    );
    let r = fx.worker(&key, "corpora", set(&job, &lease, 1, 40)).await;
    assert_eq!(
        r.json,
        json!({"sets": 0, "kept": [], "not_stored": []}),
        "{}",
        r.text()
    );
    let r = fx.worker(&key, "corpora", set(&job, &lease, 1, 2)).await;
    assert_eq!(
        r.json,
        json!({"sets": 0, "kept": ["http-core@1"], "not_stored": []}),
        "{}",
        r.text()
    );
    assert_eq!(listed().await[0]["probes"], 40);
    let left_out = || async { fx.jobs(&fx.dee).await[0]["sets_not_stored"].clone() };
    assert_eq!(left_out().await, json!(["http-core@1"]));
    let r = fx
        .worker(&key, "corpora", set(&job, &lease, u32::MAX, 2))
        .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    assert_eq!(listed().await.len(), 1);
    // Only so many are kept: what has no room is said, on the answer and on the job.
    let many = |call: usize| {
        let sets: Vec<_> = (0..200)
            .map(|i| json!({"set": format!("s{call}-{i}"), "version": 1, "probes": 1}))
            .collect();
        json!({"job": job, "lease": lease, "sets": sets})
    };
    for call in 0..9 {
        let r = fx.worker(&key, "corpora", many(call)).await;
        assert_eq!(r.json["sets"], 200, "{}", r.text());
    }
    let r = fx.worker(&key, "corpora", many(9)).await;
    assert_eq!(r.json["sets"], 199, "{}", r.text());
    assert_eq!(r.json["not_stored"], json!(["s9-199@1"]), "{}", r.text());
    assert_eq!(left_out().await, json!(["s9-199@1"]));
    let r = fx.worker(&key, "corpora", many(0)).await;
    assert_eq!(r.json["sets"], 0, "{}", r.text());
    assert!(left_out().await.is_null(), "the latest publication");

    // Deleting a set makes room. Who administers profiles may, and only for a set there is.
    let delete = |token: String, path: &'static str| {
        let fx = &fx;
        async move {
            let path = format!("/api/v1/corpora/{path}");
            fx.h.call(Method::DELETE, &path, Some(&token), None).await
        }
    };
    let vic = fx.h.token("vic", &["viewer"]);
    let r = delete(vic, "s0-0").await;
    assert_eq!(r.status, 403, "{}", r.text());
    for unknown in ["nothing", "s0-0?version=2"] {
        let r = delete(fx.dee.clone(), unknown).await;
        assert_eq!(r.status, 404, "{unknown}: {}", r.text());
    }
    let r = delete(fx.dee.clone(), "s0-0?version=1").await;
    assert_eq!(r.status, 204, "{}", r.text());
    assert_eq!(fx.audited("profiles.corpus.delete"), 1);
    let r = fx.worker(&key, "corpora", many(9)).await;
    assert_eq!(r.json["sets"], 1, "{}", r.text());
    assert_eq!(r.json["not_stored"], json!([]), "{}", r.text());

    // A set a measurement is to use stays until it is over.
    let done = json!({"kind": "failed", "reason": "enough", "retryable": false});
    assert_eq!(fx.report(&key, &job, &lease, done).await.status, 200);
    fx.register_version().await;
    let r = fx.measure("score", None).await;
    assert_eq!(r.status, 202, "{}", r.text());
    let used = r.json["job"]["spec"]["corpora"][0]["set"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/api/v1/corpora/{used}");
    let r = fx.h.call(Method::DELETE, &path, Some(&fx.dee), None).await;
    assert_eq!(r.code(), "in_use", "{}", r.text());
    fx.h.env.advance(Duration::from_secs(1));
    let queued = fx.jobs(&fx.dee).await;
    let open = queued.iter().find(|j| j["state"] == "queued").unwrap();
    let job = open["id"].as_str().unwrap();
    assert_eq!(fx.cancel(&fx.dee, job).await.status, 204);
    let r = fx.h.call(Method::DELETE, &path, Some(&fx.dee), None).await;
    assert_eq!(r.status, 204, "{}", r.text());
}

/// Somebody still holds a revoked key: that is on the record, once an hour.
#[tokio::test]
async fn a_revoked_key_still_in_use_is_recorded() {
    let fx = setup().await;
    let (id, key) = fx.new_key("gone").await;
    let adm = fx.h.token("adm", &["admin"]);
    let r =
        fx.h.call(
            Method::DELETE,
            &format!("/api/v1/lab/workers/{id}"),
            Some(&adm),
            None,
        )
        .await;
    assert_eq!(r.status, 204, "{}", r.text());
    for _ in 0..3 {
        assert_eq!(fx.worker(&key, "claim", json!({})).await.status, 401);
    }
    assert_eq!(fx.audited("lab.worker.revoked_use"), 1);
    let records = fx.h.audit.records();
    let rec = records
        .iter()
        .find(|r| r.action == "lab.worker.revoked_use")
        .unwrap();
    assert_eq!(rec.actor.id, format!("labworker:{id}"));
    assert_eq!(rec.status, Some(401));
    // A wrong secret for the same key is nobody's use of it.
    let wrong = format!("{}0", &key[..key.len() - 1]);
    if wrong != key {
        assert_eq!(fx.worker(&wrong, "claim", json!({})).await.status, 401);
    }
    fx.h.env.advance(Duration::from_secs(3600));
    assert_eq!(fx.worker(&key, "claim", json!({})).await.status, 401);
    assert_eq!(fx.audited("lab.worker.revoked_use"), 2);
}

/// Only a person makes a worker key, and a key ends when it says it does.
#[tokio::test]
async fn worker_keys_are_made_by_people_and_expire() {
    let h = Harness::new().await;
    let adm = h.token("adm", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &adm,
            json!({"name": "ci", "roles": ["admin"], "description": "ci"}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let machine = r.json["token"].as_str().unwrap().to_owned();
    let r = h
        .post("/api/v1/lab/workers", &machine, json!({"name": "mine"}))
        .await;
    assert_eq!(r.code(), "human_required", "{}", r.text());

    let soon = Timestamp::from_unix_seconds(common::START as i64 + 3600).unwrap();
    let r = h
        .post(
            "/api/v1/lab/workers",
            &adm,
            json!({"name": "short", "expires_at": soon}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text());
    let key = r.json["token"].as_str().unwrap().to_owned();
    let r = h.get("/api/v1/lab/worker/waiting", &key).await;
    assert_eq!(r.status, 200, "{}", r.text());

    h.env.advance(Duration::from_secs(3600));
    let r = h.get("/api/v1/lab/worker/waiting", &key).await;
    assert_eq!(r.code(), "token_expired", "{}", r.text());
    // With no key that works, nothing is queued for nobody.
    let dee = h.token("dee", &["deception"]);
    let miss = record_miss(&h, b"GET / HTTP/1.1\r\n\r\n").await;
    let r = h
        .post(&format!("/api/v1/misses/{miss}/replay"), &dee, json!({}))
        .await;
    assert_eq!(r.code(), "not_configured", "{}", r.text());
}
