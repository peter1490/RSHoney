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

use bytes::Bytes;
use rsh_api::ids::MissId;
use rsh_api::modules::profiles::model::Miss;
use rsh_api::store::Repository;
use rsh_base::{SystemEnv, TestEnv};
use rsh_core::Sha256Digest;
use rsh_core::ports::ObjectStore;
use rsh_lab::runner::client::Token;
use rsh_lab::runner::{Done, Options, Worker};
use serde_json::{Value, json};

use super::common::{self, Harness};

fn checkout() -> PathBuf {
    std::fs::canonicalize(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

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

impl Fx {
    /// A miss of `nginx@1.30.9` whose stored request is `request`, with a replay queued.
    async fn queued_miss(&self, request: &[u8]) -> String {
        let sha256 = Sha256Digest::of(request);
        let objects = self.h.app.port::<dyn ObjectStore>().unwrap();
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
        let misses = self.h.app.port::<dyn Repository<Miss>>().unwrap();
        misses.insert(&id, miss).await.unwrap();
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
    let fx = setup().await;
    let manifest = checkout().join("profiles/apache-httpd/2.4.72/bundle/manifest.yaml");
    let digest = Sha256Digest::of(&std::fs::read(manifest).unwrap()).to_hex();
    let profile = "apache-httpd@2.4.72";
    common::seed_profile_version(&fx.h, &fx.dee, profile, &digest, "development").await;
    for kind in ["score", "drift"] {
        let r =
            fx.h.post(
                "/api/v1/profiles/apache-httpd/lab-jobs",
                &fx.dee,
                json!({"version": "2.4.72", "kind": kind}),
            )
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

#[tokio::test]
async fn a_miss_is_replayed_against_its_reference() {
    const NGINX: &str = "nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce";
    if !has_image(NGINX) || !has_image(rsh_lab::isolation::RELAY_IMAGE) {
        eprintln!("skipped: needs Docker with the nginx 1.30.9 and relay images");
        return;
    }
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
