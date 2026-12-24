//! What a kill switch tells the person who engaged it, what release puts back, and the
//! changes of a decoy that one person may not make alone or that must reach the nodes at once.
//!
//! The persona and records are invented for the test (documentation addresses); no product
//! facts are claimed.

use super::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::fleet::model::{KillSwitch, LocalSigner, Published, SignError, Signer};
use rsh_api::modules::fleet::state::{DESIRED_KEY, KILL_KEY};
use rsh_api::modules::shared::Stored;
use rsh_api::store::{Keyed, MemoryRepository, Repository, StoreError, Versioned};
use rsh_base::{BoxFuture, TestEnv};
use rsh_core::Timestamp;
use rsh_core::fleet::Decoy;
use rsh_core::fleet::signing::{SignedDocument, TrustedKeys};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// One change of a decoy specification.
type Edit = fn(&mut Value);

/// A signer that can be made to fail, or to say nothing at all about kill lists.
struct Breakable {
    inner: LocalSigner,
    broken: Arc<AtomicBool>,
    mute: Arc<AtomicBool>,
}

impl Signer for Breakable {
    fn key_id(&self) -> String {
        self.inner.key_id()
    }

    fn sign<'a>(
        &'a self,
        kind: &'a str,
        payload: &'a Value,
    ) -> BoxFuture<'a, Result<SignedDocument, SignError>> {
        if self.mute.load(Ordering::SeqCst) && kind.contains("kill-switches") {
            return Box::pin(std::future::pending());
        }
        if self.broken.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SignError("signing service unreachable".into())) });
        }
        self.inner.sign(kind, payload)
    }
}

/// A repository whose writes of existing records can be made to fail with `error`.
struct Faulty<V> {
    inner: MemoryRepository<V>,
    fail: Arc<AtomicBool>,
    error: fn() -> StoreError,
}

impl<V> Repository<V> for Faulty<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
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
        self.inner.insert(id, value)
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        if self.fail.load(Ordering::SeqCst) {
            let error = (self.error)();
            return Box::pin(async move { Err(error) });
        }
        self.inner.update(id, expected, value)
    }

    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.delete(id, expected)
    }

    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
        self.inner.scan(limit)
    }
}

const EU: [&str; 3] = ["198.51.100.10", "198.51.100.11", "198.51.100.12"];
/// Tunnel keys of the two sensors.
const KEY_EU: &str = "dGVzdC1rZXktZXU";
const KEY_US: &str = "dGVzdC1rZXktdXM";
/// An address that is not of a private or documentation range, so it counts as public.
const PUBLIC: &str = "100.64.7.1";

struct Estate {
    h: Harness,
    trusted: TrustedKeys,
    broken: Arc<AtomicBool>,
    mute: Arc<AtomicBool>,
    /// Makes writes of the published documents lose against another writer.
    contended: Arc<AtomicBool>,
    /// Makes writes of decoy records fail.
    frozen: Arc<AtomicBool>,
    ids: TestEnv,
    persona: String,
    sensor: String,
    /// The sensor of group `us`.
    us: String,
    dee: String,
    dan: String,
    ann: String,
    /// Token of the farm node `farm-1`.
    node: String,
}

/// One sensor of group `eu`, one of `us`, one active farm node.
async fn estate() -> Estate {
    let inner = LocalSigner::generate(&TestEnv::new(common::START, 99));
    let mut trusted = TrustedKeys::new();
    trusted.insert(inner.key_id(), inner.verifying_key());
    let broken = Arc::new(AtomicBool::new(false));
    let mute = Arc::new(AtomicBool::new(false));
    let contended = Arc::new(AtomicBool::new(false));
    let frozen = Arc::new(AtomicBool::new(false));
    let signer = Arc::new(Breakable {
        inner,
        broken: broken.clone(),
        mute: mute.clone(),
    });
    let published = Arc::new(Faulty::<Published> {
        inner: MemoryRepository::new(16),
        fail: contended.clone(),
        error: || StoreError::Conflict { current: 0 },
    });
    let decoys = Arc::new(Faulty::<Stored<Decoy>> {
        inner: MemoryRepository::new(1000),
        fail: frozen.clone(),
        error: || StoreError::Unavailable("disk full".into()),
    });
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn Signer>(signer)
            .with_port::<dyn Repository<Published>>(published)
            .with_port::<dyn Repository<Stored<Decoy>>>(decoys)
    })
    .await;
    let dee = h.token("dee", &["deception"]);
    let dan = h.token("dan", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let ids = TestEnv::new(common::START, 4321);

    let r = h
        .post(
            "/api/v1/personas",
            &dee,
            json!({
                "persona": "edge-01",
                "host": {"hostname": "edge-01", "fqdn": "edge-01.corp.example", "dns_domain": "corp.example"},
                "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
                "timezone": "UTC",
                "install_date": "2025-01-01T00:00:00Z",
                "last_boot": "2025-12-01T00:00:00Z",
                "accounts": [{"username": "admin", "role": "administrator", "password": "Example-Honey-1", "honey": true}]
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let persona = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/profile-versions",
            &dee,
            json!({"profile": "example-edge@1.0.0", "bundle_sha256": "ab".repeat(32), "channel": "development"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let sensor = rsh_core::SensorId::generate(&ids).to_string();
    let us = rsh_core::SensorId::generate(&ids).to_string();
    for (id, name, group, addresses, key) in [
        (&sensor, "sensor-eu-1", "eu", EU.to_vec(), KEY_EU),
        (&us, "sensor-us-1", "us", vec!["203.0.113.5"], KEY_US),
    ] {
        let r = h
            .post(
                "/api/v1/sensors",
                &dee,
                json!({"id": id, "name": name, "group": group, "addresses": addresses,
                       "tunnel_public_key": key, "state": "active"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }
    let r = h
        .post(
            "/api/v1/farm-nodes",
            &dee,
            json!({"name": "farm-1", "max_sessions": 2, "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .post("/api/v1/farm-nodes/farm-1/credentials", &dee, json!({}))
        .await;
    let node = r.json["token"].as_str().unwrap().to_owned();
    Estate {
        h,
        trusted,
        broken,
        mute,
        contended,
        frozen,
        ids,
        persona,
        sensor,
        us,
        dee,
        dan,
        ann,
        node,
    }
}

impl Estate {
    async fn decoy(&self, address: &str, active: bool) -> String {
        let r = self.new_decoy(address, "eu").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        let id = r.json["id"].as_str().unwrap().to_owned();
        if active {
            let r = self.lifecycle(&id, "active").await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        }
        id
    }

    /// Creates a draft decoy on `address` in `group` and returns the answer.
    async fn new_decoy(&self, address: &str, group: &str) -> Resp {
        let id = rsh_core::DecoyId::generate(&self.ids).to_string();
        self.h
            .post(
                "/api/v1/decoys",
                &self.dee,
                json!({"id": id, "persona": self.persona,
                       "profiles": [{"profile": "example-edge@1.0.0", "surfaces": [{"port": 22, "protocol": "ssh"}]}],
                       "addresses": [address], "sensor_group": group, "exposure": "internal",
                       "lifecycle": "draft"}),
            )
            .await
    }

    async fn lifecycle(&self, decoy: &str, state: &str) -> Resp {
        let path = format!("/api/v1/decoys/{decoy}");
        let etag = self.h.get(&path, &self.dee).await.etag();
        let r = self
            .h
            .call_with(
                Method::POST,
                &format!("{path}/lifecycle"),
                Some(&self.dee),
                Some(json!({"state": state})),
                &[("if-match", &etag)],
            )
            .await;
        if r.status == StatusCode::OK {
            self.h.contract().check("setDecoyLifecycle", &r);
        }
        r
    }

    async fn replace(&self, decoy: &str, change: impl FnOnce(&mut Value)) -> Resp {
        let path = format!("/api/v1/decoys/{decoy}");
        let current = self.h.get(&path, &self.dee).await;
        let mut spec = current.json["spec"].clone();
        change(&mut spec);
        let r = self
            .h
            .call_with(
                Method::PUT,
                &path,
                Some(&self.dee),
                Some(spec),
                &[("if-match", &current.etag())],
            )
            .await;
        self.h.contract().check("replaceDecoy", &r);
        r
    }

    async fn spec(&self, path: &str) -> Value {
        let r = self.h.get(path, &self.dee).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        r.json["spec"].clone()
    }

    async fn lifecycle_of(&self, decoy: &str) -> String {
        let spec = self.spec(&format!("/api/v1/decoys/{decoy}")).await;
        spec["lifecycle"].as_str().unwrap().to_owned()
    }

    async fn engage(&self, scope: &str, target: Option<&str>) -> Resp {
        let mut body = json!({"scope": scope, "reason": "drill"});
        if let Some(t) = target {
            body["target"] = json!(t);
        }
        let r = self.h.post("/api/v1/kill-switches", &self.ann, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        self.h.contract().check("engageKillSwitch", &r);
        r
    }

    /// Two persons: filed and executed by one, approved by another.
    async fn two_persons(&self, kind: &str, object: &str, change: Value) -> Resp {
        self.two_of(&self.dee, &self.dan, kind, object, change)
            .await
    }

    /// Files a request and returns the answer.
    async fn request(&self, who: &str, kind: &str, object: &str, change: Value) -> Resp {
        self.h
            .post(
                "/api/v1/approvals",
                who,
                json!({"kind": kind, "object_id": object, "change": change, "reason": "CHG-1"}),
            )
            .await
    }

    /// [`Self::two_persons`], by these two.
    async fn two_of(
        &self,
        first: &str,
        second: &str,
        kind: &str,
        object: &str,
        change: Value,
    ) -> Resp {
        let r = self.request(first, kind, object, change).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        let id = r.json["id"].as_str().unwrap().to_owned();
        self.approve_and_execute(&id, first, second).await
    }

    async fn approve_and_execute(&self, id: &str, first: &str, second: &str) -> Resp {
        let r = self
            .h
            .post(
                &format!("/api/v1/approvals/{id}/approve"),
                second,
                json!({}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let r = self
            .h
            .post(&format!("/api/v1/approvals/{id}/execute"), first, json!({}))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        r
    }

    /// New access tokens, after the clock was moved past the old ones.
    fn sign_in_again(&mut self) {
        self.dee = self.h.token("dee", &["deception"]);
        self.dan = self.h.token("dan", &["deception"]);
        self.ann = self.h.token("ann", &["analyst"]);
    }

    async fn sensor_token(&self, sensor: &str) -> String {
        let r = self
            .h
            .post(
                &format!("/api/v1/sensors/{sensor}/credentials"),
                &self.dee,
                json!({"ttl_days": 30}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        r.json["token"].as_str().unwrap().to_owned()
    }

    async fn new_sensor(&self, name: &str, key: &str, group: &str, address: &str) -> Resp {
        let id = rsh_core::SensorId::generate(&self.ids).to_string();
        self.h
            .post(
                "/api/v1/sensors",
                &self.dee,
                json!({"id": id, "name": name, "group": group, "addresses": [address],
                       "tunnel_public_key": key, "state": "active"}),
            )
            .await
    }

    async fn put_sensor(&self, sensor: &str, change: impl FnOnce(&mut Value)) -> Resp {
        let path = format!("/api/v1/sensors/{sensor}");
        let current = self.h.get(&path, &self.dee).await;
        let mut spec = current.json["spec"].clone();
        change(&mut spec);
        let r = self
            .h
            .call_with(
                Method::PUT,
                &path,
                Some(&self.dee),
                Some(spec),
                &[("if-match", &current.etag())],
            )
            .await;
        self.h.contract().check("replaceSensor", &r);
        r
    }

    async fn delete_sensor(&self, sensor: &str) -> Resp {
        let path = format!("/api/v1/sensors/{sensor}");
        let etag = self.h.get(&path, &self.dee).await.etag();
        let r = self
            .h
            .call_with(
                Method::DELETE,
                &path,
                Some(&self.dee),
                None,
                &[("if-match", &etag)],
            )
            .await;
        self.h.contract().check("deleteSensor", &r);
        r
    }

    async fn switch(&self, id: &str) -> Value {
        let r = self
            .h
            .get(&format!("/api/v1/kill-switches/{id}"), &self.ann)
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        self.h.contract().check("getKillSwitch", &r);
        r.json.clone()
    }

    fn verified(&self, doc: &SignedDocument) -> Value {
        doc.verify(&doc.kind, &self.trusted, 1 << 22)
            .expect("signature verifies")
    }

    /// The farm's desired state as last published.
    async fn published(&self) -> Value {
        let repo = self.h.app.port::<dyn Repository<Published>>().unwrap();
        let p = repo.get("desired_state").await.unwrap().unwrap().value;
        self.verified(&p.documents["farm"])
    }

    /// The farm node asks for the kill list, saying what it has applied.
    async fn pull(&self, generation: u64, status: &str) -> Value {
        let r = self.ask(&self.node, generation, status).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        self.h.contract().check("pullKillSwitches", &r);
        self.verified(&serde_json::from_value(r.json.clone()).unwrap())
    }

    /// The node `token` asks for the kill list.
    async fn ask(&self, token: &str, generation: u64, status: &str) -> Resp {
        let generation = generation.to_string();
        self.h
            .call_with(
                Method::GET,
                "/api/v1/nodes/kill-switches",
                Some(token),
                None,
                &[
                    ("rsh-kill-generation", &generation),
                    ("rsh-kill-status", status),
                ],
            )
            .await
    }

    /// The desired state the node `token` pulls.
    async fn desired(&self, token: &str) -> Value {
        let r = self.h.get("/api/v1/nodes/desired-state", token).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        self.h.contract().check("pullDesiredState", &r);
        self.verified(&serde_json::from_value(r.json.clone()).unwrap())
    }

    /// The row of `node` on switch `id`.
    async fn node_row(&self, id: &str, node: &str) -> Value {
        let shown = self.switch(id).await;
        shown["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["node"] == node)
            .unwrap_or_else(|| panic!("no row of {node}: {shown}"))
            .clone()
    }
}

fn entry<'a>(state: &'a Value, list: &str, id: &str) -> Option<&'a Value> {
    state[list].as_array()?.iter().find(|x| x["id"] == id)
}

fn engaged_ids(list: &Value) -> Vec<&str> {
    list["engaged"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn a_switch_shows_whether_each_node_applied_it() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    let r = e.engage("decoy", Some(&decoy)).await;
    let ksw = r.json["id"].as_str().unwrap().to_owned();
    // The farm node and both sensors have a row each.
    let of = |v: &Value| {
        let nodes = v["nodes"].as_array().unwrap().clone();
        assert_eq!(nodes.len(), 3, "{v}");
        let farm = nodes.iter().find(|n| n["node"] == "farm_node:farm-1");
        farm.expect("row of the farm node")["status"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    // The node was never heard from.
    assert_eq!(of(&r.json), "silent");
    let list = e.pull(0, "missing").await;
    assert_eq!(engaged_ids(&list), [ksw.as_str()]);
    assert_eq!(of(&e.switch(&ksw).await), "pending");
    let generation = list["generation"].as_u64().unwrap();
    // A node claiming a list newer than any published says nothing about this one.
    e.pull(generation + 100, "applied").await;
    assert_eq!(of(&e.switch(&ksw).await), "ahead");
    e.pull(generation, "applied").await;
    let shown = e.switch(&ksw).await;
    assert_eq!(of(&shown), "applied");
    let farm = e.node_row(&ksw, "farm_node:farm-1").await;
    assert_eq!(farm["list_status"], "applied");
    // A sensor reports the same way, and its row shows it.
    let sensor = format!("sensor:{}", e.us);
    assert_eq!(e.node_row(&ksw, &sensor).await["status"], "silent");
    let token = e.sensor_token(&e.us).await;
    let r = e.ask(&token, generation, "stale").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let row = e.node_row(&ksw, &sensor).await;
    assert_eq!(row["status"], "applied");
    assert_eq!(row["generation"], generation);
    assert_eq!(row["list_status"], "stale");
    assert!(row["reported_at"].is_string(), "{row}");
    // A record stored before these fields existed still loads.
    let mut old = shown.clone();
    for field in ["previous", "kill_list_generation", "nodes"] {
        old.as_object_mut().unwrap().remove(field);
    }
    serde_json::from_value::<KillSwitch>(old).unwrap();
    let r = e.h.get("/api/v1/kill-switches", &e.ann).await;
    e.h.contract().check("listKillSwitches", &r);
    assert_eq!(of(&r.json["items"][0]), "applied");
    // A later switch is not applied by the node until it has that list.
    let r = e.engage("twin_farm", None).await;
    assert_eq!(of(&r.json), "pending");
    e.h.env.advance(Duration::from_secs(3600));
    let ann = e.h.token("ann", &["analyst"]);
    let r =
        e.h.get(
            &format!("/api/v1/kill-switches/{}", r.json["id"].as_str().unwrap()),
            &ann,
        )
        .await;
    assert_eq!(of(&r.json), "silent");
    // What was applied an hour ago says nothing about now.
    let first = e.h.get(&format!("/api/v1/kill-switches/{ksw}"), &ann).await;
    assert_eq!(of(&first.json), "silent", "{}", first.text());
    let farm = first.json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node"] == "farm_node:farm-1")
        .unwrap();
    assert!(farm["reported_at"].is_string(), "{farm}");
}

#[tokio::test]
async fn a_switch_that_cannot_be_published_says_so() {
    let mut e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    e.pull(0, "missing").await;
    e.broken.store(true, Ordering::SeqCst);
    let r = e.engage("decoy", Some(&decoy)).await;
    let why = r.json["publication_error"].as_str().unwrap_or_default();
    assert!(why.contains("sign"), "{}", r.text());
    assert!(r.json["desired_state_error"].is_string(), "{}", r.text());
    let ksw = r.json["id"].as_str().unwrap().to_owned();
    // Engaged and recorded all the same, and it goes out when signing works again.
    assert_eq!(e.lifecycle_of(&decoy).await, "paused");
    assert_eq!(e.switch(&ksw).await["publication_error"], why);
    e.broken.store(false, Ordering::SeqCst);
    e.h.env.advance(Duration::from_secs(31));
    let list = e.pull(0, "missing").await;
    assert_eq!(engaged_ids(&list), [ksw.as_str()]);
    // It is out: the switch no longer says that it is not.
    e.sign_in_again();
    let shown = e.switch(&ksw).await;
    assert!(shown["publication_error"].is_null(), "{shown}");
    assert!(shown["kill_list_generation"].is_u64(), "{shown}");
}

#[tokio::test]
async fn a_kill_does_not_wait_for_a_fleet_that_validates() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    // No sensor owns this address: this decoy does not validate. It is left out, the person
    // who activated it is told, and the rest of the fleet is published.
    let stray = e.decoy("192.0.2.200", false).await;
    let r = e.lifecycle(&stray, "active").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let why = r.json["publication_error"].as_str().unwrap_or_default();
    assert!(why.contains("not owned"), "{}", r.text());
    assert_eq!(
        r.json["publication"]["left_out"][0]["object"],
        format!("decoy:{stray}")
    );
    let state = e.published().await;
    assert!(entry(&state, "decoys", &decoy).is_some());
    assert!(entry(&state, "decoys", &stray).is_none());

    let r = e.engage("decoy", Some(&decoy)).await;
    assert!(r.json["publication_error"].is_null(), "{}", r.text());
    assert!(r.json["desired_state_error"].is_null(), "{}", r.text());
    let list = e.pull(0, "missing").await;
    assert_eq!(engaged_ids(&list), [r.json["id"].as_str().unwrap()]);
    let state = e.published().await;
    assert_eq!(
        entry(&state, "decoys", &decoy).unwrap()["lifecycle"],
        "paused"
    );
}

#[tokio::test]
async fn of_two_decoys_on_one_address_the_serving_one_stays() {
    let e = estate().await;
    let early = e.decoy(EU[0], false).await;
    e.h.env.advance(Duration::from_secs(5));
    let late = e.decoy(EU[0], true).await;
    let r = e.lifecycle(&early, "active").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        r.json["publication"]["left_out"][0]["object"],
        format!("decoy:{early}"),
        "{}",
        r.text()
    );
    assert!(r.json["publication_error"].is_string(), "{}", r.text());
    let state = e.published().await;
    assert!(entry(&state, "decoys", &late).is_some(), "{state}");
    assert!(entry(&state, "decoys", &early).is_none(), "{state}");
}

#[tokio::test]
async fn release_puts_back_what_no_other_switch_covers() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    let other = e.decoy(EU[1], true).await;
    let group = e.engage("sensor_group", Some("eu")).await;
    let group = group.json["id"].as_str().unwrap().to_owned();
    let single = e.engage("decoy", Some(&decoy)).await;
    let single = single.json["id"].as_str().unwrap().to_owned();
    let state = e.published().await;
    assert_eq!(entry(&state, "sensors", &e.sensor).unwrap()["killed"], true);

    e.two_persons("killswitch.release", &group, json!({})).await;
    assert_eq!(e.lifecycle_of(&other).await, "active");
    assert_eq!(e.lifecycle_of(&decoy).await, "paused", "still covered");
    let state = e.published().await;
    assert_ne!(entry(&state, "sensors", &e.sensor).unwrap()["killed"], true);
    let list = e.pull(0, "missing").await;
    assert_eq!(engaged_ids(&list), [single.as_str()]);

    e.two_persons("killswitch.release", &single, json!({}))
        .await;
    assert_eq!(e.lifecycle_of(&decoy).await, "active");
    let list = e.pull(0, "missing").await;
    assert!(engaged_ids(&list).is_empty());
}

#[tokio::test]
async fn a_killed_sensor_stays_down_until_every_switch_on_it_is_released() {
    let e = estate().await;
    let path = format!("/api/v1/sensors/{}", e.sensor);
    let sensor = e.engage("sensor", Some(&e.sensor)).await;
    let sensor = sensor.json["id"].as_str().unwrap().to_owned();
    assert_eq!(e.spec(&path).await["state"], "down");
    let killed = |state: &Value| entry(state, "sensors", &e.sensor).unwrap()["killed"] == true;
    assert!(killed(&e.published().await));
    let global = e.engage("global", None).await;
    let global = global.json["id"].as_str().unwrap().to_owned();

    e.two_persons("killswitch.release", &sensor, json!({}))
        .await;
    assert_eq!(e.spec(&path).await["state"], "down", "the global switch");
    assert!(killed(&e.published().await));
    e.two_persons("killswitch.release", &global, json!({}))
        .await;
    assert_eq!(e.spec(&path).await["state"], "active");
    assert_eq!(e.spec("/api/v1/farm-nodes/farm-1").await["state"], "active");
    assert!(!killed(&e.published().await));
}

#[tokio::test]
async fn a_twin_farm_switch_leaves_the_farm_serving() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    let r = e.engage("twin_farm", None).await;
    let ksw = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        e.spec("/api/v1/farm-nodes/farm-1").await["state"],
        "active",
        "replica traffic continues"
    );
    assert_eq!(e.lifecycle_of(&decoy).await, "active");
    assert_eq!(e.published().await["twins_disabled"], true);
    e.two_persons("killswitch.release", &ksw, json!({})).await;
    assert_ne!(e.published().await["twins_disabled"], true);
}

#[tokio::test]
async fn a_sensor_switch_covers_the_decoys_on_its_addresses() {
    let e = estate().await;
    let later = e.decoy(EU[1], false).await;
    e.engage("sensor", Some(&e.sensor)).await;
    let r = e.lifecycle(&later, "active").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    assert!(r.text().contains("kill switch"), "{}", r.text());
}

#[tokio::test]
async fn changes_of_a_deployed_decoy_reach_the_nodes_at_once() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    let published = |state: &Value| {
        entry(state, "decoys", &decoy).map(|d| {
            (
                d["lifecycle"].as_str().unwrap().to_owned(),
                d["addresses"].clone(),
            )
        })
    };
    assert_eq!(
        published(&e.published().await),
        Some(("active".into(), json!([EU[0]])))
    );
    let r = e.lifecycle(&decoy, "paused").await;
    assert!(r.json["publication"]["generation"].is_u64(), "{}", r.text());
    assert_eq!(published(&e.published().await).unwrap().0, "paused");
    let r = e.replace(&decoy, |s| s["addresses"] = json!([EU[1]])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json["publication"]["generation"].is_u64(), "{}", r.text());
    assert_eq!(published(&e.published().await).unwrap().1, json!([EU[1]]));
    let r = e.lifecycle(&decoy, "retired").await;
    assert!(r.json["publication"]["generation"].is_u64(), "{}", r.text());
    assert_eq!(published(&e.published().await), None);
    // A publication that fails is the caller's to know.
    let other = e.decoy(EU[2], true).await;
    e.broken.store(true, Ordering::SeqCst);
    let r = e.lifecycle(&other, "retired").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json["publication_error"].is_string(), "{}", r.text());
}

#[tokio::test]
async fn one_person_cannot_widen_an_internet_facing_decoy() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    e.two_persons(
        "decoy.exposure",
        &decoy,
        json!({"exposure": "external_unattributed"}),
    )
    .await;
    let wider: [(&str, Edit); 3] = [
        ("address", |s| s["addresses"] = json!([EU[0], EU[1]])),
        ("surface", |s| {
            s["profiles"][0]["surfaces"] =
                json!([{"port": 22, "protocol": "ssh"}, {"port": 2222, "protocol": "ssh"}]);
        }),
        ("group", |s| s["sensor_group"] = json!("us")),
    ];
    for (what, change) in wider {
        let r = e.replace(&decoy, change).await;
        assert_eq!(r.code(), "approval_required", "{what}: {}", r.text());
    }
    // Rotating replaces addresses, but not the group that carries them.
    let path = format!("/api/v1/decoys/{decoy}");
    let etag = e.h.get(&path, &e.dee).await.etag();
    let r =
        e.h.call_with(
            Method::POST,
            &format!("{path}/rotate"),
            Some(&e.dee),
            Some(
                json!({"addresses": ["203.0.113.5"], "sensor_group": "us", "reason": "burned",
                        "persona": rsh_core::PersonaId::generate(&e.ids).to_string()}),
            ),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    // With the second person it goes, and reaches the nodes.
    e.two_persons(
        "decoy.exposure",
        &decoy,
        json!({"addresses": [EU[0], EU[1]]}),
    )
    .await;
    let state = e.published().await;
    assert_eq!(
        entry(&state, "decoys", &decoy).unwrap()["addresses"],
        json!([EU[0], EU[1]])
    );
    // Taking something away stays one person's action.
    let r = e.replace(&decoy, |s| s["addresses"] = json!([EU[1]])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = e
        .replace(&decoy, |s| s["exposure"] = json!("internal"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // Inside, one person widens as before.
    let r = e
        .replace(&decoy, |s| s["addresses"] = json!([EU[1], EU[2]]))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn an_expired_callback_costs_its_decoy_only() {
    let mut e = estate().await;
    let other = e.decoy(EU[0], true).await;
    let third = e.decoy(EU[2], true).await;
    let lab = e.decoy(EU[1], true).await;
    e.two_persons(
        "decoy.exposure",
        &lab,
        json!({"exposure": "external_unattributed"}),
    )
    .await;
    let ada = e.h.token("ada", &["admin"]);
    let abe = e.h.token("abe", &["admin"]);
    let egress = json!({"egress": {"mode": "fake_internet", "controlled_callback": {
        "destination": "192.0.2.50:4444", "expires_at": "2026-01-01T00:10:00Z", "max_bytes": 4096}}});
    e.two_of(&ada, &abe, "decoy.egress_policy", &lab, egress)
        .await;
    assert!(entry(&e.published().await, "decoys", &lab).is_some());
    e.h.env.advance(Duration::from_secs(3600));
    e.sign_in_again();

    // A withdrawal goes out, without the decoy whose exception ran out.
    let r = e.lifecycle(&third, "retired").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json["publication_error"].is_null(), "{}", r.text());
    let state = e.published().await;
    assert!(entry(&state, "decoys", &third).is_none());
    assert!(entry(&state, "decoys", &lab).is_none(), "expired callback");
    assert!(entry(&state, "decoys", &other).is_some());
    // So does a kill.
    let r = e.engage("decoy", Some(&other)).await;
    assert!(r.json["desired_state_error"].is_null(), "{}", r.text());
    let state = e.published().await;
    assert_eq!(
        entry(&state, "decoys", &other).unwrap()["lifecycle"],
        "paused"
    );
    // And whoever publishes is told what is missing and why.
    let r =
        e.h.post("/api/v1/desired-state/publish", &e.dee, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let left = r.json["left_out"].as_array().unwrap();
    assert!(
        left.iter()
            .any(|l| l["object"] == format!("decoy:{lab}") && l["code"] == "callback_expired"),
        "{}",
        r.text()
    );
}

#[tokio::test]
async fn nothing_a_sensor_switch_holds_comes_back_under_another_record() {
    let e = estate().await;
    let engaged = e.engage("sensor", Some(&e.sensor)).await;
    let ksw = engaged.json["id"].as_str().unwrap().to_owned();
    // A new record with the killed sensor's key, or with one of its addresses.
    for (name, key, address) in [
        ("same-key", KEY_EU, "192.0.2.9"),
        ("same-address", "b3RoZXIta2V5", EU[0]),
    ] {
        let r = e.new_sensor(name, key, "lab", address).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{name}: {}", r.text());
        assert!(r.text().contains("kill switch"), "{name}: {}", r.text());
    }
    // Another sensor takes one of its addresses, or its key.
    let r = e
        .put_sensor(&e.us, |s| s["addresses"] = json!(["203.0.113.5", EU[0]]))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    let r = e
        .put_sensor(&e.us, |s| s["tunnel_public_key"] = json!(KEY_EU))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    // The killed record itself: not given another key, address or group, not brought back.
    let changes: [(&str, Edit); 4] = [
        ("key", |s| s["tunnel_public_key"] = json!("bmV3LWtleQ")),
        ("address", |s| s["addresses"] = json!(["192.0.2.9"])),
        ("group", |s| s["group"] = json!("us")),
        ("state", |s| s["state"] = json!("active")),
    ];
    for (what, change) in changes {
        let r = e.put_sensor(&e.sensor, change).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{what}: {}", r.text());
    }
    let r = e.delete_sensor(&e.sensor).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    // Retiring stops more, not less.
    let r = e
        .put_sensor(&e.sensor, |s| s["state"] = json!("retired"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // Released by two, the address is free again.
    e.two_persons("killswitch.release", &ksw, json!({})).await;
    let r = e
        .new_sensor("after", "b3RoZXIta2V5", "lab", "192.0.2.9")
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
}

#[tokio::test]
async fn a_decoy_does_not_leave_the_switch_that_holds_it() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    let draft = e.decoy(EU[1], false).await;
    let engaged = e.engage("sensor_group", Some("eu")).await;
    let ksw = engaged.json["id"].as_str().unwrap().to_owned();
    // Moved to a group that is not killed, it could be activated there.
    for id in [&decoy, &draft] {
        let r = e.replace(id, |s| s["sensor_group"] = json!("us")).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    }
    let r = e.replace(&decoy, |s| s["addresses"] = json!([EU[2]])).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    // A new record on an address of a killed sensor is under the switch whatever group it
    // names: it cannot be brought up.
    let r = e.new_decoy(EU[0], "us").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let under = r.json["id"].as_str().unwrap().to_owned();
    let r = e.lifecycle(&under, "active").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    e.two_persons("killswitch.release", &ksw, json!({})).await;
    let r = e.replace(&draft, |s| s["sensor_group"] = json!("us")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // A switch on one decoy holds its address too.
    e.engage("decoy", Some(&decoy)).await;
    let r = e.new_decoy(EU[0], "eu").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    let r = e.replace(&decoy, |s| s["addresses"] = json!([EU[2]])).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
}

#[tokio::test]
async fn a_switch_on_nothing_is_refused_or_says_so() {
    let e = estate().await;
    e.decoy(EU[0], true).await;
    let unknown = [
        ("sensor_group", "EU".to_owned()),
        ("decoy", rsh_core::DecoyId::generate(&e.ids).to_string()),
        ("sensor", rsh_core::SensorId::generate(&e.ids).to_string()),
        ("session", rsh_core::SessionId::generate(&e.ids).to_string()),
    ];
    for (scope, target) in unknown {
        let r =
            e.h.post(
                "/api/v1/kill-switches",
                &e.ann,
                json!({"scope": scope, "target": target, "reason": "drill"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{scope}: {}", r.text());
    }
    let r = e.engage("sensor_group", Some("eu")).await;
    assert!(r.json["notice"].is_null(), "{}", r.text());
    // A group with nothing deployed under it is accepted, and says so.
    let r = e.new_decoy("192.0.2.30", "lab").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = e.engage("sensor_group", Some("lab")).await;
    let notice = r.json["notice"].as_str().unwrap_or_default();
    assert!(notice.contains("nothing deployed"), "{}", r.text());
}

#[tokio::test]
async fn a_public_address_needs_two_people_whatever_the_label_says() {
    let e = estate().await;
    let inside = e.decoy(EU[0], true).await;
    let r = e
        .put_sensor(&e.sensor, |s| {
            s["addresses"] = json!([EU[0], EU[1], EU[2], PUBLIC, "100.64.7.2"]);
        })
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // Labelled internal, on a public address: not live on one person's word.
    let decoy = e.decoy(PUBLIC, false).await;
    let r = e.lifecycle(&decoy, "active").await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    let r = e
        .replace(&inside, |s| s["addresses"] = json!([EU[0], PUBLIC]))
        .await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    // With two it goes, under an honest class.
    e.two_persons(
        "decoy.exposure",
        &decoy,
        json!({"exposure": "external_unattributed"}),
    )
    .await;
    let r = e.lifecycle(&decoy, "active").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(entry(&e.published().await, "decoys", &decoy).is_some());

    // The organisation's own public ranges, changed by two people only.
    e.two_persons(
        "decoy.exposure",
        "internal_ranges",
        json!({"ranges": ["100.64.0.0/10"]}),
    )
    .await;
    let r = e.h.get("/api/v1/fleet/internal-ranges", &e.ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    e.h.contract().check("getInternalRanges", &r);
    assert_eq!(r.json["ranges"], json!(["100.64.0.0/10"]));
    assert_eq!(r.json["requested_by"], "user:dee");
    assert_eq!(r.json["approved_by"], "user:dan");
    let own = e.decoy("100.64.7.2", false).await;
    let r = e.lifecycle(&own, "active").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let state = e.published().await;
    assert_eq!(state["internal_ranges"], json!(["100.64.0.0/10"]));
    assert!(entry(&state, "decoys", &own).is_some());
}

#[tokio::test]
async fn a_retired_or_deleted_sensor_is_stopped_and_then_loses_its_credential() {
    let e = estate().await;
    e.decoy(EU[0], true).await;
    let token = e.sensor_token(&e.us).await;
    // It is the only sensor of its group.
    let r = e.put_sensor(&e.us, |s| s["state"] = json!("retired")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json["publication_error"].is_null(), "{}", r.text());
    assert!(r.json["publication"]["generation"].is_u64(), "{}", r.text());

    let list = |r: &Resp| e.verified(&serde_json::from_value(r.json.clone()).unwrap());
    let r = e.ask(&token, 0, "missing").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let first = list(&r);
    let named = entry(&first, "engaged", &format!("retired-{}", e.us));
    assert_eq!(named.expect("the list names it")["target"], e.us.as_str());
    let generation = first["generation"].as_u64().unwrap();
    // Saying "applied" before it has its document costs it nothing.
    let r = e.ask(&token, generation, "applied").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let state = e.desired(&token).await;
    assert_eq!(entry(&state, "sensors", &e.us).unwrap()["state"], "down");
    assert!(state["decoys"].as_array().unwrap().is_empty(), "{state}");
    // Now it has both, and says so: the report revokes, the next request is refused.
    let r = e.ask(&token, generation, "applied").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = e.ask(&token, generation, "applied").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());

    // Deleted: the same, with a document that does not list it at all.
    let r = e
        .new_sensor("lab-1", "bGFiLWtleQ", "lab", "192.0.2.9")
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let lab = r.json["spec"]["id"].as_str().unwrap().to_owned();
    let token = e.sensor_token(&lab).await;
    let r = e.delete_sensor(&lab).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let r = e.ask(&token, 0, "missing").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let generation = list(&r)["generation"].as_u64().unwrap();
    let state = e.desired(&token).await;
    assert!(entry(&state, "sensors", &lab).is_none(), "{state}");
    assert!(state["decoys"].as_array().unwrap().is_empty(), "{state}");
    let r = e.ask(&token, generation, "applied").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = e.ask(&token, generation, "applied").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());

    // Killed is not retired: it stops and keeps its credential for the release.
    let token = e.sensor_token(&e.sensor).await;
    e.engage("sensor", Some(&e.sensor)).await;
    let r = e.ask(&token, 0, "missing").await;
    let generation = list(&r)["generation"].as_u64().unwrap();
    let state = e.desired(&token).await;
    assert_eq!(
        entry(&state, "sensors", &e.sensor).unwrap()["state"],
        "down"
    );
    assert!(state["decoys"].as_array().unwrap().is_empty(), "{state}");
    for _ in 0..3 {
        let r = e.ask(&token, generation, "applied").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    }
}

/// What an instance whose clock is `ahead` of this one would have stored as the last
/// publication under `key`; returns its signing time.
async fn published_ahead(e: &Estate, key: &str, ahead: Duration) -> Timestamp {
    let repo = e.h.app.port::<dyn Repository<Published>>().unwrap();
    let current = repo.get(key).await.unwrap().unwrap();
    let now = Timestamp::now(e.h.env.as_ref());
    let then = Timestamp::from_unix_nanos(now.unix_nanos() + ahead.as_nanos() as i128).unwrap();
    let mut next = current.value;
    next.issued_at = then;
    next.dated_at = None;
    next.signed_at = Some(then);
    repo.update(key, current.revision, next).await.unwrap();
    then
}

fn issued(document: &Value) -> Timestamp {
    serde_json::from_value(document["issued_at"].clone()).unwrap()
}

/// Nodes count a list as a sign of life only if it was signed after every one they heard: a
/// list is signed again although nothing changed, and never earlier than the last one, not
/// after a restart and not on an instance whose clock is behind the one that signed last.
#[tokio::test]
async fn signing_times_never_go_backwards() {
    let mut e = estate().await;
    e.decoy(EU[0], true).await;
    let mut last = issued(&e.pull(0, "missing").await);
    for _ in 0..3 {
        e.h.env.advance(Duration::from_secs(31));
        let next = issued(&e.pull(0, "applied").await);
        assert!(next > last, "{next} after {last}");
        last = next;
    }
    e.sign_in_again();

    // Another instance, ten minutes ahead, signed last.
    let theirs = published_ahead(&e, KILL_KEY, Duration::from_secs(600)).await;
    let ours = e.pull(0, "applied").await;
    assert!(issued(&ours) > theirs, "{ours}");
    // It does not sign at every pull because of that.
    assert_eq!(e.pull(0, "applied").await, ours);
    let engaged = e.engage("twin_farm", None).await;
    assert!(engaged.status.is_success(), "{}", engaged.text());
    let after = e.pull(0, "applied").await;
    assert!(issued(&after) > issued(&ours), "{after}");
    assert_eq!(engaged_ids(&after).len(), 1);
    e.h.env.advance(Duration::from_secs(31));
    assert!(issued(&e.pull(0, "applied").await) > issued(&after));

    // The desired state too, signed again and published anew.
    let before = issued(&e.desired(&e.node).await);
    let theirs = published_ahead(&e, DESIRED_KEY, Duration::from_secs(600)).await;
    let again = issued(&e.desired(&e.node).await);
    assert!(again > theirs && again > before, "{again}");
    e.sign_in_again();
    e.decoy(EU[1], true).await;
    assert!(issued(&e.desired(&e.node).await) > again);

    // A clock that was wrong by hours is not followed.
    published_ahead(&e, KILL_KEY, Duration::from_secs(7_200)).await;
    let now = Timestamp::now(e.h.env.as_ref());
    assert_eq!(issued(&e.pull(0, "applied").await), now);
}

/// A newer node's status word is kept as `unknown`, with the generation it reports.
#[tokio::test]
async fn an_unknown_status_word_does_not_lose_the_report() {
    let e = estate().await;
    let engaged = e.engage("twin_farm", None).await;
    let ksw = engaged.json["id"].as_str().unwrap().to_owned();
    let generation = e.pull(0, "missing").await["generation"].as_u64().unwrap();
    e.pull(generation, "dreaming").await;
    let row = e.node_row(&ksw, "farm_node:farm-1").await;
    assert_eq!(row["status"], "applied", "{row}");
    assert_eq!(row["list_status"], "unknown", "{row}");
}

#[tokio::test]
async fn the_signed_documents_stay_fresh_and_a_restore_is_recovered_from() {
    let mut e = estate().await;
    // There is a list from the first pull on, empty.
    let first = e.pull(0, "missing").await;
    assert!(engaged_ids(&first).is_empty());
    assert_eq!(e.pull(0, "missing").await, first);
    e.h.env.advance(Duration::from_secs(31));
    let again = e.pull(0, "missing").await;
    assert_ne!(again["issued_at"], first["issued_at"], "signed again");
    assert!(again["generation"].as_u64() > first["generation"].as_u64());

    // The desired state is signed again too, as the same generation.
    e.decoy(EU[0], true).await;
    let before = e.desired(&e.node).await;
    e.h.env.advance(Duration::from_secs(61));
    let after = e.desired(&e.node).await;
    assert_eq!(after["generation"], before["generation"]);
    assert_ne!(after["issued_at"], before["issued_at"]);
    e.sign_in_again();

    let engaged = e.engage("twin_farm", None).await;
    let ksw = engaged.json["id"].as_str().unwrap().to_owned();
    // Nothing to recover from while no node is ahead.
    let r = e
        .request(&e.dee, "killswitch.release", "generation", json!({}))
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    // A node that has a list from before the restore.
    e.pull(5000, "applied").await;
    assert_eq!(
        e.node_row(&ksw, "farm_node:farm-1").await["status"],
        "ahead"
    );
    e.two_persons("killswitch.release", "generation", json!({}))
        .await;
    let list = e.pull(5000, "applied").await;
    let generation = list["generation"].as_u64().unwrap();
    assert!(generation > 5000, "{list}");
    assert_eq!(engaged_ids(&list), [ksw.as_str()], "nothing was released");
    assert!(e.published().await["generation"].as_u64().unwrap() > 5000);
    e.pull(generation, "applied").await;
    assert_eq!(
        e.node_row(&ksw, "farm_node:farm-1").await["status"],
        "applied"
    );
}

#[tokio::test]
async fn a_lost_write_is_not_taken_for_a_publication() {
    let mut e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    e.pull(0, "missing").await;
    e.contended.store(true, Ordering::SeqCst);
    let r = e.engage("decoy", Some(&decoy)).await;
    assert!(r.json["publication_error"].is_string(), "{}", r.text());
    assert!(r.json["desired_state_error"].is_string(), "{}", r.text());
    assert!(r.json["kill_list_generation"].is_null(), "{}", r.text());
    let ksw = r.json["id"].as_str().unwrap().to_owned();
    e.contended.store(false, Ordering::SeqCst);
    e.h.env.advance(Duration::from_secs(31));
    let list = e.pull(0, "missing").await;
    assert_eq!(engaged_ids(&list), [ksw.as_str()]);
    e.sign_in_again();
    assert!(e.switch(&ksw).await["publication_error"].is_null());
}

#[tokio::test]
async fn a_signer_that_never_answers_does_not_hold_the_switches() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    e.mute.store(true, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(60), e.engage("decoy", Some(&decoy)))
        .await
        .expect("engaging ends although the signer says nothing");
    let why = r.json["publication_error"].as_str().unwrap_or_default();
    assert!(why.contains("signing service"), "{}", r.text());
    assert!(r.json["desired_state_error"].is_null(), "{}", r.text());
    e.mute.store(false, Ordering::SeqCst);
    // The next switch gets through: nothing is left locked.
    let r = tokio::time::timeout(Duration::from_secs(60), e.engage("twin_farm", None))
        .await
        .expect("the lock is free");
    assert!(r.json["publication_error"].is_null(), "{}", r.text());
}

#[tokio::test]
async fn a_release_that_cannot_restore_still_reaches_the_nodes() {
    let e = estate().await;
    let decoy = e.decoy(EU[0], true).await;
    let engaged = e.engage("decoy", Some(&decoy)).await;
    let ksw = engaged.json["id"].as_str().unwrap().to_owned();
    assert_eq!(engaged_ids(&e.pull(0, "missing").await), [ksw.as_str()]);
    e.frozen.store(true, Ordering::SeqCst);
    e.two_persons("killswitch.release", &ksw, json!({})).await;
    let shown = e.switch(&ksw).await;
    assert_eq!(shown["state"], "released");
    let why = shown["not_changed"][0].as_str().unwrap_or_default();
    assert!(why.contains("not restored"), "{shown}");
    assert!(engaged_ids(&e.pull(0, "missing").await).is_empty());
}

#[tokio::test]
async fn release_says_what_comes_back_and_can_keep_decoys_paused() {
    let e = estate().await;
    let a = e.decoy(EU[0], true).await;
    let b = e.decoy(EU[1], true).await;
    let c = e.decoy(EU[2], true).await;
    let engaged = e.engage("sensor_group", Some("eu")).await;
    let ksw = engaged.json["id"].as_str().unwrap().to_owned();
    let r = e
        .request(
            &e.dee,
            "killswitch.release",
            &ksw,
            json!({"keep_paused": {"decoys": [a]}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let summary = r.json["summary"].as_str().unwrap().to_owned();
    let (back, stays) = summary.split_once("stays stopped:").expect("both lists");
    assert!(back.contains(&b) && back.contains(&c), "{summary}");
    assert!(!back.contains(&a) && stays.contains(&a), "{summary}");
    let approval = r.json["id"].as_str().unwrap().to_owned();
    // The one who approves can keep more paused.
    let path = format!("/api/v1/kill-switches/{ksw}/keep-paused");
    let unknown = rsh_core::DecoyId::generate(&e.ids).to_string();
    let r = e.h.post(&path, &e.dan, json!({"decoys": [unknown]})).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let r = e.h.post(&path, &e.dan, json!({"decoys": [b]})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    e.h.contract().check("keepPausedOnRelease", &r);
    e.approve_and_execute(&approval, &e.dee, &e.dan).await;
    assert_eq!(e.lifecycle_of(&a).await, "paused");
    assert_eq!(e.lifecycle_of(&b).await, "paused");
    assert_eq!(e.lifecycle_of(&c).await, "active");
    // Kept paused is not held: one person brings it back.
    let r = e.lifecycle(&a, "active").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

/// Nodes say which desired-state generation they apply and how many sessions are in progress,
/// in headers of their pulls; fleet health shows it and judges them by it.
#[tokio::test]
async fn nodes_say_what_they_run_and_health_judges_them_by_it() {
    let e = estate().await;
    e.decoy(EU[0], true).await;
    let sensor = e.sensor_token(&e.sensor).await;
    let generation =
        e.h.app
            .port::<dyn Repository<Published>>()
            .unwrap()
            .get("desired_state")
            .await
            .unwrap()
            .unwrap()
            .value
            .generation;
    // Long enough after the publication for a node to hold it.
    e.h.env.advance(Duration::from_secs(300));
    let ann = e.h.token("ann", &["analyst"]);
    let pull = async |token: &str, generation: &str, sessions: &str| {
        let r =
            e.h.call_with(
                Method::GET,
                "/api/v1/nodes/desired-state",
                Some(token),
                None,
                &[
                    ("rsh-desired-generation", generation),
                    ("rsh-active-sessions", sessions),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    };
    let node = async |kind: &str, id: &str| {
        let r = e.h.get("/api/v1/fleet/health", &ann).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        e.h.contract().check("getFleetHealth", &r);
        r.json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["kind"] == kind && n["id"] == id)
            .cloned()
            .unwrap()
    };
    pull(&sensor, "0", "4").await;
    let shown = node("sensor", &e.sensor).await;
    assert_eq!(shown["status"], "lagging", "{shown}");
    assert_eq!(shown["telemetry"]["active_sessions"], 4, "{shown}");
    assert!(
        shown["telemetry"]["applied_generation"].is_null(),
        "{shown}"
    );
    pull(&sensor, &generation.to_string(), "1").await;
    let shown = node("sensor", &e.sensor).await;
    assert_eq!(shown["status"], "ok", "{shown}");
    assert_eq!(shown["telemetry"]["applied_generation"], generation);
    assert_eq!(shown["telemetry"]["active_sessions"], 1);
    // A header that is not a plain number says nothing.
    pull(&sensor, "-3", "2; drop").await;
    let shown = node("sensor", &e.sensor).await;
    assert_eq!(
        shown["telemetry"]["applied_generation"], generation,
        "{shown}"
    );
    assert_eq!(shown["telemetry"]["active_sessions"], 1);

    // The farm node says its sessions the same way.
    pull(&e.node, &generation.to_string(), "7").await;
    let shown = node("farm_node", "farm-1").await;
    assert_eq!(shown["telemetry"]["active_sessions"], 7, "{shown}");
    assert_eq!(shown["telemetry"]["applied_generation"], generation);

    // Said long ago, it says nothing about now.
    e.h.env.advance(Duration::from_secs(3 * 86_400));
    let ann = e.h.token("ann", &["analyst"]);
    let r = e.h.get("/api/v1/fleet/health", &ann).await;
    let shown = r.json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == e.sensor.as_str())
        .cloned()
        .unwrap();
    assert_ne!(shown["status"], "ok", "{shown}");
    assert!(shown["telemetry"]["active_sessions"].is_null(), "{shown}");
}
