//! Names, sighting counts and totals of the artifact catalogue on the stores: what a file was
//! called long after it was first seen, the same figures in the list as on its page, and no
//! total when the scan stopped at its bound.

use super::common;

use std::sync::Arc;

use bytes::Bytes;
use common::{Harness, relaxed};
use http::StatusCode;
use rsh_api::backend::StoreBackend;
use rsh_api::backend::artifacts::StoreArtifactCatalog;
use rsh_api::list::ListQuery;
use rsh_api::modules::artifacts::model::{ArtifactCatalog, artifact_fields};
use rsh_base::{Env, TestEnv};
use rsh_core::event::{Dataset, Event, File, Hashes};
use rsh_core::{SessionId, Timestamp};
use rsh_store::events::EventBatch;
use rsh_store::state::model::{ObjectKind, ObjectRecord};
use rsh_store::state::{SessionRow, StateStoreExt};
use serde_json::{Value, json};

const DAY: i64 = 86_400;

fn at(days: i64) -> Timestamp {
    Timestamp::from_unix_seconds(common::START as i64 + days * DAY).unwrap()
}

fn session(env: &dyn Env, started: Timestamp, digest: &str) -> SessionRow {
    SessionRow {
        id: rsh_core::ids::Id::generate(env),
        version: 1,
        closed: true,
        close_reason: None,
        started_at: started,
        last_seen: started,
        duration_ms: 0,
        decoy_id: None,
        sensor_id: None,
        persona: None,
        profile: None,
        exposure: None,
        source_ip: None,
        source_port: None,
        asn: None,
        as_org: None,
        country: None,
        destination_ip: None,
        destination_port: None,
        transport: Some("tcp".into()),
        protocol: None,
        protocols: Vec::new(),
        event_count: 1,
        transaction_count: 1,
        credential_count: 0,
        credentials_accepted: 0,
        file_count: 1,
        command_count: 0,
        token_trip_count: 0,
        response_sources: Vec::new(),
        stage: None,
        outcome: "probe".into(),
        vulns: Vec::new(),
        techniques: Vec::new(),
        tool: None,
        source_class: None,
        actor_ref: None,
        actor_id: None,
        severity: None,
        novelty_max: None,
        ja3: None,
        ja4: None,
        hassh: None,
        user_agent: None,
        usernames: Vec::new(),
        paths: Vec::new(),
        file_digests: vec![digest.to_owned()],
        honey_credential_used: false,
        capture_sha256: None,
        detail: json!({}),
    }
}

/// A file event of `session` naming the content `digest` `name`.
async fn named(b: &StoreBackend, when: Timestamp, id: &str, digest: &str, name: &str) {
    let mut e = Event::new(when, Dataset::File);
    e.event.id = Some(id.to_owned());
    e.file = Some(File {
        name: Some(name.to_owned()),
        hash: Some(Hashes {
            sha256: Some(digest.to_owned()),
            ..Hashes::default()
        }),
        ..File::default()
    });
    let (batch, rejected) = EventBatch::from_events(&[e], 1 << 20);
    assert!(rejected.is_empty());
    b.events().insert(&batch).await.unwrap();
}

struct World {
    h: Harness,
    backend: Arc<StoreBackend>,
    env: Arc<TestEnv>,
}

async fn world() -> World {
    let env = Arc::new(TestEnv::new(common::START, 71));
    let backend = Arc::new(StoreBackend::memory(env.clone()));
    let e = backend.clone();
    let h = Harness::build_on(backend.clone(), relaxed(), move |x| e.install_engines(x)).await;
    World { h, backend, env }
}

impl World {
    async fn object(&self, content: &'static [u8]) -> String {
        let put = self
            .backend
            .buckets()
            .artifacts
            .put(Bytes::from_static(content))
            .await
            .unwrap()
            .sha256;
        let record = ObjectRecord {
            id: rsh_core::ids::Id::generate(self.env.as_ref() as &dyn Env),
            kind: ObjectKind::Artifact,
            sha256: put.to_hex(),
            size: content.len() as i64,
            session_id: None,
            severity: None,
            flagged: false,
            legal_hold: false,
            source_ip: None,
        };
        self.backend
            .shared()
            .state()
            .create("system:ingest", &record)
            .await
            .unwrap();
        put.to_hex()
    }

    async fn seen(&self, row: SessionRow) -> SessionId {
        let id = row.id;
        self.backend
            .shared()
            .state()
            .create("system:ingest", &row)
            .await
            .unwrap();
        id
    }
}

#[tokio::test]
async fn a_name_given_long_after_the_first_sighting_is_read_and_the_list_counts_as_the_page_does() {
    let w = world().await;
    let env = w.env.as_ref() as &dyn Env;
    let digest = w.object(b"a loader that was renamed later").await;
    w.seen(session(env, at(0), &digest)).await;
    // Forty days on, another session and a new name: far outside the day around the object.
    w.seen(session(env, at(40), &digest)).await;
    named(&w.backend, at(40), "later", &digest, "renamed-loader.sh").await;

    let ann = w.h.token("ann", &["analyst"]);
    let page = w.h.get(&format!("/api/v1/artifacts/{digest}"), &ann).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let names = page.json["names"].as_array().cloned().unwrap_or_default();
    assert!(
        names.iter().any(|n| n == "renamed-loader.sh"),
        "{}",
        page.text()
    );
    assert_eq!(page.json["sightings"], 2, "{}", page.text());

    let list = w.h.get("/api/v1/artifacts", &ann).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    assert_eq!(list.json["total"], 1, "{}", list.text());
    let item = &list.json["items"][0];
    for field in ["names", "sightings", "first_seen", "last_seen", "channels"] {
        assert_eq!(
            item[field],
            page.json[field],
            "{field}: list {} against page {}",
            list.text(),
            page.text()
        );
    }
    let last: Timestamp = serde_json::from_value(item["last_seen"].clone()).unwrap();
    assert!(last >= at(40), "{}", list.text());
}

#[tokio::test]
async fn a_list_that_stops_at_its_scan_bound_gives_no_total() {
    let w = world().await;
    for content in [b"one".as_slice(), b"two", b"three"] {
        w.object(content).await;
    }
    let bucket = w.backend.buckets().artifacts.clone();
    let catalogue = |max| {
        StoreArtifactCatalog::new(w.backend.shared().state().clone(), bucket.clone(), max)
            .with_events(w.backend.events().clone())
    };
    let query = ListQuery::all(artifact_fields(), 10);
    let all = catalogue(100).search(&query).await.unwrap();
    assert_eq!(all.items.len(), 3);
    assert_eq!(all.total, Some(3));
    let cut = catalogue(2).search(&query).await.unwrap();
    assert_eq!(cut.items.len(), 2);
    assert_eq!(cut.total, None, "more artifacts than the scan reads");
}

#[tokio::test]
async fn a_list_total_is_the_number_of_matches() {
    let w = world().await;
    let digest = w.object(b"only one").await;
    let ann = w.h.token("ann", &["analyst"]);
    let list: Value = w.h.get("/api/v1/artifacts", &ann).await.json;
    assert_eq!(list["total"], 1);
    assert_eq!(list["items"][0]["sha256"], digest);
    let none: Value =
        w.h.get("/api/v1/artifacts?q=name%3Aabsent", &ann)
            .await
            .json;
    assert_eq!(none["total"], 0, "{none}");
}
