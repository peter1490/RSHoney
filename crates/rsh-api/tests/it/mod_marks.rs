//! The access mark: what holds a credential is served in clear only to who may read clear
//! passwords, each time recorded as a reveal; everyone else gets the metadata and the reason,
//! never the bytes.
//!
//! The manifest is written by the real recorder; sessions, events and passwords are
//! synthetic.

use super::common;
#[path = "../fixtures/mod-ops/support.rs"]
mod support;

use std::sync::Arc;

use base64::Engine;
use bytes::Bytes;
use http::StatusCode;
use rsh_api::modules::artifacts::{
    ArtifactCatalog, MemoryArtifactCatalog, MemorySampleVault, SampleVault, StoredArtifact,
};
use rsh_api::modules::sessions::model::{MemorySessionStore, record_from_events};
use rsh_api::modules::sessions::objects::{ObjectCatalog, ObjectKind, SessionObjectCatalog};
use rsh_api::modules::sessions::replay::{
    FrameDirection, FrameOrigin, MemoryReplaySource, ReplayKind, ReplaySource, SourceFrame,
};
use rsh_base::{ConnInfo, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::ports::ObjectStore;
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use rsh_recorder::{
    BodyMeta, BodyRole, ManifestSigner, MemorySink, NullObserver, Recorder, RecorderConfig,
};
use serde_json::{Value, json};
use support::World;

/// The password the synthetic request and statement carry.
const PASSWORD: &str = "hunter2-synthetic";

struct Marked {
    w: World,
    sid: SessionId,
    request: Sha256Digest,
    plain: Sha256Digest,
    notes: Sha256Digest,
}

fn now() -> Timestamp {
    Timestamp::from_unix_seconds(common::START as i64).unwrap()
}

fn event(sid: SessionId, capture: Value, db: Value) -> Event {
    let mut e = Event::new(now(), Dataset::Http);
    let mut conn = ConnInfo::for_test();
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    let mut doc = serde_json::to_value(&e).unwrap();
    if !capture.is_null() {
        doc["rshoney"]["capture"] = capture;
    }
    if !db.is_null() {
        doc["rshoney"]["db"] = db;
    }
    serde_json::from_value(doc).expect("event shape")
}

/// A session whose request is marked, with its manifest, and a statement that kept a
/// password in another transaction.
async fn marked() -> Marked {
    // The catalog's own store is empty: kinds are what is registered, as for the farm's
    // objects in the captures store.
    let catalog = Arc::new(SessionObjectCatalog::new(Arc::new(
        MemorySessionStore::default(),
    )));
    let replay_objects: Arc<dyn ObjectStore> =
        Arc::new(rsh_core::ports::memory::MemoryObjectStore::new(
            rsh_core::ports::memory::ObjectStoreLimits::default(),
        ));
    let replay = Arc::new(MemoryReplaySource::new(replay_objects));
    let (c, r) = (catalog.clone(), replay.clone());
    let w = World::new(move |b| {
        b.with_port::<dyn ObjectCatalog>(c)
            .with_port::<dyn ReplaySource>(r)
    })
    .await;
    let env = Arc::new(TestEnv::new(common::START, 57));
    let sid = SessionId::generate(&*env);
    let (login, stmt) = (
        TransactionId::generate(&*env),
        TransactionId::generate(&*env),
    );

    let sink = Arc::new(MemorySink::new());
    let recorder = Recorder::new(
        RecorderConfig::default(),
        sink.clone(),
        Arc::new(NullObserver),
        env.clone(),
        ManifestSigner::from_seed([7; 32], "test"),
    );
    let mut conn = ConnInfo::for_test();
    conn.session_id = sid.to_string();
    let session = recorder.start_session(conn);
    let request_bytes = format!("POST /login HTTP/1.1\r\n\r\nuser=admin&password={PASSWORD}");
    let meta = |label: &str| {
        let mut m = BodyMeta::new(BodyRole::Request);
        m.label = Some(label.to_owned());
        m
    };
    session
        .store_body(
            meta("request /login;access=credential"),
            request_bytes.as_bytes(),
        )
        .await
        .unwrap();
    session
        .store_body(meta("request /other"), b"nothing secret here")
        .await
        .unwrap();
    session.note("response_source", None, &"rule").unwrap();
    let done = session.finish().await.unwrap();

    // Every artifact and the manifest, in the API's object store, as recordings.
    let mut request = None;
    let mut plain = None;
    let mut notes = None;
    for a in &done.manifest.artifacts {
        let bytes = sink.get(&a.sha256).expect("artifact stored");
        let sha = w.objects.put(bytes.clone()).await.unwrap().sha256;
        catalog.register(sha, ObjectKind::Recording);
        if bytes.as_ref() == request_bytes.as_bytes() {
            request = Some(sha);
        } else if bytes.as_ref() == b"nothing secret here" {
            plain = Some(sha);
        } else if a.name == "notes.jsonl" {
            notes = Some(sha);
        }
    }
    let manifest = w.objects.put(done.manifest_json).await.unwrap().sha256;
    catalog.register(manifest, ObjectKind::Recording);
    let (request, plain, notes) = (request.unwrap(), plain.unwrap(), notes.unwrap());

    let first = event(
        sid,
        json!({"manifest_sha256": manifest.to_hex(), "request_sha256": request.to_hex(),
               "request_access": "credential"}),
        Value::Null,
    );
    let second = event(
        sid,
        Value::Null,
        json!({"statement": format!("CREATE USER x IDENTIFIED BY '{PASSWORD}'"),
               "passwords_not_reported": 1}),
    );
    let mut rec = record_from_events(sid, vec![(login, first), (stmt, second)]).unwrap();
    rec.summary.credential_count = 1;
    w.store.insert(rec).unwrap();
    let frame = |direction, bytes: String| SourceFrame {
        at: now(),
        kind: ReplayKind::Http,
        direction,
        transaction: Some(login),
        origin: FrameOrigin::Recorded,
        bytes: Bytes::from(bytes),
    };
    assert!(replay.record(
        sid,
        vec![
            frame(FrameDirection::ClientToServer, request_bytes),
            frame(FrameDirection::ServerToClient, "HTTP/1.1 302".into()),
        ],
    ));
    Marked {
        w,
        sid,
        request,
        plain,
        notes,
    }
}

async fn grant(w: &World, sub: &str) {
    let ada = w.h.token("ada", &["admin"]);
    let r =
        w.h.post(
            "/api/v1/admin/grants",
            &ada,
            json!({"principal": format!("user:{sub}"), "permission": "credentials.cleartext",
                   "reason": "INC-7: review of a captured login", "expires_at": "2026-01-01T06:00:00Z"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
}

fn path(sha: Sha256Digest) -> String {
    format!("/api/v1/objects/{}", sha.to_hex())
}

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

#[tokio::test]
async fn a_marked_object_is_downloaded_only_with_the_grant_and_each_time_recorded() {
    let m = marked().await;
    let w = &m.w;
    let c = w.h.contract();
    let ann = w.h.token("ann", &["analyst"]);
    let ivy = w.h.token("ivy", &["intel"]);

    // Intel without a grant and an analyst, who can never hold one: metadata only.
    for (token, code) in [(&ivy, "grant_required"), (&ann, "forbidden")] {
        for sha in [m.request, m.notes] {
            let r = w.h.get(&path(sha), token).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
            assert_eq!(r.code(), code, "{}", r.text());
            c.check("downloadObject", &r);
            assert!(r.text().contains("credential"), "{}", r.text());
            assert!(!r.text().contains(PASSWORD));
        }
    }
    assert!(w.audited("revealCredentialSecret").is_empty());
    assert!(w.audited("downloadObject").is_empty());

    // What is not marked stays as before.
    let r = w.h.get(&path(m.plain), &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(w.audited("revealCredentialSecret").is_empty());

    grant(w, "ivy").await;
    // The reveal is recorded before anything leaves: no audit log, no bytes.
    w.h.audit.set_failing(true);
    let r = w.h.get(&path(m.request), &ivy).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert!(!r.text().contains(PASSWORD));
    w.h.audit.set_failing(false);

    let r = w.h.get(&path(m.request), &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("downloadObject", &r);
    assert!(r.text().contains(PASSWORD));
    let reveals = w.audited("revealCredentialSecret");
    assert_eq!(reveals.len(), 1, "{reveals:?}");
    assert_eq!(reveals[0]["object"]["id"], m.request.to_hex());
    assert_eq!(reveals[0]["detail"]["why"], "credential");
    assert!(!reveals[0].to_string().contains(PASSWORD));
    let r = w.h.get(&path(m.notes), &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(w.audited("revealCredentialSecret").len(), 2);
}

#[tokio::test]
async fn replay_and_session_detail_withhold_what_is_marked() {
    let m = marked().await;
    let w = &m.w;
    let c = w.h.contract();
    let vic = w.h.token("vic", &["viewer"]);
    let ivy = w.h.token("ivy", &["intel"]);
    let replay = format!("/api/v1/sessions/{}/replay", m.sid);
    let detail = format!("/api/v1/sessions/{}", m.sid);

    let r = w.h.get(&replay, &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getSessionReplay", &r);
    let frames = r.json["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["withheld"], "credential");
    assert_eq!(frames[1]["withheld"], "credential_session");
    for f in frames {
        assert_eq!(f["data_b64"], "", "{f}");
    }

    let r = w.h.get(&detail, &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getSession", &r);
    assert!(!r.text().contains(PASSWORD), "{}", r.text());
    assert_eq!(r.json["withheld"].as_array().unwrap().len(), 1);
    assert!(w.audited("revealCredentialSecret").is_empty());

    let r = w.h.get(&format!("{detail}/custody"), &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getSessionCustody", &r);
    let withheld = |sha: Sha256Digest| {
        r.json["recording"]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["sha256"] == sha.to_hex())
            .map(|a| a["withheld"].clone())
            .unwrap()
    };
    assert_eq!(withheld(m.request), "credential");
    assert_eq!(withheld(m.notes), "credential_session");
    assert!(withheld(m.plain).is_null());

    grant(w, "ivy").await;
    let r = w.h.get(&replay, &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getSessionReplay", &r);
    let first = &r.json["frames"][0];
    assert!(first.get("withheld").is_none(), "{first}");
    let bytes = b64(first["data_b64"].as_str().unwrap());
    assert!(String::from_utf8_lossy(&bytes).contains(PASSWORD));
    assert_eq!(w.audited("revealCredentialSecret").len(), 1);

    let r = w.h.get(&detail, &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getSession", &r);
    assert!(r.text().contains(PASSWORD));
    assert!(r.json.get("withheld").is_none());
    assert_eq!(w.audited("revealCredentialSecret").len(), 2);
}

#[tokio::test]
async fn what_cannot_be_read_counts_as_marked() {
    let m = marked().await;
    let w = &m.w;
    let ann = w.h.token("ann", &["analyst"]);

    // A session whose manifest is not one: everything it names is withheld.
    let env = TestEnv::new(common::START, 91);
    let sid = SessionId::generate(&env);
    let garbage = w
        .objects
        .put(Bytes::from_static(b"not a manifest"))
        .await
        .unwrap()
        .sha256;
    let body = w
        .objects
        .put(Bytes::from_static(b"some recorded text"))
        .await
        .unwrap()
        .sha256;
    let e = event(
        sid,
        json!({"manifest_sha256": garbage.to_hex(), "response_body_sha256": body.to_hex()}),
        Value::Null,
    );
    w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();
    for sha in [garbage, body] {
        let r = w.h.get(&path(sha), &ann).await;
        // The default catalog of this test knows neither: refused as raw captured content,
        // or as marked; never served.
        assert_ne!(r.status, StatusCode::OK, "{}", r.text());
        assert!(!r.text().contains("some recorded text"));
    }
}

#[tokio::test]
async fn a_sample_that_holds_a_credential_leaves_only_with_the_grant() {
    let catalog = Arc::new(MemoryArtifactCatalog::new(10));
    let vault = Arc::new(MemorySampleVault::new(1 << 20));
    let sample = vault
        .put(Bytes::from(format!("login.txt admin:{PASSWORD}")))
        .unwrap();
    let (c, v) = (catalog.clone(), vault.clone());
    let w = World::new(move |b| {
        b.with_port::<dyn ArtifactCatalog>(c)
            .with_port::<dyn SampleVault>(v)
    })
    .await;
    let env = TestEnv::new(common::START, 63);
    let sid = SessionId::generate(&env);
    let mut doc =
        serde_json::to_value(event(sid, json!({"access": "credential"}), Value::Null)).unwrap();
    doc["file"]["hash"]["sha256"] = json!(sample.to_hex());
    let e: Event = serde_json::from_value(doc).unwrap();
    w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();
    let stored: StoredArtifact = serde_json::from_value(json!({
        "sha256": sample.to_hex(), "sha1": "0".repeat(40), "md5": "0".repeat(32),
        "size": 30, "tlsh": null, "file_type": "text", "mime": null, "names": ["login.txt"],
        "family": null, "family_confidence": null, "capabilities": [],
        "detonation": "not_submitted", "verdict": null,
        "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:00Z",
        "sightings": 1, "decoys": [], "source_ips": [], "channels": [], "tags": [],
        "sample_held": true
    }))
    .unwrap();
    catalog.upsert(stored).await.unwrap();

    let c = w.h.contract();
    let ann = w.h.token("ann", &["analyst"]);
    let ivy = w.h.token("ivy", &["intel"]);
    let archive = format!("/api/v1/artifacts/{}/archive", sample.to_hex());
    let body = json!({"reason": "Offline analysis for INC-7"});
    for (token, code) in [(&ann, "forbidden"), (&ivy, "grant_required")] {
        let r = w.h.post(&archive, token, body.clone()).await;
        assert_eq!(r.code(), code, "{}", r.text());
        c.check("createArtifactArchive", &r);
    }
    assert!(w.audited("createArtifactArchive").is_empty());

    grant(&w, "ivy").await;
    let r = w.h.post(&archive, &ivy, body).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("createArtifactArchive", &r);
    assert_eq!(w.audited("revealCredentialSecret").len(), 1);
    // The archive is as closed as what is in it (its password is the conventional one).
    let href = r.json["href"].as_str().unwrap().to_owned();
    let r = w.h.get(&href, &ann).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = w.h.get(&href, &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(w.audited("revealCredentialSecret").len(), 2);
}
