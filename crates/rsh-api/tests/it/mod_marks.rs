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
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::artifacts::{
    ArtifactCatalog, MemoryArtifactCatalog, MemorySampleVault, SampleVault, StoredArtifact,
};
use rsh_api::modules::sessions::evidence::{LabEvidence, MemoryLabEvidence, StoredReference};
use rsh_api::modules::sessions::marks::RecordingObject;
use rsh_api::modules::sessions::model::{
    MemorySessionStore, SessionRecord, SessionStore, SessionSummary, record_from_events,
};
use rsh_api::modules::sessions::objects::{ObjectCatalog, ObjectKind, SessionObjectCatalog};
use rsh_api::modules::sessions::replay::{
    FrameDirection, FrameOrigin, MemoryReplaySource, ReplayKind, ReplaySource, SourceFrame,
};
use rsh_api::store::{MemoryRepository, Repository, StoreError};
use rsh_base::{BoxFuture, ConnInfo, TestEnv};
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
    manifest: Sha256Digest,
    catalog: Arc<SessionObjectCatalog>,
    login: TransactionId,
    lab: Arc<MemoryLabEvidence>,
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
    marked_with(Arc::new(MemoryRepository::new(1_000))).await
}

/// [`marked`], remembering recording objects in `index`.
async fn marked_with(index: Arc<MemoryRepository<RecordingObject>>) -> Marked {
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
    let lab = Arc::new(MemoryLabEvidence::default());
    let (c, r, l) = (catalog.clone(), replay.clone(), lab.clone());
    let w = World::new(move |b| {
        b.with_port::<dyn Repository<RecordingObject>>(index)
            .with_port::<dyn ObjectCatalog>(c)
            .with_port::<dyn ReplaySource>(r)
            .with_port::<dyn LabEvidence>(l)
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
        manifest,
        catalog,
        login,
        lab,
    }
}

/// Seals a recording of `sid` holding `bodies` (label, bytes) and a note, and puts it in the
/// object store as a farm's recordings. Returns the manifest, the notes and the bodies.
async fn sealed(
    m: &Marked,
    seed: u64,
    sid: SessionId,
    bodies: &[(&str, &[u8])],
) -> (Sha256Digest, Sha256Digest, Vec<Sha256Digest>) {
    let sink = Arc::new(MemorySink::new());
    let recorder = Recorder::new(
        RecorderConfig::default(),
        sink.clone(),
        Arc::new(NullObserver),
        Arc::new(TestEnv::new(common::START, seed)),
        ManifestSigner::from_seed([7; 32], "test"),
    );
    let mut conn = ConnInfo::for_test();
    conn.session_id = sid.to_string();
    let session = recorder.start_session(conn);
    for (label, bytes) in bodies {
        let mut meta = BodyMeta::new(BodyRole::Request);
        meta.label = Some((*label).to_owned());
        session.store_body(meta, bytes).await.unwrap();
    }
    // Each recording's notes are its own.
    session.note("response_source", None, &seed).unwrap();
    let done = session.finish().await.unwrap();
    let mut notes = None;
    for a in &done.manifest.artifacts {
        let bytes = sink.get(&a.sha256).expect("artifact stored");
        let sha = m.w.objects.put(bytes).await.unwrap().sha256;
        m.catalog.register(sha, ObjectKind::Recording);
        if a.name == "notes.jsonl" {
            notes = Some(sha);
        }
    }
    let manifest = m.w.objects.put(done.manifest_json).await.unwrap().sha256;
    m.catalog.register(manifest, ObjectKind::Recording);
    let bodies = bodies.iter().map(|(_, b)| Sha256Digest::of(b)).collect();
    (manifest, notes.expect("notes"), bodies)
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
async fn a_raw_download_serves_only_what_is_identified() {
    let m = marked().await;
    let w = &m.w;
    let c = w.h.contract();
    let ann = w.h.token("ann", &["analyst"]);
    let ivy = w.h.token("ivy", &["intel"]);

    // Before the server has read the session nothing says what these digests are: only who
    // may read clear passwords is given them.
    for (token, code) in [(&ivy, "grant_required"), (&ann, "forbidden")] {
        for sha in [m.request, m.plain, m.notes] {
            let r = w.h.get(&path(sha), token).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
            assert_eq!(r.code(), code, "{}", r.text());
            c.check("downloadObject", &r);
            assert!(!r.text().contains(PASSWORD));
        }
    }
    // The manifest identifies itself; what it lists is known from then on.
    let r = w.h.get(&path(m.manifest), &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    grant(w, "ivy").await;
    // A body is not remembered, so nothing identifies it, marked or not.
    for sha in [m.request, m.plain] {
        let r = w.h.get(&path(sha), &ann).await;
        assert_eq!(r.code(), "forbidden", "{}", r.text());
        c.check("downloadObject", &r);
        assert!(!r.text().contains(PASSWORD));
    }
    // A capture of a session that holds a credential: with the grant, each time recorded.
    let r = w.h.get(&path(m.notes), &ann).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    assert!(r.text().contains("credential"), "{}", r.text());
    assert!(w.audited("revealCredentialSecret").is_empty());
    // The reveal is recorded before anything leaves: no audit log, no bytes.
    w.h.audit.set_failing(true);
    let r = w.h.get(&path(m.notes), &ivy).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    w.h.audit.set_failing(false);
    let r = w.h.get(&path(m.notes), &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("downloadObject", &r);
    let reveals = w.audited("revealCredentialSecret");
    assert_eq!(reveals.len(), 1, "{reveals:?}");
    assert_eq!(reveals[0]["object"]["id"], m.notes.to_hex());
    assert_eq!(reveals[0]["detail"]["why"], "credential_session");
    assert!(!reveals[0].to_string().contains(PASSWORD));
    // A body, with the grant: a recorded reveal as well.
    let r = w.h.get(&path(m.request), &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let reveals = w.audited("revealCredentialSecret");
    assert_eq!(reveals.len(), 2, "{reveals:?}");
    assert_eq!(reveals[1]["detail"]["why"], "owner_unknown");
}

#[tokio::test]
async fn a_body_whose_event_was_dropped_is_still_not_served() {
    let m = marked().await;
    let w = &m.w;
    let ann = w.h.token("ann", &["analyst"]);
    let env = TestEnv::new(common::START, 71);
    let sid = SessionId::generate(&env);
    let elf: &[u8] = b"\x7fELF\x02\x01\x01 synthetic";
    let (manifest, _, bodies) = sealed(
        &m,
        72,
        sid,
        &[
            (
                "request /dropped;access=credential",
                b"token=synthetic-secret",
            ),
            ("request /upload", elf),
        ],
    )
    .await;
    // No event names either body: a flood dropped them.
    let e = event(
        sid,
        json!({"manifest_sha256": manifest.to_hex()}),
        Value::Null,
    );
    w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();

    // Unknown until the session is read: withheld, and what could run is served to nobody.
    let r = w.h.get(&path(bodies[0]), &ann).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    let r = w.h.get(&path(bodies[1]), &ann).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    let r =
        w.h.get(&format!("/api/v1/sessions/{sid}/custody"), &ann)
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    for (sha, code) in [(bodies[0], "forbidden"), (bodies[1], "policy_violation")] {
        let r = w.h.get(&path(sha), &ann).await;
        assert_eq!(r.code(), code, "{}", r.text());
        assert!(!r.text().contains("synthetic-secret"));
    }
}

#[tokio::test]
async fn the_captures_of_a_session_with_a_marked_request_are_withheld() {
    let m = marked().await;
    let w = &m.w;
    let ann = w.h.token("ann", &["analyst"]);
    let env = TestEnv::new(common::START, 81);
    // No credential event: a `Cookie` field marks the request. And one ordinary session.
    for (seed, access, status) in [
        (82, json!("credential"), StatusCode::FORBIDDEN),
        (83, Value::Null, StatusCode::OK),
    ] {
        let sid = SessionId::generate(&env);
        let (manifest, notes, _) = sealed(&m, seed, sid, &[]).await;
        let mut capture = json!({"manifest_sha256": manifest.to_hex()});
        if !access.is_null() {
            capture["request_access"] = access;
        }
        let e = event(sid, capture, Value::Null);
        w.store
            .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
            .unwrap();
        let custody = format!("/api/v1/sessions/{sid}/custody");
        assert_eq!(w.h.get(&custody, &ann).await.status, StatusCode::OK);
        let r = w.h.get(&path(notes), &ann).await;
        assert_eq!(r.status, status, "{}", r.text());
    }
}

#[tokio::test]
async fn the_custody_record_lists_a_download_of_the_recordings_own_files() {
    let m = marked().await;
    let w = &m.w;
    let ann = w.h.token("ann", &["analyst"]);
    let env = TestEnv::new(common::START, 86);
    let sid = SessionId::generate(&env);
    let (manifest, notes, _) = sealed(&m, 87, sid, &[]).await;
    let e = event(
        sid,
        json!({"manifest_sha256": manifest.to_hex()}),
        Value::Null,
    );
    w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();
    let custody = format!("/api/v1/sessions/{sid}/custody");
    let downloads = |r: Value| {
        r["audit"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["object_kind"] == "object")
            .count()
    };
    let r = w.h.get(&custody, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(downloads(r.json.clone()), 0, "{}", r.text());
    // The notes are a file of this recording, not the manifest the session names.
    let r = w.h.get(&path(notes), &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = w.h.get(&custody, &ann).await;
    assert_eq!(downloads(r.json.clone()), 1, "{}", r.text());
}

#[tokio::test]
async fn a_search_does_not_read_a_withheld_statement() {
    let m = marked().await;
    let w = &m.w;
    let vic = w.h.token("vic", &["viewer"]);
    let ivy = w.h.token("ivy", &["intel"]);
    let found = |q: &'static str, token: String| async move {
        let q: String = q.bytes().map(|b| format!("%{b:02X}")).collect();
        let r = w.h.get(&format!("/api/v1/sessions?q={q}"), &token).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        r.json["items"].as_array().unwrap().len()
    };
    let guess = r#"event.rshoney.db.statement:"*BY 'h*""#;
    assert_eq!(found(guess, vic.clone()).await, 0, "a letter at a time");
    // What is not hidden is searched as before.
    let env = TestEnv::new(common::START, 85);
    let sid = SessionId::generate(&env);
    let e = event(
        sid,
        Value::Null,
        json!({"statement": "SELECT 1 FROM plain"}),
    );
    w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();
    let plain = r#"event.rshoney.db.statement:"*FROM plain*""#;
    assert_eq!(found(plain, vic.clone()).await, 1);
    // Who may read the statement may search it.
    grant(w, "ivy").await;
    assert_eq!(found(guess, ivy.clone()).await, 1);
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
async fn a_reference_answer_to_a_marked_request_is_withheld() {
    let m = marked().await;
    let w = &m.w;
    let answer = format!("HTTP/1.1 200\r\n\r\nwelcome, password={PASSWORD}");
    assert!(m.lab.record_reference(
        m.sid,
        StoredReference {
            transaction: m.login,
            reference: "synthetic-reference".into(),
            patched: None,
            captured_at: now(),
            lab_replay: None,
            bytes: Bytes::from(answer),
            full_length: None,
            decoy_response_sha256: None,
            comparison: None,
            differences: vec![format!("body: {PASSWORD}")],
        },
    ));
    let lab = format!("/api/v1/sessions/{}/lab", m.sid);
    let vic = w.h.token("vic", &["viewer"]);
    let r = w.h.get(&lab, &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    w.h.contract().check("getSessionLabEvidence", &r);
    let reference = &r.json["references"][0];
    assert_eq!(reference["withheld"], "credential", "{reference}");
    assert_eq!(reference["data_b64"], "");
    assert!(
        reference["differences"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );
    assert!(!r.text().contains(PASSWORD), "{}", r.text());

    let ivy = w.h.token("ivy", &["intel"]);
    grant(w, "ivy").await;
    let r = w.h.get(&lab, &ivy).await;
    let data = r.json["references"][0]["data_b64"].as_str().unwrap();
    assert!(String::from_utf8_lossy(&b64(data)).contains(PASSWORD));
    assert_eq!(w.audited("revealCredentialSecret").len(), 1);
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

#[tokio::test]
async fn newer_sessions_naming_a_captured_file_do_not_clear_its_mark() {
    let catalog = Arc::new(MemoryArtifactCatalog::new(10));
    let vault = Arc::new(MemorySampleVault::new(1 << 20));
    let marked_sample = vault.put(Bytes::from_static(b"creds.txt")).unwrap();
    let plain_sample = vault.put(Bytes::from_static(b"dropper")).unwrap();
    let (c, v) = (catalog.clone(), vault.clone());
    let w = World::new(move |b| {
        b.with_port::<dyn ArtifactCatalog>(c)
            .with_port::<dyn SampleVault>(v)
    })
    .await;
    let env = TestEnv::new(common::START, 65);
    // Marked in the oldest session, then named by twenty newer ones, which are all the
    // catalogue still lists.
    let mut sightings = Vec::new();
    for i in 0..21 {
        let sid = SessionId::generate(&env);
        let capture = if i == 0 {
            json!({"access": "credential"})
        } else {
            sightings.push(
                json!({"observed_at": "2026-01-01T00:00:00Z", "channel": "upload",
                                  "session_id": sid}),
            );
            Value::Null
        };
        let mut doc = serde_json::to_value(event(sid, capture, Value::Null)).unwrap();
        doc["file"]["hash"]["sha256"] = json!(marked_sample.to_hex());
        let e: Event = serde_json::from_value(doc).unwrap();
        w.store
            .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
            .unwrap();
    }
    for (sha, seen) in [(marked_sample, sightings), (plain_sample, Vec::new())] {
        let stored: StoredArtifact = serde_json::from_value(json!({
            "sha256": sha.to_hex(), "sha1": "0".repeat(40), "md5": "0".repeat(32),
            "size": 9, "tlsh": null, "file_type": "text", "mime": null, "names": ["f"],
            "family": null, "family_confidence": null, "capabilities": [],
            "detonation": "not_submitted", "verdict": null,
            "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:00Z",
            "sightings": 21, "decoys": [], "source_ips": [], "channels": [], "tags": [],
            "sample_held": true, "recent_sightings": seen
        }))
        .unwrap();
        catalog.upsert(stored).await.unwrap();
    }
    let ann = w.h.token("ann", &["analyst"]);
    let body = json!({"reason": "Offline analysis for INC-7"});
    let archive = |sha: Sha256Digest| format!("/api/v1/artifacts/{}/archive", sha.to_hex());
    let r = w.h.post(&archive(marked_sample), &ann, body.clone()).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    // An ordinary file needs no manifest, and its archive is the analyst's to download.
    let r = w.h.post(&archive(plain_sample), &ann, body).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let href = r.json["href"].as_str().unwrap().to_owned();
    let r = w.h.get(&href, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

/// A stored sample with nothing marked, catalogued, for an archive.
async fn plain_sample(catalog: &MemoryArtifactCatalog, vault: &MemorySampleVault) -> Sha256Digest {
    let sha = vault
        .put(Bytes::from_static(b"an ordinary dropper"))
        .unwrap();
    let stored: StoredArtifact = serde_json::from_value(json!({
        "sha256": sha.to_hex(), "sha1": "0".repeat(40), "md5": "0".repeat(32),
        "size": 19, "tlsh": null, "file_type": "text", "mime": null, "names": ["f"],
        "family": null, "family_confidence": null, "capabilities": [],
        "detonation": "not_submitted", "verdict": null,
        "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:00Z",
        "sightings": 1, "decoys": [], "source_ips": [], "channels": [], "tags": [],
        "sample_held": true
    }))
    .unwrap();
    catalog.upsert(stored).await.unwrap();
    sha
}

#[tokio::test]
async fn what_an_attacker_sends_does_not_fill_the_index() {
    let index = Arc::new(MemoryRepository::<RecordingObject>::new(1_000));
    let m = marked_with(index.clone()).await;
    let w = &m.w;
    let ann = w.h.token("ann", &["analyst"]);
    let env = TestEnv::new(common::START, 91);
    let sid = SessionId::generate(&env);
    let bodies: Vec<(String, Vec<u8>)> = (0..40)
        .map(|i| (format!("request /{i}"), format!("body {i}").into_bytes()))
        .collect();
    let bodies: Vec<(&str, &[u8])> = bodies
        .iter()
        .map(|(l, b)| (l.as_str(), b.as_slice()))
        .collect();
    let (manifest, notes, digests) = sealed(&m, 92, sid, &bodies).await;
    let e = event(
        sid,
        json!({"manifest_sha256": manifest.to_hex()}),
        Value::Null,
    );
    w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();
    let custody = format!("/api/v1/sessions/{sid}/custody");
    assert_eq!(w.h.get(&custody, &ann).await.status, StatusCode::OK);
    assert_eq!(index.len(), 2, "the manifest and the notes");
    // A body nothing identifies: closed without the grant, a recorded reveal with it.
    let r = w.h.get(&path(digests[0]), &ann).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    grant(w, "ivy").await;
    let ivy = w.h.token("ivy", &["intel"]);
    let r = w.h.get(&path(digests[0]), &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let reveals = w.audited("revealCredentialSecret");
    assert_eq!(reveals[0]["detail"]["why"], "owner_unknown");
    let r = w.h.get(&path(notes), &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn a_full_index_fails_no_request() {
    let catalog = Arc::new(MemoryArtifactCatalog::new(10));
    let vault = Arc::new(MemorySampleVault::new(1 << 20));
    let sample = plain_sample(&catalog, &vault).await;
    let (c, v) = (catalog.clone(), vault.clone());
    let w = World::new(move |b| {
        b.with_port::<dyn Repository<RecordingObject>>(Arc::new(MemoryRepository::new(0)))
            .with_port::<dyn ArtifactCatalog>(c)
            .with_port::<dyn SampleVault>(v)
    })
    .await;
    let ann = w.h.token("ann", &["analyst"]);
    let r =
        w.h.post(
            &format!("/api/v1/artifacts/{}/archive", sample.to_hex()),
            &ann,
            json!({"reason": "Offline analysis for INC-7"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let href = r.json["href"].as_str().unwrap().to_owned();
    let r = w.h.get(&href, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // A session is still read; its captures stay unidentified until there is room.
    let m = marked_with(Arc::new(MemoryRepository::new(0))).await;
    let ann = m.w.h.token("ann", &["analyst"]);
    let env = TestEnv::new(common::START, 93);
    let sid = SessionId::generate(&env);
    let (manifest, notes, _) = sealed(&m, 94, sid, &[]).await;
    let e = event(
        sid,
        json!({"manifest_sha256": manifest.to_hex()}),
        Value::Null,
    );
    m.w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();
    let custody = format!("/api/v1/sessions/{sid}/custody");
    let r = m.w.h.get(&custody, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = m.w.h.get(&path(notes), &ann).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
}

/// A session store that names sessions it then cannot read.
struct Unreadable(Arc<MemorySessionStore>);

impl SessionStore for Unreadable {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        self.0.search(query)
    }

    fn get<'a>(
        &'a self,
        _: SessionId,
        _: usize,
    ) -> BoxFuture<'a, Result<Option<(SessionRecord, bool)>, StoreError>> {
        Box::pin(async { Err(StoreError::Unavailable("events".to_owned())) })
    }

    fn marked_naming<'a>(
        &'a self,
        _: &'a Sha256Digest,
        _: Timestamp,
        _: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }
}

#[tokio::test]
async fn a_session_that_cannot_be_read_does_not_clear_a_file() {
    let catalog = Arc::new(MemoryArtifactCatalog::new(10));
    let vault = Arc::new(MemorySampleVault::new(1 << 20));
    let sample = plain_sample(&catalog, &vault).await;
    let env = TestEnv::new(common::START, 95);
    let mut stored = catalog.get(&sample).await.unwrap().unwrap().value;
    stored.recent_sightings = serde_json::from_value(json!([
        {"observed_at": "2026-01-01T00:00:00Z", "channel": "upload",
         "session_id": SessionId::generate(&env)}
    ]))
    .unwrap();
    catalog.upsert(stored).await.unwrap();
    let (c, v) = (catalog.clone(), vault.clone());
    let w = World::new(move |b| {
        b.with_port::<dyn ArtifactCatalog>(c)
            .with_port::<dyn SampleVault>(v)
            .with_port::<dyn SessionStore>(Arc::new(Unreadable(Arc::default())))
    })
    .await;
    let ann = w.h.token("ann", &["analyst"]);
    let r =
        w.h.post(
            &format!("/api/v1/artifacts/{}/archive", sample.to_hex()),
            &ann,
            json!({"reason": "Offline analysis for INC-7"}),
        )
        .await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    assert!(
        r.text().contains("could not be established"),
        "{}",
        r.text()
    );
}

#[tokio::test]
async fn the_secret_headers_of_a_marked_request_are_not_read_in_its_event() {
    let m = marked().await;
    let w = &m.w;
    let env = TestEnv::new(common::START, 97);
    let sid = SessionId::generate(&env);
    let mut doc = serde_json::to_value(event(
        sid,
        json!({"request_access": "credential"}),
        Value::Null,
    ))
    .unwrap();
    doc["rshoney"]["http"] = json!({"request_headers": [
        {"name": "Host", "value": "decoy.invalid"},
        {"name": "COOKIE", "value": "sid=synthetic-cookie"},
        {"name": "authorization", "value": "Bearer synthetic-token"},
        {"name": "Cookie", "value": "other=synthetic-second"},
        {"name": "Proxy-Authorization", "value": "Basic synthetic-proxy"},
    ]});
    doc["rshoney"]["pipeline"] = json!({"normalised": {"headers": [
        {"index": 1, "name": "cookie", "value": "sid=synthetic-cookie", "flags": []}
    ]}});
    let e: Event = serde_json::from_value(doc).unwrap();
    w.store
        .insert(record_from_events(sid, vec![(TransactionId::generate(&env), e)]).unwrap())
        .unwrap();

    let c = w.h.contract();
    let vic = w.h.token("vic", &["viewer"]);
    let ivy = w.h.token("ivy", &["intel"]);
    let detail = format!("/api/v1/sessions/{sid}");
    let r = w.h.get(&detail, &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getSession", &r);
    for kept in [
        "COOKIE",
        "Proxy-Authorization",
        "decoy.invalid",
        "[withheld: credential]",
    ] {
        assert!(r.text().contains(kept), "{kept}: {}", r.text());
    }
    for value in ["-cookie", "-token", "-second", "-proxy"] {
        assert!(!r.text().contains(&format!("synthetic{value}")), "{value}");
    }
    assert!(w.audited("revealCredentialSecret").is_empty());

    grant(w, "ivy").await;
    let r = w.h.get(&detail, &ivy).await;
    assert!(r.text().contains("synthetic-cookie"), "{}", r.text());
    assert_eq!(w.audited("revealCredentialSecret").len(), 1);
}
