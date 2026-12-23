//! Recordings in a retention pass: counted first, then removed by who names each object; a hold
//! waits for what has not arrived; followed sessions and listed files stay.

use super::*;

use rsh_base::ConnInfo;
use rsh_store::jobs::{NewRecording, recordings_since, register_recording};

/// Past the period of captures (30 days) and the grace of what was just written.
const OLD: Duration = Duration::from_secs(40 * 86_400);

struct Recorded {
    session: String,
    manifest: Sha256Digest,
    bodies: Vec<Sha256Digest>,
}

/// The manifest a farm node seals for a session with these files, as the recorder writes it.
async fn manifest(w: &World, session: &str, bodies: &[&'static [u8]]) -> Bytes {
    let recorder = rsh_recorder::Recorder::new(
        rsh_recorder::RecorderConfig::default(),
        Arc::new(rsh_recorder::MemorySink::new()),
        Arc::new(rsh_recorder::MemoryObserver::new(100)),
        w.env.clone(),
        rsh_recorder::ManifestSigner::from_seed([7; 32], "test"),
    );
    let mut conn = ConnInfo::for_test();
    conn.session_id = session.into();
    let recording = recorder.start_session(conn);
    for body in bodies {
        let meta = rsh_recorder::BodyMeta::new(rsh_recorder::BodyRole::Upload);
        recording.store_body(meta, body).await.unwrap();
    }
    recording.finish().await.unwrap().manifest_json
}

async fn register(w: &World, session: &str, manifest: &Sha256Digest) {
    let new = NewRecording {
        session_id: session.to_owned(),
        aggregate: false,
        manifest_sha256: manifest.to_hex(),
        last_event: w.ago(0),
        source_ip: Some("203.0.113.9".parse().unwrap()),
        marks_reoffers: true,
    };
    let state = w.backend.shared().state().clone();
    register_recording(state.as_ref(), "test", &new)
        .await
        .unwrap();
}

/// What a farm node stores and the workers register of a session that ends now.
async fn record(w: &World, bodies: &[&'static [u8]]) -> Recorded {
    let state = w.backend.shared().state().clone();
    recordings_since(state.as_ref(), "test").await.unwrap();
    let session = Id::<rsh_core::ids::kind::Session>::generate(w.env.as_ref()).to_string();
    let sealed = manifest(w, &session, bodies).await;
    let captures = w.backend.buckets().captures.clone();
    let mut stored = Vec::new();
    for body in bodies {
        stored.push(captures.put(Bytes::from_static(body)).await.unwrap().sha256);
    }
    let manifest = captures.put(sealed).await.unwrap().sha256;
    register(w, &session, &manifest).await;
    Recorded {
        session,
        manifest,
        bodies: stored,
    }
}

async fn has(w: &World, object: &Sha256Digest) -> bool {
    let captures = w.backend.buckets().captures.clone();
    captures.head(object).await.unwrap().is_some()
}

#[tokio::test]
async fn recordings_are_counted_first_then_go_by_who_names_each_object() {
    let w = world().await;
    let admin = w.h.token("ada", &["admin"]);
    let old = record(&w, &[b"shared", b"only in the old one"]).await;
    let followed = record(&w, &[b"followed"]).await;
    let ana = w.h.token("ana", &["analyst"]);
    w.env.advance(OLD);
    // The API's clock did not move: the pin still stands on the stores' clock.
    let until = w.ago(0).checked_add(OLD).unwrap();
    let pin = json!({"target": "session", "target_id": followed.session, "expires_at": until});
    let r = w.h.post("/api/v1/live/pins", &ana, pin).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let recent = record(&w, &[b"shared"]).await;

    let lease = w.lease();
    let first = w.pass(&lease).await.unwrap();
    assert_eq!(first.would_delete.map(|c| c.captures), Some(1), "{first:?}");
    assert!(has(&w, &old.manifest).await);
    w.env.advance(EVERY);
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.captures_deleted, 1, "{record:?}");
    assert!(!has(&w, &old.manifest).await);
    assert!(!has(&w, &old.bodies[1]).await);
    assert!(has(&w, &old.bodies[0]).await, "the recent session names it");
    assert!(has(&w, &recent.manifest).await);
    assert!(has(&w, &followed.manifest).await && has(&w, &followed.bodies[0]).await);

    let r = w.h.get(RET, &admin).await;
    w.h.contract().check("getRetention", &r);
    assert_eq!(r.json["last_pass"]["counts"]["captures"], 1, "{}", r.text());
    assert_eq!(r.json["last_pass"]["recordings"]["unreadable"], 0);
    let audit = w
        .backend
        .shared()
        .state()
        .audit_records(0, 1000)
        .await
        .unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.action == "retention.recordings.removed"),
        "{audit:?}"
    );
}

/// A deployment whose passes ran before recordings were looked at.
#[tokio::test]
async fn the_first_pass_that_looks_at_recordings_only_counts_them() {
    let w = world().await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    let old = record(&w, &[b"from before"]).await;
    w.env.advance(OLD);
    let repo: DocRepository<Value> =
        DocRepository::new(w.backend.shared().clone(), "retention_recordings", 4);
    let seen = repo.get("state").await.unwrap().unwrap();
    repo.delete("state", seen.revision).await.unwrap();

    let record = w.pass(&lease).await.unwrap();
    assert!(
        record.would_delete.is_none(),
        "the rest deletes: {record:?}"
    );
    assert_eq!(record.captures_deleted, 0, "{record:?}");
    assert!(
        record.problems.iter().any(|p| p.contains("only counted")),
        "{record:?}"
    );
    assert!(has(&w, &old.manifest).await);
    w.env.advance(EVERY);
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.captures_deleted, 1, "{record:?}");
    assert!(!has(&w, &old.manifest).await);
}

#[tokio::test]
async fn a_hold_waits_for_a_recording_that_has_not_arrived_and_then_keeps_it() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    let state = w.backend.shared().state().clone();
    recordings_since(state.as_ref(), "test").await.unwrap();
    let sealed = manifest(&w, &session.to_string(), &[b"evidence"]).await;
    let digest = Sha256Digest::of(&sealed);
    register(&w, &session.to_string(), &digest).await;
    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;

    let ada = w.h.token("ada", &["admin"]);
    let path = format!("/api/v1/cases/{case}/legal-hold");
    let why = json!({"reason": "police complaint"});
    let r = w.h.post(&path, &ada, why.clone()).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert!(r.text().contains("captures bucket"), "{}", r.text());

    let captures = w.backend.buckets().captures.clone();
    let body = captures
        .put(Bytes::from_static(b"evidence"))
        .await
        .unwrap()
        .sha256;
    assert_eq!(captures.put(sealed).await.unwrap().sha256, digest);
    let r = w.h.post(&path, &ada, why).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(w.held(&body).await && w.held(&digest).await);

    let lease = w.lease();
    w.counted(&lease).await;
    w.env.advance(OLD);
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.captures_deleted, 0, "{record:?}");
    assert!(has(&w, &body).await && has(&w, &digest).await);
}

/// A recorded session whose summary has no manifest digest (a recording that did not finish).
#[tokio::test]
async fn a_hold_that_cannot_cover_a_recording_is_refused_and_names_the_session() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    let row: rsh_store::state::SessionRow = serde_json::from_value(json!({
        "id": session, "version": 1, "closed": true,
        "started_at": w.ago(0), "last_seen": w.ago(0), "duration_ms": 1,
        "protocols": [], "event_count": 1, "transaction_count": 0, "credential_count": 0,
        "credentials_accepted": 0, "file_count": 0, "command_count": 0, "token_trip_count": 0,
        "response_sources": [], "outcome": "connection_only", "vulns": [], "techniques": [],
        "usernames": [], "paths": [], "file_digests": [], "honey_credential_used": false,
        "detail": {"counts": {"connections_opened": 1}},
    }))
    .unwrap();
    let state = w.backend.shared().state().clone();
    state.create("test", &row).await.unwrap();
    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;

    let ada = w.h.token("ada", &["admin"]);
    let path = format!("/api/v1/cases/{case}/legal-hold");
    let why = json!({"reason": "police complaint"});
    let r = w.h.post(&path, &ada, why).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert!(r.text().contains(&session.to_string()), "{}", r.text());
    assert!(r.text().contains("no manifest known"), "{}", r.text());
}

/// The pipeline lists every session file; the recording bucket is the only place that holds it
/// until the file is copied to the artifacts bucket.
#[tokio::test]
async fn a_listed_file_leaves_the_recording_bucket_only_once_it_is_copied() {
    let w = world().await;
    let old = record(&w, &[b"copied", b"not copied"]).await;
    let state = w.backend.shared().state().clone();
    for body in &old.bodies {
        let row = ObjectRecord {
            id: Id::generate(w.env.as_ref()),
            kind: ObjectKind::Artifact,
            sha256: body.to_hex(),
            size: 1,
            session_id: Some(old.session.clone()),
            severity: None,
            flagged: false,
            legal_hold: false,
            source_ip: None,
        };
        state.create("test", &row).await.unwrap();
    }
    let artifacts = w.backend.buckets().artifacts.clone();
    artifacts.put(Bytes::from_static(b"copied")).await.unwrap();
    w.env.advance(OLD);
    let lease = w.lease();
    w.counted(&lease).await;
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.captures_deleted, 1, "{record:?}");
    assert!(!has(&w, &old.bodies[0]).await);
    assert!(has(&w, &old.bodies[1]).await, "the only copy");
}
