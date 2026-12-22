//! Recordings: who names which object, and that no job removes an object another session, a
//! case or an unread recording may need (in-memory doubles, controlled clock).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use rsh_base::{Env, TestEnv};
use rsh_core::digest::Sha256Digest;
use rsh_core::ids::Id;
use rsh_core::ports::ObjectStore;
use rsh_core::{Severity, Timestamp};
use rsh_store::StoreResult;
use rsh_store::config::QueryLimits;
use rsh_store::events::MemoryEventStore;
use rsh_store::jobs::{
    Buckets, Jobs, Manifest, ManifestReader, NewRecording, RecordingExpiryReport, StepGate,
    UnnamedWalk, recordings_since, register_recording,
};
use rsh_store::objects::{MemoryObjects, ObjectKind, ObjectStoreExt};
use rsh_store::retention::RetentionPolicy;
use rsh_store::state::model::{
    Case, CaseItem, CaseItemKind, CaseStatus, ErasureRequest, ErasureStatus, ObjectRecord,
};
use rsh_store::state::{
    AlertDetails, MemoryStateStore, RecordingObjectRow, RecordingRow, RecordingStatus,
    StateStoreExt,
};

const ACTOR: &str = "system:retention";
const DAY: u64 = 86_400;

/// Reads `{"session": …, "objects": ["<hex>", …]}`.
struct Reader;

impl ManifestReader for Reader {
    fn read(&self, manifest: &[u8]) -> Result<Manifest, String> {
        let v: serde_json::Value = serde_json::from_slice(manifest).map_err(|e| e.to_string())?;
        let session_id = v["session"].as_str().ok_or("no session")?.to_owned();
        let objects = v["objects"]
            .as_array()
            .ok_or("no objects")?
            .iter()
            .map(|s| Sha256Digest::parse(s.as_str().unwrap_or("")).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        Ok(Manifest {
            session_id,
            objects,
        })
    }
}

static READER: Reader = Reader;

struct World {
    env: Arc<TestEnv>,
    events: MemoryEventStore,
    state: MemoryStateStore,
    captures: MemoryObjects,
    policy: RetentionPolicy,
}

/// A session's recording as the farm stored it and the workers registered it.
#[derive(Clone)]
struct Recorded {
    session: String,
    manifest: Sha256Digest,
    objects: Vec<Sha256Digest>,
}

fn session_id(env: &TestEnv) -> String {
    Id::<rsh_core::ids::kind::Session>::generate(env).to_string()
}

impl World {
    async fn new() -> Self {
        let env = Arc::new(TestEnv::default());
        let dyn_env: Arc<dyn Env> = env.clone();
        let w = Self {
            events: MemoryEventStore::new(dyn_env.clone(), QueryLimits::default(), 100_000),
            state: MemoryStateStore::new(dyn_env.clone()),
            captures: MemoryObjects::new(dyn_env),
            env,
            policy: RetentionPolicy {
                captures_days: 30,
                ..RetentionPolicy::default()
            },
        };
        // Registration begins before anything is recorded.
        recordings_since(&w.state, ACTOR).await.unwrap();
        w.advance(1);
        w
    }

    fn jobs(&self) -> Jobs<'_> {
        Jobs {
            events: &self.events,
            state: &self.state,
            objects: Buckets::new()
                .with(ObjectKind::Capture, &self.captures)
                .reading(&READER),
            policy: &self.policy,
            actor: ACTOR,
        }
    }

    fn advance(&self, days: u64) {
        self.env.advance(Duration::from_secs(days * DAY));
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    async fn put(&self, data: &str) -> Sha256Digest {
        self.captures
            .put(Bytes::from(data.to_owned()))
            .await
            .unwrap()
            .sha256
    }

    fn manifest_bytes(session: &str, objects: &[Sha256Digest]) -> String {
        let objects: Vec<String> = objects.iter().map(Sha256Digest::to_hex).collect();
        serde_json::json!({ "session": session, "objects": objects }).to_string()
    }

    /// Stores the objects and the manifest, then registers, as the farm and the workers do.
    async fn record(&self, bodies: &[&str], source: &str) -> Recorded {
        let session = session_id(&self.env);
        let mut objects = Vec::new();
        for b in bodies {
            objects.push(self.put(b).await);
        }
        let manifest = self.put(&Self::manifest_bytes(&session, &objects)).await;
        self.register(&session, manifest, source).await;
        Recorded {
            session,
            manifest,
            objects,
        }
    }

    async fn register(&self, session: &str, manifest: Sha256Digest, source: &str) -> bool {
        register_recording(
            &self.state,
            "pipeline",
            &NewRecording {
                session_id: session.to_owned(),
                aggregate: false,
                manifest_sha256: manifest.to_hex(),
                last_event: self.now(),
                source_ip: Some(source.parse().unwrap()),
            },
        )
        .await
        .unwrap()
    }

    async fn list(&self) {
        let jobs = self.jobs();
        let mut walk = jobs.listing_walk();
        while !walk.done() {
            jobs.list_recordings_step(&mut walk).await.unwrap();
        }
    }

    /// A pass: list, then expire.
    async fn expire(&self) -> RecordingExpiryReport {
        self.expire_flagged(&BTreeSet::new()).await
    }

    async fn expire_flagged(&self, flagged: &BTreeSet<String>) -> RecordingExpiryReport {
        self.list().await;
        let jobs = self.jobs();
        let mut walk = jobs.recording_walk();
        while !walk.done() {
            jobs.expire_recordings_step(&mut walk, false, flagged, None)
                .await
                .unwrap();
        }
        walk.report
    }

    async fn has(&self, object: Sha256Digest) -> bool {
        self.captures.head(&object).await.unwrap().is_some()
    }

    async fn rows(&self) -> (usize, usize) {
        let r = self
            .state
            .list_all::<RecordingRow>(vec![], 1_000)
            .await
            .unwrap();
        let o = self
            .state
            .list_all::<RecordingObjectRow>(vec![], 10_000)
            .await
            .unwrap();
        (r.len(), o.len())
    }

    async fn status_of(&self, session: &str) -> RecordingStatus {
        let rows = self
            .state
            .list_all::<RecordingRow>(vec![], 1_000)
            .await
            .unwrap();
        rows.into_iter()
            .find(|r| r.record.session_id == session)
            .unwrap()
            .record
            .status
    }

    async fn status_of_dropped(&self, session: &str) -> Option<RecordingStatus> {
        let rows = self
            .state
            .list_all::<RecordingRow>(vec![], 1_000)
            .await
            .unwrap();
        rows.into_iter()
            .find(|r| r.record.session_id == session)
            .map(|r| r.record.status)
    }

    async fn case(&self, legal_hold: bool, sessions: &[&str]) -> Id<rsh_core::ids::kind::Case> {
        let case = Case {
            id: Id::generate(self.env.as_ref()),
            title: "t".into(),
            status: CaseStatus::Open,
            severity: Severity::High,
            summary: None,
            assignee: None,
            legal_hold,
            closed_at: None,
            retain_until: None,
        };
        self.state.create(ACTOR, &case).await.unwrap();
        for s in sessions {
            let item = CaseItem {
                id: Id::generate(self.env.as_ref()),
                case_id: case.id,
                item_kind: CaseItemKind::Session,
                item_ref: (*s).to_owned(),
                sha256: None,
                note: None,
                added_by: None,
            };
            self.state.create(ACTOR, &item).await.unwrap();
        }
        case.id
    }

    async fn alert(&self, severity: Severity, sessions: &[&str]) {
        let d = AlertDetails {
            id: Id::generate(self.env.as_ref()),
            rule: "r".into(),
            title: "t".into(),
            severity,
            status: "open".into(),
            raised_at: self.now(),
            last_seen: self.now(),
            occurrences: 1,
            sessions: sessions.iter().map(|s| (*s).to_owned()).collect(),
            decoy_id: None,
            decoys: vec![],
            source_ip: None,
            sources: vec![],
            actor_id: None,
            actors: vec![],
            reasons: vec![],
            dedup_key: None,
            summary: None,
            decoy_exposure: None,
            exposure_correlation: None,
            assignee: None,
            acknowledged_by: None,
            acknowledged_at: None,
            closed_by: None,
            closed_at: None,
            close_reason: None,
            close_comment: None,
            case_id: None,
            suppressed_by: None,
            sessions_total: None,
            sessions_cut: Some(false),
        };
        self.state.create(ACTOR, &d).await.unwrap();
    }
}

#[tokio::test]
async fn a_shared_object_stays_while_another_recording_names_it() {
    let w = World::new().await;
    let a = w.record(&["shared", "only-a"], "203.0.113.1").await;
    w.advance(20);
    let b = w.record(&["shared", "only-b"], "203.0.113.2").await;
    w.advance(20);

    let report = w.expire().await;
    assert_eq!(report.deleted, 1, "{report:?}");
    assert!(!w.has(a.manifest).await, "A's manifest went");
    assert!(!w.has(a.objects[1]).await, "A's own object went");
    assert!(w.has(a.objects[0]).await, "the shared one stays");
    assert!(w.has(b.manifest).await && w.has(b.objects[1]).await);
    assert_eq!(report.objects_shared, 1);
    assert_eq!(w.rows().await, (1, 2));

    // With B gone too, nothing names it.
    w.advance(20);
    let report = w.expire().await;
    assert_eq!(report.deleted, 1, "{report:?}");
    assert!(!w.has(a.objects[0]).await);
    assert!(!w.has(b.manifest).await);
    assert_eq!(w.rows().await, (0, 0));
}

#[tokio::test]
async fn evidence_flags_and_alerts_of_now_keep_a_recording() {
    let w = World::new().await;
    let in_case = w.record(&["case"], "203.0.113.1").await;
    let alerted = w.record(&["alerted"], "203.0.113.2").await;
    let low = w.record(&["low"], "203.0.113.3").await;
    let flagged = w.record(&["flagged"], "203.0.113.4").await;
    let plain = w.record(&["plain"], "203.0.113.5").await;
    w.advance(40);
    // All of this comes long after the sessions ended.
    w.case(false, &[&in_case.session]).await;
    w.alert(Severity::High, &[&alerted.session]).await;
    w.alert(Severity::Low, &[&low.session]).await;
    let flags = BTreeSet::from([flagged.session.clone()]);

    let report = w.expire_flagged(&flags).await;
    assert_eq!(
        (report.kept_case, report.kept_severity, report.kept_flagged),
        (1, 1, 1),
        "{report:?}"
    );
    assert_eq!(report.deleted, 2, "the low and the plain one: {report:?}");
    for kept in [&in_case, &alerted, &flagged] {
        assert!(w.has(kept.manifest).await && w.has(kept.objects[0]).await);
    }
    for gone in [&low, &plain] {
        assert!(!w.has(gone.manifest).await && !w.has(gone.objects[0]).await);
    }
    // A stored-file record flagged keeps the recording of its session too.
    let other = w.record(&["other"], "203.0.113.6").await;
    w.advance(40);
    let record = ObjectRecord {
        id: Id::generate(w.env.as_ref()),
        kind: ObjectKind::Capture,
        sha256: "11".repeat(32),
        size: 1,
        session_id: Some(other.session.clone()),
        severity: None,
        flagged: true,
        legal_hold: false,
        source_ip: None,
    };
    w.state.create(ACTOR, &record).await.unwrap();
    w.expire_flagged(&flags).await;
    assert!(w.has(other.objects[0]).await);
}

#[tokio::test]
async fn nothing_goes_while_a_recording_is_not_listed_and_a_late_manifest_is_read() {
    let w = World::new().await;
    let old = w.record(&["shared", "mine"], "203.0.113.1").await;
    w.advance(40);
    // B's objects are in the store, its manifest is not yet: it names the shared object.
    let session = session_id(&w.env);
    let shared = w.put("shared").await;
    let manifest_bytes = World::manifest_bytes(&session, &[shared]);
    let manifest = Sha256Digest::of(manifest_bytes.as_bytes());
    w.register(&session, manifest, "203.0.113.2").await;
    w.advance(2);

    let report = w.expire().await;
    assert_eq!((report.blocked_by, report.deleted), (1, 0), "{report:?}");
    assert!(w.has(shared).await && w.has(old.objects[1]).await);
    assert_eq!(w.status_of(&session).await, RecordingStatus::Registered);

    // It arrives: B is listed, and only then does A go.
    assert_eq!(w.put(&manifest_bytes).await, manifest);
    w.advance(1);
    let report = w.expire().await;
    assert_eq!(w.status_of(&session).await, RecordingStatus::Listed);
    assert_eq!(report.deleted, 1, "{report:?}");
    assert!(w.has(shared).await, "B names it");
    assert!(!w.has(old.objects[1]).await);
}

#[tokio::test]
async fn a_manifest_that_never_arrives_stops_blocking_after_a_week() {
    let w = World::new().await;
    let old = w.record(&["mine"], "203.0.113.1").await;
    w.advance(40);
    let session = session_id(&w.env);
    let lost = Sha256Digest::of(b"never uploaded");
    w.register(&session, lost, "203.0.113.2").await;
    w.advance(3);
    assert_eq!(w.expire().await.blocked_by, 1);
    w.advance(5);
    let report = w.expire().await;
    assert_eq!(w.status_of(&session).await, RecordingStatus::Unreadable);
    assert_eq!((report.blocked_by, report.deleted), (0, 1), "{report:?}");
    assert!(!w.has(old.objects[0]).await);
}

#[tokio::test]
async fn a_lying_manifest_cannot_remove_another_sessions_objects() {
    let w = World::new().await;
    let start = w.now();
    w.advance(40);
    // A recent session, and an old recording whose manifest names all of its objects.
    let victim = w.record(&["victim body"], "203.0.113.1").await;
    let liar = session_id(&w.env);
    let bytes = World::manifest_bytes(&liar, &[victim.objects[0], victim.manifest]);
    let manifest = w.put(&bytes).await;
    let old = NewRecording {
        session_id: liar,
        aggregate: false,
        manifest_sha256: manifest.to_hex(),
        last_event: start,
        source_ip: None,
    };
    register_recording(&w.state, "pipeline", &old)
        .await
        .unwrap();
    // Past the grace of new objects, so only the victim's row protects them.
    w.advance(10);

    let report = w.expire().await;
    assert_eq!(report.deleted, 1, "the liar's recording: {report:?}");
    assert!(!w.has(manifest).await);
    assert!(w.has(victim.objects[0]).await, "named by the victim");
    assert!(w.has(victim.manifest).await, "the victim's manifest");
}

#[tokio::test]
async fn an_unread_manifest_keeps_every_digest_it_shows() {
    let w = World::new().await;
    let other = w
        .record(&["shared with a newer format"], "203.0.113.1")
        .await;
    // A format this build cannot read (a newer farm), and a manifest of another session.
    let newer = session_id(&w.env);
    let bytes = serde_json::json!({
        "format": "rshoney.recorder.session-manifest/9",
        "files": [other.objects[0].to_hex()],
    })
    .to_string();
    let manifest = w.put(&bytes).await;
    w.register(&newer, manifest, "203.0.113.2").await;
    w.advance(2);
    // It blocks while it is young in the list, then protects what it shows.
    let report = w.expire().await;
    assert_eq!(report.blocked_by, 1, "{report:?}");
    w.advance(38);
    let report = w.expire().await;
    assert_eq!(w.status_of_dropped(&newer).await, None, "{report:?}");
    assert!(!w.has(other.manifest).await, "{report:?}");
    assert!(w.has(other.objects[0]).await, "{report:?}");
    assert!(w.has(manifest).await, "its own bytes stay too");
}

#[tokio::test]
async fn a_redelivery_writes_nothing_and_a_late_one_is_harmless() {
    let w = World::new().await;
    let a = w.record(&["a"], "203.0.113.1").await;
    assert!(!w.register(&a.session, a.manifest, "203.0.113.1").await);
    assert_eq!(w.rows().await.0, 1);
    w.list().await;
    w.list().await;
    assert_eq!(w.rows().await, (1, 1));
    w.advance(40);
    assert_eq!(w.expire().await.deleted, 1);
    // The same event again after the recording went: a row whose manifest is gone.
    assert!(w.register(&a.session, a.manifest, "203.0.113.1").await);
    let report = w.expire().await;
    assert_eq!(report.blocked_by, 0);
    w.advance(8);
    let report = w.expire().await;
    assert_eq!(report.failed, 0, "{report:?}");
    // Nothing of it remains to do.
    assert!(
        !register_recording(
            &w.state,
            "pipeline",
            &NewRecording {
                session_id: a.session.clone(),
                aggregate: false,
                manifest_sha256: "not a digest".into(),
                last_event: w.now(),
                source_ip: None,
            }
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn an_object_offered_again_lately_stays_until_its_session_is_known() {
    let w = World::new().await;
    let a = w.record(&["payload"], "203.0.113.1").await;
    w.advance(40);
    // A session that is still running sends the same bytes: the store has them, so they are
    // not written again, and nothing names them yet.
    let again = w.put("payload").await;
    assert_eq!(again, a.objects[0]);
    let report = w.expire().await;
    assert_eq!(report.deferred, 1, "{report:?}");
    assert!(w.has(again).await);
    assert!(!w.has(a.manifest).await);
    assert_eq!(w.rows().await.0, 1, "the rows wait with the object");

    // Its session ends and is registered: it names it.
    let b_session = session_id(&w.env);
    let manifest = w.put(&World::manifest_bytes(&b_session, &[again])).await;
    w.register(&b_session, manifest, "203.0.113.2").await;
    w.advance(2);
    let report = w.expire().await;
    assert_eq!(report.deleted, 1, "A goes: {report:?}");
    assert!(w.has(again).await, "B names it");
}

/// Offers the bytes again while the job waits to delete them, as a farm node may at any time.
struct OffersMeanwhile<'a>(&'a MemoryObjects, Vec<String>);

impl StepGate for OffersMeanwhile<'_> {
    fn before_delete(&self, _: Duration) -> BoxFuture<'_, StoreResult<bool>> {
        Box::pin(async move {
            for bytes in &self.1 {
                self.0
                    .put(Bytes::from(bytes.clone()))
                    .await
                    .expect("offered again");
            }
            Ok(true)
        })
    }
}

#[tokio::test]
async fn an_object_offered_while_its_delete_waits_stays() {
    let w = World::new().await;
    let a = w.record(&["payload"], "203.0.113.1").await;
    w.advance(40);
    w.list().await;
    // Both objects, so that whichever the job reaches first is offered after its first look.
    let manifest = World::manifest_bytes(&a.session, &a.objects);
    let gate = OffersMeanwhile(&w.captures, vec!["payload".into(), manifest]);
    let jobs = w.jobs();
    let mut walk = jobs.recording_walk();
    while !walk.done() {
        jobs.expire_recordings_step(&mut walk, false, &BTreeSet::new(), Some(&gate))
            .await
            .unwrap();
    }
    assert!(w.has(a.objects[0]).await, "{:?}", walk.report);
    assert!(w.has(a.manifest).await, "{:?}", walk.report);
    assert_eq!(walk.report.deferred, 1, "{:?}", walk.report);
}

#[tokio::test]
async fn an_object_older_than_registration_is_never_removed() {
    let w = World::new().await;
    // Stored by a session of an earlier version, which nothing registered: registration
    // begins later, in a state store that knows nothing yet.
    let fresh = MemoryStateStore::new(w.env.clone());
    let stored = w.put("from before the upgrade").await;
    w.advance(1);
    recordings_since(&fresh, ACTOR).await.unwrap();
    let session = session_id(&w.env);
    let manifest = w.put(&World::manifest_bytes(&session, &[stored])).await;
    let new = NewRecording {
        session_id: session,
        aggregate: false,
        manifest_sha256: manifest.to_hex(),
        last_event: w.now(),
        source_ip: None,
    };
    register_recording(&fresh, "pipeline", &new).await.unwrap();
    w.advance(40);
    let jobs = Jobs {
        state: &fresh,
        ..w.jobs()
    };
    let mut walk = jobs.listing_walk();
    while !walk.done() {
        jobs.list_recordings_step(&mut walk).await.unwrap();
    }
    let mut walk = jobs.recording_walk();
    while !walk.done() {
        jobs.expire_recordings_step(&mut walk, false, &BTreeSet::new(), None)
            .await
            .unwrap();
    }
    assert_eq!(walk.report.deleted, 1, "{:?}", walk.report);
    assert_eq!(walk.report.objects_from_before, 1);
    assert!(w.has(stored).await);
    assert!(!w.has(manifest).await);
}

#[tokio::test]
async fn a_legal_hold_marks_recordings_and_release_leaves_what_others_hold() {
    let w = World::new().await;
    let a = w.record(&["shared", "only-a"], "203.0.113.1").await;
    let b = w.record(&["shared"], "203.0.113.2").await;
    let first = w.case(true, &[&a.session]).await;
    let second = w.case(true, &[&b.session]).await;
    let report = w.jobs().set_case_legal_hold(first, true).await.unwrap();
    assert_eq!(report.recordings_unlisted, 0, "listed first: {report:?}");
    w.jobs().set_case_legal_hold(second, true).await.unwrap();
    for object in [a.manifest, a.objects[0], a.objects[1], b.manifest] {
        assert!(w.captures.legal_hold(&object).await.unwrap(), "{object}");
    }
    // Releasing the first leaves what the second holds.
    w.jobs().set_case_legal_hold(first, false).await.unwrap();
    assert!(!w.captures.legal_hold(&a.manifest).await.unwrap());
    assert!(!w.captures.legal_hold(&a.objects[1]).await.unwrap());
    assert!(
        w.captures.legal_hold(&a.objects[0]).await.unwrap(),
        "shared"
    );
    assert!(w.captures.legal_hold(&b.manifest).await.unwrap());

    // A recording that has not arrived cannot be marked, and the answer says so.
    let late = session_id(&w.env);
    w.register(&late, Sha256Digest::of(b"later"), "203.0.113.3")
        .await;
    let third = w.case(true, &[&late]).await;
    let report = w.jobs().mark_case_objects(third, true).await.unwrap();
    assert_eq!(report.recordings_unlisted, 1, "{report:?}");
}

#[tokio::test]
async fn an_erasure_takes_the_sources_recordings_except_held_and_shared() {
    let w = World::new().await;
    let shared = w.record(&["shared", "mine"], "198.51.100.7").await;
    let held = w.record(&["held"], "198.51.100.7").await;
    let other = w.record(&["shared", "theirs"], "203.0.113.2").await;
    w.case(true, &[&held.session]).await;
    // An erasure needs no age.
    w.advance(10);
    let request = ErasureRequest {
        id: Id::generate(w.env.as_ref()),
        subject: "198.51.100.7/32".parse().unwrap(),
        requested_by: None,
        reason: "request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::Value::Null,
        completed_at: None,
    };
    w.state.create(ACTOR, &request).await.unwrap();
    let report = w.jobs().erase_source(request.id).await.unwrap();
    assert_eq!(
        (report.recordings_deleted, report.recordings_held),
        (1, 1),
        "{report:?}"
    );
    assert!(!report.more, "{report:?}");
    assert!(!w.has(shared.manifest).await && !w.has(shared.objects[1]).await);
    assert!(w.has(shared.objects[0]).await, "another source names it");
    for kept in [
        held.manifest,
        held.objects[0],
        other.manifest,
        other.objects[1],
    ] {
        assert!(w.has(kept).await);
    }
}

#[tokio::test]
async fn an_erasure_of_an_unreadable_recording_does_not_say_it_is_done() {
    let w = World::new().await;
    let session = session_id(&w.env);
    w.register(&session, Sha256Digest::of(b"never"), "198.51.100.8")
        .await;
    let request = ErasureRequest {
        id: Id::generate(w.env.as_ref()),
        subject: "198.51.100.8/32".parse().unwrap(),
        requested_by: None,
        reason: "request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::Value::Null,
        completed_at: None,
    };
    w.state.create(ACTOR, &request).await.unwrap();
    let report = w.jobs().erase_source(request.id).await.unwrap();
    assert_eq!(report.recordings_unlisted, 1, "{report:?}");
    assert!(report.more);
}

#[tokio::test]
async fn objects_that_nothing_names_are_counted_and_kept() {
    let w = World::new().await;
    let a = w.record(&["named"], "203.0.113.1").await;
    let lost = w.put("uploaded by a session whose event was lost").await;
    w.advance(10);
    w.list().await;
    let jobs = w.jobs();
    let mut walk = UnnamedWalk::default();
    while !walk.done {
        jobs.count_unnamed_step(&mut walk).await.unwrap();
    }
    assert_eq!(walk.objects, 1, "{walk:?}");
    assert!(w.has(lost).await && w.has(a.objects[0]).await);
    assert!(walk.bytes > 0);
}

#[tokio::test]
async fn what_the_caller_keeps_in_the_bucket_stays() {
    let w = World::new().await;
    let a = w
        .record(&["archive the platform built", "mine"], "203.0.113.1")
        .await;
    w.advance(40);
    w.list().await;
    let jobs = w.jobs();
    let mut walk = jobs.recording_walk();
    walk.keep(BTreeSet::from([a.objects[0].to_hex()]));
    while !walk.done() {
        jobs.expire_recordings_step(&mut walk, false, &BTreeSet::new(), None)
            .await
            .unwrap();
    }
    assert_eq!(walk.report.deleted, 1, "{:?}", walk.report);
    assert!(w.has(a.objects[0]).await);
    assert!(!w.has(a.objects[1]).await);
}

/// The pipeline lists every file of a session; only the recording holds it until something
/// copies it to the artifacts bucket.
#[tokio::test]
async fn a_listed_file_goes_only_when_a_bucket_of_files_has_its_own_copy() {
    let w = World::new().await;
    let artifacts = MemoryObjects::new(w.env.clone());
    let a = w
        .record(&["copied", "not copied", "malicious"], "203.0.113.1")
        .await;
    for (i, object) in a.objects.iter().enumerate() {
        let record = ObjectRecord {
            id: Id::generate(w.env.as_ref()),
            kind: ObjectKind::Artifact,
            sha256: object.to_hex(),
            size: 1,
            session_id: None,
            severity: (i == 2).then_some(Severity::High),
            flagged: false,
            legal_hold: false,
            source_ip: None,
        };
        w.state.create(ACTOR, &record).await.unwrap();
    }
    artifacts.put(Bytes::from_static(b"copied")).await.unwrap();
    artifacts
        .put(Bytes::from_static(b"malicious"))
        .await
        .unwrap();
    w.advance(40);
    w.list().await;
    let mut jobs = w.jobs();
    jobs.objects = jobs.objects.with(ObjectKind::Artifact, &artifacts);
    let mut walk = jobs.recording_walk();
    while !walk.done() {
        jobs.expire_recordings_step(&mut walk, false, &BTreeSet::new(), None)
            .await
            .unwrap();
    }
    assert_eq!(walk.report.deleted, 1, "{:?}", walk.report);
    assert!(!w.has(a.objects[0]).await, "the artifacts bucket has it");
    assert!(w.has(a.objects[1]).await, "the only copy");
    assert!(w.has(a.objects[2]).await, "a file that matters");
    assert!(!w.has(a.manifest).await);
}
