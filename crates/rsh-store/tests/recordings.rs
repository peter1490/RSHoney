//! Recordings: who names which object, and that no job removes an object another session, a
//! case or an unread recording may need (in-memory doubles, controlled clock).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use rsh_base::{Env, TestEnv};
use rsh_core::digest::Sha256Digest;
use rsh_core::ids::Id;
use rsh_core::ports::ObjectStore;
use rsh_core::{Severity, Timestamp};
use rsh_store::config::QueryLimits;
use rsh_store::events::MemoryEventStore;
use rsh_store::jobs::{
    Buckets, Jobs, Manifest, ManifestReader, NewRecording, OBJECTS_PER_STEP, RecordingExpiryReport,
    StepGate, UnnamedWalk, recordings_since, register_recording,
};
use rsh_store::objects::{MemoryObjects, ObjectKind, ObjectStoreExt};
use rsh_store::retention::RetentionPolicy;
use rsh_store::state::model::{
    Case, CaseItem, CaseItemKind, CaseStatus, ErasureRequest, ErasureStatus, ObjectRecord,
};
use rsh_store::state::{
    AlertDetails, ChangeSet, Entity, MemoryStateStore, Op, RecordingObjectRow, RecordingRow,
    RecordingStatus, SessionRow, StateStore, StateStoreExt,
};
use rsh_store::{StoreError, StoreResult};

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
                marks_reoffers: true,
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
        marks_reoffers: true,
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
                marks_reoffers: true,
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
    assert!(
        w.has(a.manifest).await,
        "a deferred recording is left whole"
    );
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
        marks_reoffers: true,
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

/// The `sessions` row a worker writes, whether or not it registers recordings.
fn session_row(id: &str, now: Timestamp) -> SessionRow {
    SessionRow {
        id: id.parse().unwrap(),
        version: 1,
        closed: true,
        close_reason: None,
        started_at: now,
        last_seen: now,
        duration_ms: 1000,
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
        file_count: 0,
        command_count: 0,
        token_trip_count: 0,
        response_sources: Vec::new(),
        stage: None,
        outcome: "connection_only".into(),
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
        file_digests: Vec::new(),
        honey_credential_used: false,
        capture_sha256: None,
        detail: serde_json::json!({ "counts": { "connections_opened": 1 } }),
    }
}

impl World {
    /// A session no worker registered: its bytes and manifest are stored, its row names them.
    async fn unregistered(&self, body: &str) -> Recorded {
        let session = session_id(&self.env);
        let object = self.put(body).await;
        let manifest = self.put(&Self::manifest_bytes(&session, &[object])).await;
        let row = SessionRow {
            capture_sha256: Some(manifest.to_hex()),
            ..session_row(&session, self.now())
        };
        self.state.create(ACTOR, &row).await.unwrap();
        Recorded {
            session,
            manifest,
            objects: vec![object],
        }
    }

    async fn audited(&self, action: &str) -> usize {
        let records = self.state.audit_records(0, 10_000).await.unwrap();
        records.iter().filter(|r| r.action == action).count()
    }
}

/// B's last event was handled by a worker that does not register, and B is evidence.
#[tokio::test]
async fn a_held_session_nobody_registered_keeps_what_it_shares() {
    let w = World::new().await;
    let a = w.record(&["payload"], "203.0.113.1").await;
    w.advance(5);
    let b = w.unregistered("payload").await;
    assert_eq!(a.objects[0], b.objects[0]);
    let case = w.case(true, &[&b.session]).await;
    let hold = w.jobs().set_case_legal_hold(case, true).await.unwrap();
    assert_eq!(hold.recording_holds_applied, 2, "{hold:?}");
    assert!(hold.recordings_uncovered.is_empty(), "{hold:?}");
    w.advance(35);
    let report = w.expire().await;
    assert_eq!(report.deleted, 1, "A goes: {report:?}");
    assert!(w.has(b.objects[0]).await && w.has(b.manifest).await);
    assert!(!w.has(a.manifest).await);
}

/// The same without a case: above low severity, or in an open case that is not held.
#[tokio::test]
async fn an_unregistered_session_that_matters_is_registered_before_anything_goes() {
    for how in ["severity", "open case", "followed"] {
        let w = World::new().await;
        let a = w.record(&["payload"], "203.0.113.1").await;
        w.list().await;
        w.advance(5);
        let b = w.unregistered("payload").await;
        let mut followed = BTreeSet::new();
        match how {
            "severity" => {
                let id = b.session.parse().unwrap();
                let row = w.state.get::<SessionRow>(id).await.unwrap().unwrap();
                let mut severe = row.record.clone();
                severe.severity = Some(Severity::High);
                w.state
                    .update(ACTOR, &severe, row.meta.revision)
                    .await
                    .unwrap();
            }
            "open case" => {
                w.case(false, &[&b.session]).await;
            }
            _ => {
                followed.insert(b.session.clone());
            }
        }
        w.advance(35);
        // Without a listing first: the expiry walk itself registers, and waits.
        let jobs = w.jobs();
        let mut walk = jobs.recording_walk();
        while !walk.done() {
            jobs.expire_recordings_step(&mut walk, false, &followed, None)
                .await
                .unwrap();
        }
        assert_eq!(
            (walk.report.blocked_by, walk.report.deleted),
            (1, 0),
            "{how}: {:?}",
            walk.report
        );
        let report = w.expire_flagged(&followed).await;
        assert_eq!(report.deleted, 1, "{how}: {report:?}");
        assert!(w.has(b.objects[0]).await, "{how}");
        assert!(!w.has(a.manifest).await, "{how}");
    }
}

/// A recorded session whose row has no manifest digest, or whose manifest never arrived: a
/// hold says it cannot cover it, and the files its row names stay.
#[tokio::test]
async fn a_hold_is_told_what_it_cannot_cover_and_the_named_files_stay() {
    let w = World::new().await;
    let a = w.record(&["payload"], "203.0.113.1").await;
    w.advance(5);
    let shared = w.put("payload").await;
    // The last event never came: files, no digest.
    let silent = session_id(&w.env);
    let row = SessionRow {
        file_digests: vec![shared.to_hex()],
        ..session_row(&silent, w.now())
    };
    w.state.create(ACTOR, &row).await.unwrap();
    // Registered, its manifest lost with its node.
    let lost = session_id(&w.env);
    w.register(
        &lost,
        Sha256Digest::of(b"lost with the node"),
        "203.0.113.2",
    )
    .await;
    // Nothing was ever recorded of it.
    let none = session_id(&w.env);
    let row = SessionRow {
        detail: serde_json::json!({}),
        ..session_row(&none, w.now())
    };
    w.state.create(ACTOR, &row).await.unwrap();
    w.advance(8);
    let case = w.case(true, &[&silent, &lost, &none]).await;
    let hold = w.jobs().set_case_legal_hold(case, true).await.unwrap();
    assert_eq!(
        (hold.recordings_unknown, hold.recordings_unreadable),
        (1, 1),
        "{hold:?}"
    );
    let mut expected = vec![silent.clone(), lost];
    expected.sort();
    assert_eq!(hold.recordings_uncovered, expected);

    let mut listing = w.jobs().listing_walk();
    while !listing.done() {
        w.jobs().list_recordings_step(&mut listing).await.unwrap();
    }
    assert_eq!(listing.unknown(), (1, vec![silent.as_str()]));
    w.advance(27);
    let report = w.expire().await;
    assert_eq!(report.deleted, 1, "A goes: {report:?}");
    assert!(w.has(shared).await, "the held session's row names it");
    assert!(!w.has(a.manifest).await);
}

/// An attack that is still going on is put on hold: its recording comes with its last event,
/// and what it offered to the store meanwhile is not deleted. That is no gap to refuse a hold
/// for, until it has been open for so long that the store may have forgotten the offer.
#[tokio::test]
async fn a_running_session_does_not_make_a_hold_incomplete() {
    let w = World::new().await;
    let a = w.record(&["payload"], "203.0.113.1").await;
    w.advance(40);
    let shared = w.put("payload").await;
    let running = session_id(&w.env);
    let mut row = SessionRow {
        closed: false,
        ..session_row(&running, w.now())
    };
    w.state.create(ACTOR, &row).await.unwrap();
    let case = w.case(true, &[&running]).await;
    let hold = w.jobs().set_case_legal_hold(case, true).await.unwrap();
    assert_eq!(hold.recordings_unknown, 0, "{hold:?}");
    assert!(hold.recordings_uncovered.is_empty(), "{hold:?}");
    let report = w.expire().await;
    assert_eq!(report.deleted, 0, "offered again today: {report:?}");
    assert!(w.has(shared).await && w.has(a.manifest).await);

    // Open for a week, and seen today.
    row.started_at = w.now();
    w.advance(7);
    row.last_seen = w.now();
    row.id = session_id(&w.env).parse().unwrap();
    let long = row.id.to_string();
    w.state.create(ACTOR, &row).await.unwrap();
    let case = w.case(true, &[&long]).await;
    let hold = w.jobs().set_case_legal_hold(case, true).await.unwrap();
    assert_eq!(hold.recordings_unknown, 1, "{hold:?}");
    assert_eq!(hold.recordings_uncovered, vec![long]);
}

struct Asked(AtomicUsize, usize);

impl StepGate for Asked {
    fn before_delete(&self, _: Duration) -> BoxFuture<'_, StoreResult<bool>> {
        Box::pin(async move {
            if self.0.fetch_add(1, Ordering::SeqCst) >= self.1 {
                return Err(StoreError::Unavailable("lock lost".into()));
            }
            Ok(true)
        })
    }
}

/// A gate that says a protection waits after so many answers.
struct Waits(AtomicUsize, usize);

impl StepGate for Waits {
    fn before_delete(&self, _: Duration) -> BoxFuture<'_, StoreResult<bool>> {
        Box::pin(async move { Ok(self.0.fetch_add(1, Ordering::SeqCst) < self.1) })
    }
}

/// The step stops in the middle of a recording, and nothing may ever come back to it.
#[tokio::test]
async fn what_went_before_a_step_stopped_is_in_the_audit_log() {
    let w = World::new().await;
    let a = w.record(&["one", "two"], "203.0.113.1").await;
    w.advance(40);
    w.list().await;
    // Three objects looked at, one deleted, then a protection waits.
    let gate = Waits(0.into(), 4);
    let jobs = w.jobs();
    let mut walk = jobs.recording_walk();
    let mut steps = 0;
    while gate.0.load(Ordering::SeqCst) <= 4 {
        jobs.expire_recordings_step(&mut walk, false, &BTreeSet::new(), Some(&gate))
            .await
            .unwrap();
        steps += 1;
        assert!(steps < 10, "{:?}", walk.report);
    }
    assert_eq!(walk.report.objects_deleted, 1, "{:?}", walk.report);
    assert_eq!(w.audited("retention.recordings.objects_removed").await, 1);
    // The protection that waited keeps the session: what is left stays, the record stays.
    w.case(false, &[&a.session]).await;
    let report = w.expire().await;
    assert_eq!((report.kept_case, report.deleted), (1, 0), "{report:?}");
    assert_eq!(w.audited("retention.recordings.objects_removed").await, 1);
}

/// Many bodies another session sent too: the gate is asked for each, and a step ends after
/// its share of them.
#[tokio::test]
async fn a_step_is_bounded_and_asks_the_gate_for_what_stays() {
    let w = World::new().await;
    let bodies: Vec<String> = (0..OBJECTS_PER_STEP * 3 / 5)
        .map(|i| format!("body {i}"))
        .collect();
    let refs: Vec<&str> = bodies.iter().map(String::as_str).collect();
    let a = w.record(&refs, "203.0.113.1").await;
    w.advance(20);
    let b = w.record(&refs, "203.0.113.1").await;
    w.advance(20);
    w.list().await;
    let gate = Asked(0.into(), usize::MAX);
    let jobs = w.jobs();
    let mut walk = jobs.recording_walk();
    let mut steps = 0;
    let mut most = 0;
    while !walk.done() {
        let before = gate.0.load(Ordering::SeqCst);
        jobs.expire_recordings_step(&mut walk, false, &BTreeSet::new(), Some(&gate))
            .await
            .unwrap();
        most = most.max(gate.0.load(Ordering::SeqCst) - before);
        steps += 1;
        assert!(steps < 20, "no progress: {:?}", walk.report);
    }
    assert!(most <= OBJECTS_PER_STEP, "{most}");
    assert!(gate.0.load(Ordering::SeqCst) > OBJECTS_PER_STEP);
    assert_eq!(walk.report.deleted, 1, "{:?}", walk.report);
    assert_eq!(walk.report.objects_shared, refs.len() as u64);
    assert!(!w.has(a.manifest).await && w.has(b.objects[0]).await);
}

/// A store or lock error in the middle of a page: what went before it is in the audit log.
#[tokio::test]
async fn an_error_keeps_the_audit_of_what_went() {
    let w = World::new().await;
    for i in 0..3 {
        w.record(&[&format!("own {i}")], "203.0.113.1").await;
    }
    w.advance(40);
    w.list().await;
    // Two objects a recording, each asked for twice: two recordings, then no more.
    let gate = Asked(0.into(), 8);
    let jobs = w.jobs();
    let mut walk = jobs.recording_walk();
    let mut failed = false;
    while !walk.done() && !failed {
        failed = jobs
            .expire_recordings_step(&mut walk, false, &BTreeSet::new(), Some(&gate))
            .await
            .is_err();
    }
    assert!(failed);
    assert_eq!(walk.report.deleted, 2, "{:?}", walk.report);
    assert_eq!(w.audited("retention.recordings.removed").await, 2);

    // And in the middle of a recording: two objects looked at, one deleted, then an error.
    let gate = Asked(0.into(), 3);
    let mut walk = jobs.recording_walk();
    let mut failed = false;
    while !walk.done() && !failed {
        failed = jobs
            .expire_recordings_step(&mut walk, false, &BTreeSet::new(), Some(&gate))
            .await
            .is_err();
    }
    assert!(failed);
    assert_eq!(w.audited("retention.recordings.objects_removed").await, 1);
}

/// One body named by very many sessions: a release still works.
#[tokio::test]
async fn a_popular_object_does_not_stop_a_release() {
    let w = World::new().await;
    let a = w.record(&["popular"], "203.0.113.1").await;
    let held = w.record(&["popular"], "203.0.113.2").await;
    let first = w.case(true, &[&a.session]).await;
    let second = w.case(true, &[&held.session]).await;
    w.jobs().set_case_legal_hold(first, true).await.unwrap();
    w.jobs().set_case_legal_hold(second, true).await.unwrap();
    let sha = a.objects[0].to_hex();
    for c in 0..12 {
        let mut cs = ChangeSet::new("t");
        for i in 0..100 {
            let row = RecordingObjectRow {
                id: Id::generate(w.env.as_ref()),
                sha256: sha.clone(),
                recording: format!("rec_{c}_{i}"),
                session_id: format!("s_{c}_{i}"),
            };
            cs = cs.op(Op::Insert {
                table: RecordingObjectRow::TABLE,
                id: row.id.uuid(),
                values: row.to_row(),
            });
        }
        w.state.apply(&cs).await.unwrap();
    }
    w.jobs().mark_case_objects(first, false).await.unwrap();
    assert!(!w.captures.legal_hold(&a.manifest).await.unwrap());
    assert!(
        w.captures.legal_hold(&a.objects[0]).await.unwrap(),
        "the other held session names it"
    );
}

/// A farm node of an earlier version writes no mark: bytes it offers again look untouched.
#[tokio::test]
async fn nothing_goes_while_a_recent_recording_comes_from_a_node_that_marks_nothing() {
    let w = World::new().await;
    let a = w.record(&["payload"], "203.0.113.1").await;
    w.advance(40);
    let session = session_id(&w.env);
    let body = w.put("of an old node").await;
    let manifest = w.put(&World::manifest_bytes(&session, &[body])).await;
    let new = NewRecording {
        session_id: session,
        aggregate: false,
        manifest_sha256: manifest.to_hex(),
        last_event: w.now(),
        source_ip: None,
        marks_reoffers: false,
    };
    register_recording(&w.state, "pipeline", &new)
        .await
        .unwrap();
    let report = w.expire().await;
    assert_eq!((report.unmarked, report.deleted), (1, 0), "{report:?}");
    assert!(w.has(a.manifest).await);
    // A week on, the node has been upgraded and nothing recent lacks the mark.
    w.advance(8);
    let report = w.expire().await;
    assert_eq!((report.unmarked, report.deleted), (0, 1), "{report:?}");
    assert!(!w.has(a.manifest).await);
}
