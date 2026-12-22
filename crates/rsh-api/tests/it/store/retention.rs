//! Retention applied to the stores: `getRetention` says `enforced` only when the rules read
//! back and a pass has run with the settings in force, a change asks for a new pass, expired
//! rows go, one process at a time runs the passes, and the evidence of cases on legal hold
//! stays. On `rsh-store`'s doubles; the real ClickHouse TTL and S3 lifecycle read-back are
//! tested in `rsh-store`.

use super::common;
use super::docker::{clickhouse, stack_lock, wait_until};

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::Harness;
use http::{Method, StatusCode};
use rsh_api::ApiConfig;
use rsh_api::backend::docs::DocRepository;
use rsh_api::backend::lease::{Lease, LeaseRecord};
use rsh_api::backend::objects::Buckets;
use rsh_api::backend::retention::StoreRetention;
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::ids::CaseItemId;
use rsh_api::inventory::StandInPolicy;
use rsh_api::modules::admin::settings::{
    CURRENT, RetentionApplier, RetentionCounts, RetentionGuard, RetentionPassView, RetentionRecord,
    RetentionSettings, Shield,
};
use rsh_api::modules::cases::model::{
    Case as ApiCase, CaseItem as ApiItem, CaseItemKind as ApiItemKind,
};
use rsh_api::modules::detection::alerts::Alert;
use rsh_api::store::Repository;
use rsh_base::{Env, SystemEnv, TestEnv};
use rsh_core::event::{ArtifactDetail, Dataset, Event, File, Hashes, SessionBlock};
use rsh_core::ids::{ArtifactId, Id};
use rsh_core::{AlertId, CaseId, SessionId, Severity, Sha256Digest, Timestamp};
use rsh_store::RetentionPolicy;
use rsh_store::config::QueryLimits;
use rsh_store::events::{DeleteRequest, EventBatch, Filter, MemoryEventStore, TimeRange};
use rsh_store::objects::{MemoryObjects, ObjectKind};
use rsh_store::state::model::{
    Case, CaseItem, CaseItemKind, CaseStatus, Honeytoken, ObjectRecord, TokenState,
    TokenTrip as TripRow,
};
use rsh_store::state::{MemoryStateStore, StateStoreExt};
use serde_json::{Value, json};

const RET: &str = "/api/v1/admin/retention";

struct World {
    env: Arc<TestEnv>,
    backend: Arc<StoreBackend>,
    retention: Arc<StoreRetention>,
    h: Harness,
}

async fn world() -> World {
    world_with(|retention| retention).await
}

/// A world whose applier is `port` of the store's retention.
async fn world_with<A: RetentionApplier>(
    port: impl FnOnce(Arc<StoreRetention>) -> Arc<A>,
) -> World {
    world_of(|r| (Some(port(r.clone()) as Arc<dyn RetentionApplier>), r)).await
}

/// How often a pass runs in these worlds.
const EVERY: Duration = Duration::from_secs(3600);

/// The ports of a world: the applier (`None`: `[retention] apply = false`) and the guard.
type Ports = (Option<Arc<dyn RetentionApplier>>, Arc<dyn RetentionGuard>);

async fn world_of(ports: impl FnOnce(Arc<StoreRetention>) -> Ports) -> World {
    let env = Arc::new(TestEnv::new(common::START, 9));
    let backend = Arc::new(StoreBackend::memory(env.clone()));
    world_on(env, backend, ports).await
}

async fn world_on(
    env: Arc<TestEnv>,
    backend: Arc<StoreBackend>,
    ports: impl FnOnce(Arc<StoreRetention>) -> Ports,
) -> World {
    let retention = backend.retention(RetentionPolicy::default(), EVERY, 0);
    let (applier, guard) = ports(retention.clone());
    let h = Harness::build_on(backend.clone(), ApiConfig::default(), move |b| {
        let b = b.with_port::<dyn RetentionGuard>(guard);
        match applier {
            Some(a) => b.with_port::<dyn RetentionApplier>(a),
            // As the binary: the in-memory stand-in does not answer.
            None => b.with_stand_ins(StandInPolicy::Development),
        }
    })
    .await;
    World {
        env,
        backend,
        retention,
        h,
    }
}

impl World {
    fn ago(&self, days: u64) -> Timestamp {
        Timestamp::now(self.env.as_ref() as &dyn Env)
            .checked_sub(Duration::from_secs(days * 86_400))
            .unwrap()
    }

    async fn event(&self, days: u64, id: &str) {
        let mut e = Event::new(self.ago(days), Dataset::Http);
        e.event.id = Some(id.to_owned());
        let (batch, rejected) = EventBatch::from_events(&[e], 1 << 20);
        assert!(rejected.is_empty());
        self.backend.events().insert(&batch).await.unwrap();
    }

    /// Every event in the store, however old.
    async fn events(&self) -> u64 {
        let all = DeleteRequest {
            range: TimeRange::new(self.ago(3650), self.ago(0)),
            filter: Filter::All,
        };
        self.backend.events().count_matching(&all).await.unwrap()
    }

    /// The first pass, which only counts, and the interval after it: the next one deletes.
    async fn counted(&self, lease: &Lease) {
        let record = self.pass(lease).await.unwrap();
        assert!(record.would_delete.is_some(), "{record:?}");
        self.env.advance(EVERY);
    }

    /// What the applier says is not enforced for the settings in a view.
    async fn why(&self, view: &Value) -> String {
        let settings: RetentionSettings = serde_json::from_value(view["settings"].clone()).unwrap();
        self.retention.drift(&settings).await.unwrap().join("; ")
    }

    fn lease(&self) -> Lease {
        let repo = self.h.app.port::<dyn Repository<LeaseRecord>>().unwrap();
        Lease::new(repo, "retention", self.env.as_ref())
    }

    async fn pass(&self, lease: &Lease) -> Option<rsh_api::backend::retention::PassRecord> {
        let settings = self
            .h
            .app
            .port::<dyn Repository<RetentionRecord>>()
            .unwrap();
        self.retention.pass(settings.as_ref(), lease).await.unwrap()
    }
}

#[tokio::test]
async fn enforced_only_after_the_stores_hold_the_settings_and_a_pass_ran() {
    let w = world().await;
    let admin = w.h.token("ada", &["admin"]);
    let contract = w.h.contract();
    let r = w.h.get(RET, &admin).await;
    contract.check("getRetention", &r);
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    let why = w.why(&r.json).await;
    assert!(why.contains("no expiry pass has run yet"), "{why}");

    w.event(398, "expired").await;
    w.event(10, "kept").await;
    // A rule that deletes, left by an earlier run.
    let left = RetentionPolicy::default();
    let store = w.backend.events();
    store.apply_retention(&left, true).await.unwrap();
    let lease = w.lease();
    // The first pass only counts: nothing goes, and no rule that deletes is on the store.
    let record = w.pass(&lease).await.unwrap();
    let would = record.would_delete.unwrap();
    assert_eq!((would.events, record.events_deleted), (1, 0), "{record:?}");
    assert_eq!(w.events().await, 2);
    assert!(holds_no_delete_rule(&w).await);
    let r = w.h.get(RET, &admin).await;
    contract.check("getRetention", &r);
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    assert_eq!(r.json["last_pass"]["counted_only"], true, "{}", r.text());
    assert_eq!(r.json["last_pass"]["counts"]["events"], 1, "{}", r.text());
    // Asked again within the interval (a change woke it): it counts again.
    w.env.advance(EVERY / 2);
    let record = w.pass(&lease).await.unwrap();
    assert!(record.would_delete.is_some(), "{record:?}");
    assert_eq!(w.events().await, 2);

    w.env.advance(EVERY / 2);
    let record = w.pass(&lease).await.unwrap();
    assert!(record.would_delete.is_none(), "{record:?}");
    assert_eq!(record.events_deleted, 1, "{record:?}");
    assert!(record.problems.is_empty(), "{record:?}");
    assert_eq!(w.events().await, 1);
    let r = w.h.get(RET, &admin).await;
    contract.check("getRetention", &r);
    assert_eq!(r.json["enforced"], true, "{}", r.text());
    assert_eq!(r.json["last_pass"]["counted_only"], false, "{}", r.text());
    assert!(w.why(&r.json).await.is_empty());

    // Another process leaves the pass to the holder of the lease.
    assert!(w.pass(&w.lease()).await.is_none());

    // A change is stored and applied to the rules at once; the rows follow with a pass.
    let mut s = r.json["settings"].clone();
    s["events_total_days"] = json!(500);
    let r =
        w.h.call_with(
            Method::PUT,
            RET,
            Some(&admin),
            Some(s),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    contract.check("replaceRetention", &r);
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    let why = w.why(&r.json).await;
    assert!(why.contains("with these settings"), "{why}");
    w.pass(&lease).await.unwrap();
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], true, "{}", r.text());

    // A rule changed behind the server's back is told, and the next pass puts it back.
    let other = RetentionPolicy {
        events_total_days: 200,
        ..RetentionPolicy::default()
    };
    w.backend
        .events()
        .apply_retention(&other, true)
        .await
        .unwrap();
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    w.pass(&lease).await.unwrap();
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], true, "{}", r.text());
}

#[tokio::test]
async fn evidence_of_cases_on_hold_is_not_deleted() {
    let w = world().await;
    let admin = w.h.token("ada", &["admin"]);
    w.event(398, "evidence").await;
    w.event(398, "expired").await;
    let state = w.backend.shared().state().clone();
    let case = Case {
        id: Id::generate(w.env.as_ref()),
        title: "incident".into(),
        status: CaseStatus::Open,
        severity: Severity::High,
        summary: None,
        assignee: None,
        legal_hold: true,
        closed_at: None,
        retain_until: None,
    };
    state.create("test", &case).await.unwrap();
    let item = CaseItem {
        id: Id::generate(w.env.as_ref()),
        case_id: case.id,
        item_kind: CaseItemKind::Event,
        item_ref: "evidence".into(),
        note: None,
        sha256: None,
        added_by: None,
    };
    state.create("test", &item).await.unwrap();

    let lease = w.lease();
    w.counted(&lease).await;
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(record.events_deleted, 1, "{record:?}");
    // The events store holds no delete rule while the hold lasts.
    assert!(
        w.backend
            .events()
            .retention_drift(&RetentionPolicy::default(), false)
            .await
            .unwrap()
            .is_empty()
    );
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], true, "{}", r.text());
}

/// One person's `replaceRetention` of the settings in force, edited.
async fn put(w: &World, admin: &str, edit: impl FnOnce(&mut Value)) -> common::Resp {
    let r = w.h.get(RET, admin).await;
    let mut s = r.json["settings"].clone();
    edit(&mut s);
    w.h.call_with(
        Method::PUT,
        RET,
        Some(admin),
        Some(s),
        &[("if-match", &r.etag())],
    )
    .await
}

#[tokio::test]
async fn one_person_cannot_shorten_any_kind_of_data_below_its_floor() {
    let w = world().await;
    let admin = w.h.token("ada", &["admin"]);
    let floors = w.h.get(RET, &admin).await.json["floors"].clone();
    for (field, floor) in [
        ("events_hot_days", 90),
        ("events_total_days", 395),
        ("internal_events_days", 395),
        ("credentials_days", 90),
        ("captures_days", 30),
        ("source_rollup_days", 395),
        ("aggregates_days", 1825),
        ("staging_days", 1),
    ] {
        assert_eq!(floors[field], floor, "{floors}");
    }
    for field in [
        "internal_events_days",
        "source_rollup_days",
        "aggregates_days",
    ] {
        let r = put(&w, &admin, |s| s[field] = json!(1)).await;
        assert_eq!(r.code(), "approval_required", "{field}: {}", r.text());
    }
    assert_eq!(w.h.get(RET, &admin).await.json["revision"], 0);
    // At the floor, and kept for good: one person.
    let r = put(&w, &admin, |s| {
        s["internal_events_days"] = json!(395);
        s["aggregates_days"] = Value::Null;
    })
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

/// Takes the settings and then says it did not, as a bucket that stops answering would.
struct Half(Arc<StoreRetention>);

impl RetentionApplier for Half {
    fn apply<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<Shield, String>> {
        Box::pin(async move {
            drop(self.0.apply(s).await?);
            Err("captures bucket: unreachable".to_owned())
        })
    }

    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<Vec<String>, String>> {
        self.0.drift(s)
    }

    fn baseline(&self) -> Option<RetentionSettings> {
        RetentionApplier::baseline(self.0.as_ref())
    }

    fn changed(&self) {
        self.0.changed();
    }
}

/// Whether the events store keeps the default rules with no rule that deletes events: the
/// drift of a store that must not delete them is empty.
async fn holds_no_delete_rule(w: &World) -> bool {
    w.backend
        .events()
        .retention_drift(&RetentionPolicy::default(), false)
        .await
        .unwrap()
        .is_empty()
}

/// Whether the events store holds the rules of `policy`.
async fn holds_rules(w: &World, policy: &RetentionPolicy) -> bool {
    w.backend
        .events()
        .retention_drift(policy, true)
        .await
        .unwrap()
        .is_empty()
}

#[tokio::test]
async fn a_change_reported_as_failed_changes_nothing() {
    let w = world_with(|r| Arc::new(Half(r))).await;
    let ada = w.h.token("ada", &["admin"]);
    let bob = w.h.token("bob", &["admin"]);
    w.event(40, "forty-days").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    assert!(holds_rules(&w, &RetentionPolicy::default()).await);

    // One person, longer retention.
    let r = put(&w, &ada, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());

    // Two people, shorter retention: the approval is failed.
    let mut s = w.h.get(RET, &ada).await.json["settings"].clone();
    for field in ["events_hot_days", "events_total_days", "credentials_days"] {
        s[field] = json!(30);
    }
    let r =
        w.h.post(
            "/api/v1/admin/changes",
            &ada,
            json!({"change": {"kind": "retention", "settings": s}, "reason": "shorter"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let change = format!("/api/v1/admin/changes/{id}");
    let r =
        w.h.call_with(
            Method::POST,
            &format!("{change}/approve"),
            Some(&bob),
            Some(json!({})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r =
        w.h.post(&format!("{change}/execute"), &ada, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());

    let r = w.h.get(&change, &ada).await;
    assert_eq!(r.json["status"], "failed", "{}", r.text());
    let r = w.h.get(RET, &ada).await;
    assert_eq!(r.json["revision"], 0, "{}", r.text());
    assert_eq!(r.json["settings"]["events_total_days"], 395);
    // The store was only ever asked for the longer of the two periods, so no rule that
    // deletes sooner reached it; the next pass puts the stored ones back.
    assert!(
        !holds_rules(
            &w,
            &RetentionPolicy {
                events_total_days: 30,
                events_hot_days: 30,
                credentials_days: 30,
                ..RetentionPolicy::default()
            }
        )
        .await
    );
    let record = w.pass(&lease).await.unwrap();
    assert!(holds_rules(&w, &RetentionPolicy::default()).await);
    assert_eq!(record.events_deleted, 0, "{record:?}");
    assert_eq!(w.events().await, 1);
}

/// A change stored by someone else, and where.
type Rival = (Arc<dyn Repository<RetentionRecord>>, RetentionRecord);

/// Another administrator's change is stored while this one is being applied.
struct Overtaken {
    inner: Arc<StoreRetention>,
    rival: std::sync::Mutex<Option<Rival>>,
}

impl RetentionApplier for Overtaken {
    fn apply<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<Shield, String>> {
        Box::pin(async move {
            let applied = self.inner.apply(s).await?;
            let rival = self.rival.lock().unwrap().take();
            if let Some((repo, record)) = rival {
                repo.update(CURRENT, 1, record).await.unwrap();
            }
            Ok(applied)
        })
    }

    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<Vec<String>, String>> {
        self.inner.drift(s)
    }
}

#[tokio::test]
async fn a_change_overtaken_by_another_leaves_the_stored_rules() {
    let mut slot = None;
    let w = world_with(|r| {
        let port = Arc::new(Overtaken {
            inner: r,
            rival: std::sync::Mutex::new(None),
        });
        slot = Some(port.clone());
        port
    })
    .await;
    let port = slot.unwrap();
    let ada = w.h.token("ada", &["admin"]);
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    let r = put(&w, &ada, |s| s["events_total_days"] = json!(400)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let theirs = RetentionSettings {
        events_total_days: 700,
        ..RetentionSettings::default()
    };
    *port.rival.lock().unwrap() = Some((
        w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap(),
        RetentionRecord {
            settings: theirs,
            updated_at: w.ago(0),
            updated_by: "bob".to_owned(),
            approval: None,
        },
    ));
    let r = put(&w, &ada, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
    let stored = RetentionPolicy {
        events_total_days: 700,
        ..RetentionPolicy::default()
    };
    w.pass(&lease).await.unwrap();
    assert!(holds_rules(&w, &stored).await);
}

impl World {
    /// An event `days` old of session `session`.
    async fn session_event(&self, days: u64, id: &str, session: SessionId) {
        let mut e = Event::new(self.ago(days), Dataset::Ssh);
        e.event.id = Some(id.to_owned());
        e.rshoney.session = Some(SessionBlock {
            id: Some(session.to_string()),
            ..Default::default()
        });
        let (batch, rejected) = EventBatch::from_events(&[e], 1 << 20);
        assert!(rejected.is_empty());
        self.backend.events().insert(&batch).await.unwrap();
    }

    /// An alert on `session`, as the pipeline leaves one.
    async fn alert(&self, session: SessionId) -> String {
        let id: AlertId = Id::generate(self.env.as_ref());
        let alert: Alert = serde_json::from_value(json!({
            "id": id, "title": "brute force", "severity": "high", "status": "open",
            "raised_at": self.ago(1), "sessions": [session],
        }))
        .unwrap();
        let repo = self.h.app.port::<dyn Repository<Alert>>().unwrap();
        repo.insert(&id.to_string(), alert).await.unwrap();
        id.to_string()
    }

    /// A honeytoken trip seen in `session`.
    async fn trip(&self, session: SessionId) -> String {
        let state = self.backend.shared().state().clone();
        let token = Honeytoken {
            id: Id::generate(self.env.as_ref()),
            kind: "credential".into(),
            label: "planted".into(),
            decoy_id: None,
            placement: None,
            fingerprint: "fp".into(),
            state: TokenState::Tripped,
        };
        state.create("test", &token).await.unwrap();
        let trip = TripRow {
            id: Id::generate(self.env.as_ref()),
            token_id: token.id,
            tripped_at: self.ago(1),
            source_ip: None,
            event_key: None,
            detail: json!({"observed": {"session_id": session}}),
        };
        state.create("test", &trip).await.unwrap();
        trip.id.to_string()
    }
}

/// A case with these items, opened by an analyst.
async fn case_with(w: &World, items: &[(&str, &str)]) -> String {
    let ana = w.h.token("ana", &["analyst"]);
    let r =
        w.h.post("/api/v1/cases", &ana, json!({"title": "incident"}))
            .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    for (kind, ref_id) in items {
        let r =
            w.h.post(
                &format!("/api/v1/cases/{id}/items"),
                &ana,
                json!({"kind": kind, "ref_id": ref_id}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{kind}: {}", r.text());
    }
    id
}

async fn close(w: &World, case: &str) {
    let ana = w.h.token("ana", &["analyst"]);
    let path = format!("/api/v1/cases/{case}");
    let etag = w.h.get(&path, &ana).await.etag();
    let r =
        w.h.call_with(
            Method::PATCH,
            &path,
            Some(&ana),
            Some(json!({"status": "closed", "resolution": "handled"})),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

/// Requests the release as `ada`, approves it as `bob`; what executing it answered.
async fn release(w: &World, case: &str) -> common::Resp {
    let ada = w.h.token("ada", &["admin"]);
    let bob = w.h.token("bob", &["admin"]);
    let r =
        w.h.post(
            "/api/v1/admin/changes",
            &ada,
            json!({"change": {"kind": "legal_hold_release", "case_id": case},
                   "reason": "the ruling is final"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let change = format!("/api/v1/admin/changes/{}", r.json["id"].as_str().unwrap());
    // One person cannot lift it.
    let own =
        w.h.call_with(
            Method::POST,
            &format!("{change}/approve"),
            Some(&ada),
            Some(json!({})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(own.code(), "self_approval_forbidden", "{}", own.text());
    let r =
        w.h.call_with(
            Method::POST,
            &format!("{change}/approve"),
            Some(&bob),
            Some(json!({})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    w.h.post(&format!("{change}/execute"), &ada, json!({}))
        .await
}

#[tokio::test]
async fn an_open_case_keeps_the_events_of_its_alerts_and_trips_and_a_closed_one_does_not() {
    let w = world().await;
    let (of_alert, of_trip): (SessionId, SessionId) =
        (Id::generate(w.env.as_ref()), Id::generate(w.env.as_ref()));
    w.session_event(398, "alerted", of_alert).await;
    w.session_event(398, "tripped", of_trip).await;
    w.event(398, "nobody").await;
    let alert = w.alert(of_alert).await;
    let trip = w.trip(of_trip).await;
    let case = case_with(&w, &[("alert", &alert), ("token_trip", &trip)]).await;

    let lease = w.lease();
    w.counted(&lease).await;
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(record.events_deleted, 1, "{record:?}");

    // Closed: kept for the legal period, then released.
    close(&w, &case).await;
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(w.events().await, 2, "{record:?}");
    w.env.advance(Duration::from_secs(396 * 86_400));
    let record = w.pass(&lease).await.unwrap();
    assert!(!record.held, "{record:?}");
    assert_eq!(w.events().await, 0, "{record:?}");
}

#[tokio::test]
async fn an_alert_of_a_held_case_is_not_moved_to_another_one() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    let alert = w.alert(session).await;
    let (held, other) = (case_with(&w, &[]).await, case_with(&w, &[]).await);
    let ana = w.h.token("ana", &["analyst"]);
    let link = async |case: &str| {
        let path = format!("/api/v1/alerts/{alert}");
        let etag = w.h.get(&path, &ana).await.etag();
        w.h.call_with(
            Method::POST,
            &format!("{path}/case"),
            Some(&ana),
            Some(json!({ "case_id": case })),
            &[("if-match", &etag)],
        )
        .await
    };
    let r = link(&held).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // The link alone, made on the alert's page, makes the open case's evidence.
    let lease = w.lease();
    w.counted(&lease).await;
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 1, "{record:?}");
    let ada = w.h.token("ada", &["admin"]);
    let hold = format!("/api/v1/cases/{held}/legal-hold");
    let r = w.h.post(&hold, &ada, json!({"reason": "complaint"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let r = link(&other).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    w.h.contract().check("linkAlertToCase", &r);
    let r = link(&held).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // The evidence is still the held case's: past every period, it stays.
    close(&w, &held).await;
    w.env.advance(Duration::from_secs(396 * 86_400));
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 1);

    let r = release(&w, &held).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = link(&other).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn a_legal_hold_is_set_by_one_administrator_and_lifted_by_two() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;
    close(&w, &case).await;

    let path = format!("/api/v1/cases/{case}/legal-hold");
    let why = json!({"reason": "police complaint"});
    let ana = w.h.token("ana", &["analyst"]);
    let r = w.h.post(&path, &ana, why.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let ada = w.h.token("ada", &["admin"]);
    let r = w.h.post(&path, &ada, why.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    w.h.contract().check("holdCase", &r);
    assert_eq!(r.json["legal_hold"]["reason"], "police complaint");
    // Said again: the same hold.
    let again = w.h.post(&path, &ada, why).await;
    assert_eq!(
        again.json["revision"],
        r.json["revision"],
        "{}",
        again.text()
    );

    let lease = w.lease();
    w.counted(&lease).await;
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(w.events().await, 1, "{record:?}");
    // The legal period of the closed case ends; the hold still keeps the evidence.
    w.env.advance(Duration::from_secs(396 * 86_400));
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 1);

    let r = release(&w, &case).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let ana = w.h.token("ana", &["analyst"]);
    let r = w.h.get(&format!("/api/v1/cases/{case}"), &ana).await;
    assert!(r.json.get("legal_hold").is_none(), "{}", r.text());
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 0);

    let audit = w
        .backend
        .shared()
        .state()
        .audit_records(0, 1000)
        .await
        .unwrap();
    for action in ["cases.hold.set", "admin.change.execute"] {
        assert!(audit.iter().any(|a| a.action == action), "{action}");
    }
}

#[tokio::test]
async fn an_approval_route_records_the_permission_of_the_change_not_the_first_one_held() {
    let w = world().await;
    let case = case_with(&w, &[]).await;
    let ada = w.h.token("ada", &["admin"]);
    let bob = w.h.token("bob", &["admin"]);
    let hold = format!("/api/v1/cases/{case}/legal-hold");
    let r = w.h.post(&hold, &ada, json!({"reason": "complaint"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r =
        w.h.post(
            "/api/v1/admin/changes",
            &ada,
            json!({"change": {"kind": "legal_hold_release", "case_id": case},
                   "reason": "the ruling is final"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    // Decided and executed on the routes any deciding permission opens: an admin's first is
    // `decoys.expose`, held with a second approver.
    let approval = format!("/api/v1/approvals/{}", r.json["id"].as_str().unwrap());
    let r = w.h.get(&approval, &bob).await;
    let r =
        w.h.call_with(
            Method::POST,
            &format!("{approval}/approve"),
            Some(&bob),
            Some(json!({})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r =
        w.h.post(&format!("{approval}/execute"), &ada, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let audit = w
        .backend
        .shared()
        .state()
        .audit_records(0, 1000)
        .await
        .unwrap();
    for action in ["approval.approve", "approval.claim", "admin.change.execute"] {
        let a = audit.iter().find(|a| a.action == action).expect(action);
        let a = serde_json::to_value(a).unwrap();
        assert!(a.to_string().contains("admin.manage"), "{a}");
        assert!(!a.to_string().contains("decoys.expose"), "{a}");
        assert!(!a.to_string().contains("two_person"), "{a}");
    }
}

/// The guard of a store that fails some of its work.
struct Stuck {
    inner: Arc<StoreRetention>,
    /// What fails: `"shield"`, `"unmark"`, or nothing.
    failing: std::sync::Mutex<&'static str>,
}

impl Stuck {
    fn new(inner: Arc<StoreRetention>, failing: &'static str) -> Arc<Self> {
        Arc::new(Self {
            inner,
            failing: std::sync::Mutex::new(failing),
        })
    }

    fn check(&self, what: &str) -> Result<(), String> {
        if *self.failing.lock().unwrap() == what {
            return Err("the events store is unreachable".to_owned());
        }
        Ok(())
    }
}

impl RetentionGuard for Stuck {
    fn baseline(&self) -> RetentionSettings {
        RetentionGuard::baseline(self.inner.as_ref())
    }

    fn shield(&self) -> rsh_base::BoxFuture<'_, Result<Shield, String>> {
        Box::pin(async move {
            self.check("shield")?;
            self.inner.shield().await
        })
    }

    fn cover(&self, case: CaseId) -> rsh_base::BoxFuture<'_, Result<(), String>> {
        self.inner.cover(case)
    }

    fn unmark(&self, case: CaseId) -> rsh_base::BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.check("unmark")?;
            self.inner.unmark(case).await
        })
    }

    fn preview<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<RetentionCounts, String>> {
        self.inner.preview(s)
    }

    fn last_pass(&self) -> rsh_base::BoxFuture<'_, Result<Option<RetentionPassView>, String>> {
        self.inner.last_pass()
    }
}

/// A world whose guard fails `failing`.
async fn stuck(failing: &'static str) -> (World, Arc<Stuck>) {
    let mut slot = None;
    let w = world_of(|r| {
        let guard = Stuck::new(r.clone(), failing);
        slot = Some(guard.clone());
        (Some(r), guard)
    })
    .await;
    (w, slot.unwrap())
}

#[tokio::test]
async fn a_release_that_fails_leaves_the_case_held() {
    let (w, _guard) = stuck("unmark").await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;
    close(&w, &case).await;
    let ada = w.h.token("ada", &["admin"]);
    let r =
        w.h.post(
            &format!("/api/v1/cases/{case}/legal-hold"),
            &ada,
            json!({"reason": "police complaint"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let r = release(&w, &case).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    let r = w.h.get(&format!("/api/v1/cases/{case}"), &ada).await;
    assert!(r.json.get("legal_hold").is_some(), "{}", r.text());
    let lease = w.lease();
    w.counted(&lease).await;
    w.env.advance(Duration::from_secs(396 * 86_400));
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 1);
}

/// Passes everything on, and notes what was asked beside what was stored then.
struct Watched {
    inner: Arc<StoreRetention>,
    stored: std::sync::OnceLock<Arc<dyn Repository<RetentionRecord>>>,
    asked: std::sync::Mutex<Vec<(RetentionSettings, RetentionSettings)>>,
    woken: std::sync::atomic::AtomicUsize,
}

impl Watched {
    fn woken(&self) -> usize {
        self.woken.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl RetentionApplier for Watched {
    fn apply<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<Shield, String>> {
        Box::pin(async move {
            if let Some(repo) = self.stored.get() {
                let stored = repo.get(CURRENT).await.unwrap();
                let stored = stored.map_or_else(RetentionSettings::default, |v| v.value.settings);
                self.asked.lock().unwrap().push((s.clone(), stored));
            }
            self.inner.apply(s).await
        })
    }

    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<Vec<String>, String>> {
        self.inner.drift(s)
    }

    fn changed(&self) {
        self.woken.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.changed();
    }
}

async fn watched() -> (World, Arc<Watched>) {
    let mut slot = None;
    let w = world_with(|r| {
        let port = Arc::new(Watched {
            inner: r,
            stored: std::sync::OnceLock::new(),
            asked: std::sync::Mutex::new(Vec::new()),
            woken: std::sync::atomic::AtomicUsize::new(0),
        });
        slot = Some(port.clone());
        port
    })
    .await;
    let port = slot.unwrap();
    let repo = w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap();
    assert!(port.stored.set(repo).is_ok());
    (w, port)
}

/// The defaults with events and credentials kept `days`.
fn kept(days: u32) -> RetentionPolicy {
    let p = RetentionPolicy::default();
    RetentionPolicy {
        events_hot_days: p.events_hot_days.min(days),
        events_total_days: days,
        credentials_days: p.credentials_days.min(days),
        ..p
    }
}

#[tokio::test]
async fn a_shorter_period_reaches_the_stores_only_once_it_is_stored() {
    let (w, port) = watched().await;
    let ada = w.h.token("ada", &["admin"]);
    let bob = w.h.token("bob", &["admin"]);
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    let r = put(&w, &ada, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let mut s = w.h.get(RET, &ada).await.json["settings"].clone();
    for field in ["events_hot_days", "events_total_days", "credentials_days"] {
        s[field] = json!(30);
    }
    let r =
        w.h.post(
            "/api/v1/admin/changes",
            &ada,
            json!({"change": {"kind": "retention", "settings": s}, "reason": "shorter"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let change = format!("/api/v1/admin/changes/{}", r.json["id"].as_str().unwrap());
    let r =
        w.h.call_with(
            Method::POST,
            &format!("{change}/approve"),
            Some(&bob),
            Some(json!({})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let woken = port.woken();
    let r =
        w.h.post(&format!("{change}/execute"), &ada, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let asked = port.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "{asked:?}");
    for (asked, stored) in &asked {
        assert!(
            asked.events_total_days >= stored.events_total_days
                && asked.credentials_days >= stored.credentials_days,
            "asked {asked:?} while {stored:?} was stored"
        );
    }
    // The shorter periods wait for the pass the change asked for.
    assert_eq!(port.woken(), woken + 1);
    // (The hot period only moves rows: it is the new one.)
    let longest = RetentionPolicy {
        events_hot_days: 30,
        ..kept(500)
    };
    assert!(holds_rules(&w, &longest).await);
    w.pass(&lease).await.unwrap();
    assert!(holds_rules(&w, &kept(30)).await);
}

#[tokio::test]
async fn a_pass_goes_by_the_settings_stored_while_it_waited_its_turn() {
    let w = world().await;
    w.event(40, "forty-days").await;
    let lease = w.lease();
    w.counted(&lease).await;
    let repo = w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap();
    let record = |policy: &RetentionPolicy| RetentionRecord {
        settings: rsh_api::backend::retention::settings_of(policy),
        updated_at: w.ago(0),
        updated_by: "bob".to_owned(),
        approval: None,
    };
    repo.insert(CURRENT, record(&kept(30))).await.unwrap();

    // The pass starts while a change is being made, and waits for it.
    let shield = w.retention.shield().await.unwrap();
    let pass = tokio::spawn({
        let (retention, repo) = (w.retention.clone(), repo.clone());
        async move { retention.pass(repo.as_ref(), &lease).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let longer = record(&RetentionPolicy::default());
    repo.update(CURRENT, 1, longer).await.unwrap();
    drop(shield);

    let record = pass.await.unwrap().unwrap().unwrap();
    assert_eq!(record.events_deleted, 0, "{record:?}");
    assert_eq!(w.events().await, 1);
    assert!(holds_rules(&w, &RetentionPolicy::default()).await);
}

#[tokio::test]
async fn closing_a_case_dates_its_evidence_and_releases_nothing() {
    let (w, port) = watched().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    let woken = port.woken();

    close(&w, &case).await;
    // Nothing asked the passes to look now.
    assert_eq!(port.woken(), woken);
    let ana = w.h.token("ana", &["analyst"]);
    let path = format!("/api/v1/cases/{case}");
    let r = w.h.get(&path, &ana).await;
    let at = |name: &str| -> Timestamp { serde_json::from_value(r.json[name].clone()).unwrap() };
    assert_eq!(
        at("retain_until"),
        at("closed_at")
            .checked_add(Duration::from_secs(395 * 86_400))
            .unwrap(),
        "{}",
        r.text()
    );
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 1);

    let r =
        w.h.call_with(
            Method::PATCH,
            &path,
            Some(&ana),
            Some(json!({"status": "investigating"})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json.get("retain_until").is_none(), "{}", r.text());
}

/// Leaves a delete rule on the events store, as a pass with nothing to keep does.
async fn arm(w: &World) {
    let policy = RetentionPolicy::default();
    w.backend
        .events()
        .apply_retention(&policy, true)
        .await
        .unwrap();
    assert!(holds_rules(w, &policy).await);
}

/// What makes data evidence, one call each, as `(name, method, path, body, etag of)`.
async fn take_evidence(w: &World, session: SessionId) -> Vec<(&'static str, common::Resp)> {
    let ada = w.h.token("ada", &["admin"]);
    let ana = w.h.token("ana", &["analyst"]);
    let alert = w.alert(session).await;
    let other = case_with(w, &[]).await;
    let closed = case_with(w, &[]).await;
    close(w, &closed).await;
    let mut out = Vec::new();

    arm(w).await;
    let r =
        w.h.post(
            &format!("/api/v1/sessions/{session}/actions/open_case"),
            &ana,
            json!({"title": "from a session"}),
        )
        .await;
    out.push(("openCase", r));
    out.push(("after openCase", rules(w).await));

    arm(w).await;
    let r =
        w.h.post(
            &format!("/api/v1/cases/{other}/items"),
            &ana,
            json!({"kind": "session", "ref_id": session}),
        )
        .await;
    out.push(("addCaseItem", r));
    out.push(("after addCaseItem", rules(w).await));

    arm(w).await;
    let path = format!("/api/v1/alerts/{alert}");
    let etag = w.h.get(&path, &ana).await.etag();
    let r =
        w.h.call_with(
            Method::POST,
            &format!("{path}/case"),
            Some(&ana),
            Some(json!({"case_id": other})),
            &[("if-match", &etag)],
        )
        .await;
    out.push(("linkAlertToCase", r));
    out.push(("after linkAlertToCase", rules(w).await));

    arm(w).await;
    let r =
        w.h.post(
            &format!("/api/v1/cases/{other}/legal-hold"),
            &ada,
            json!({"reason": "complaint"}),
        )
        .await;
    out.push(("holdCase", r));
    out.push(("after holdCase", rules(w).await));

    arm(w).await;
    let path = format!("/api/v1/cases/{closed}");
    let etag = w.h.get(&path, &ana).await.etag();
    let r =
        w.h.call_with(
            Method::PATCH,
            &path,
            Some(&ana),
            Some(json!({"status": "investigating"})),
            &[("if-match", &etag)],
        )
        .await;
    out.push(("reopen", r));
    out.push(("after reopen", rules(w).await));
    out
}

/// Whether a delete rule is left, as a status: 200 none, 418 one is.
async fn rules(w: &World) -> common::Resp {
    let gone = holds_no_delete_rule(w).await;
    common::Resp {
        status: if gone {
            StatusCode::OK
        } else {
            StatusCode::IM_A_TEAPOT
        },
        headers: http::HeaderMap::new(),
        json: Value::Null,
        bytes: Vec::new(),
    }
}

#[tokio::test]
async fn no_delete_rule_outlives_the_call_that_takes_evidence() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(0, "recent", session).await;
    let lease = w.lease();
    w.counted(&lease).await;
    for (what, r) in take_evidence(&w, session).await {
        assert!(r.status.is_success(), "{what}: {} {}", r.status, r.text());
    }
}

#[tokio::test]
async fn evidence_is_not_taken_when_the_stores_cannot_be_told_to_keep_it() {
    let (w, _guard) = stuck("shield").await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(0, "recent", session).await;
    let lease = w.lease();
    w.counted(&lease).await;
    let ana = w.h.token("ana", &["analyst"]);
    let before = w.h.get("/api/v1/cases", &ana).await.json["items"]
        .as_array()
        .unwrap()
        .len();
    for (what, r) in take_evidence(&w, session).await {
        if what.starts_with("after") {
            // Nothing was changed, the rule included.
            assert_eq!(r.status, StatusCode::IM_A_TEAPOT, "{what}");
        } else {
            assert_eq!(
                r.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{what}: {}",
                r.text()
            );
        }
    }
    let cases = w.h.get("/api/v1/cases", &ana).await;
    let cases = cases.json["items"].as_array().unwrap().clone();
    // The two the test itself made, and none from the session.
    assert_eq!(cases.len(), before + 2, "{cases:?}");
    for case in cases {
        let path = format!("/api/v1/cases/{}", case["id"].as_str().unwrap());
        let r = w.h.get(&path, &ana).await;
        assert!(r.json.get("legal_hold").is_none(), "{}", r.text());
        assert_eq!(r.json["items"].as_array().map_or(0, Vec::len), 0);
    }
    let r = w.h.get("/api/v1/alerts", &ana).await;
    assert!(r.json["items"][0].get("case_id").is_none(), "{}", r.text());
}

#[tokio::test]
async fn holds_are_recorded_and_enforced_when_retention_is_not_applied() {
    let w = world_of(|r| (None, r)).await;
    let admin = w.h.token("ada", &["admin"]);
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;

    // A server started without `apply` takes off what an earlier one left.
    arm(&w).await;
    w.retention.prepare(false).await.unwrap();
    assert!(holds_no_delete_rule(&w).await);

    let r = put(&w, &admin, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.code(), "not_configured", "{}", r.text());
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    assert!(r.json.get("last_pass").is_none(), "{}", r.text());

    let r =
        w.h.post(
            &format!("/api/v1/cases/{case}/legal-hold"),
            &admin,
            json!({"reason": "police complaint"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["legal_hold"]["reason"], "police complaint");
    let r = release(&w, &case).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(w.events().await, 1);
}

#[tokio::test]
async fn what_shorter_periods_would_delete_is_counted_before_they_are_stored() {
    let w = world().await;
    let admin = w.h.token("ada", &["admin"]);
    w.event(40, "forty-days").await;
    w.event(398, "old").await;
    let contract = w.h.contract();
    let preview = format!("{RET}/preview");
    let r = w.h.get(&preview, &admin).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    contract.check("previewRetention", &r);
    assert_eq!(r.json["would_delete"]["events"], 1, "{}", r.text());
    let r =
        w.h.get(&format!("{preview}?events_total_days=30"), &admin)
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    contract.check("previewRetention", &r);
    assert_eq!(r.json["would_delete"]["events"], 2, "{}", r.text());
    assert_eq!(r.json["settings"]["events_total_days"], 30);
    assert_eq!(r.json["settings"]["events_hot_days"], 30);
    // Counted only.
    assert_eq!(w.events().await, 2);
    assert_eq!(w.h.get(RET, &admin).await.json["revision"], 0);
    let r =
        w.h.get(&format!("{preview}?events_total_days=0"), &admin)
            .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let viewer = w.h.token("vic", &["viewer"]);
    let r = w.h.get(&preview, &viewer).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
}

/// The deletion rule on a real ClickHouse, whose TTL merges delete by themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clickhouse_takes_no_rule_before_the_answer_and_no_shorter_one_before_the_record() {
    let _one = stack_lock().lock().await;
    let now = rsh_base::unix_seconds(&SystemEnv::new());
    let env = Arc::new(TestEnv::new(now, 33));
    let Some((ch, store)) = clickhouse(env.clone()).await else {
        return;
    };
    // The state store and the buckets in memory, the events on the server.
    let bucket = || Arc::new(MemoryObjects::new(env.clone()));
    let buckets = Buckets {
        captures: bucket(),
        artifacts: bucket(),
        samples: bucket(),
        profiles: bucket(),
    };
    let backend = Arc::new(StoreBackend::new(
        Arc::new(MemoryStateStore::new(env.clone())),
        store,
        QueryLimits::default(),
        buckets,
        env.clone(),
        BackendLimits::default(),
    ));
    let mut slot = None;
    let w = world_on(env, backend, |r| {
        let applier = Arc::new(Overtaken {
            inner: r.clone(),
            rival: std::sync::Mutex::new(None),
        });
        slot = Some(applier.clone());
        (Some(applier), r)
    })
    .await;
    let port = slot.unwrap();
    let ada = w.h.token("ada", &["admin"]);
    let bob = w.h.token("bob", &["admin"]);
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    assert!(holds_rules(&w, &RetentionPolicy::default()).await);
    w.event(200, "older").await;
    w.event(1, "recent").await;

    // N5: the hold is answered only once no rule of the table deletes.
    let case = case_with(&w, &[]).await;
    let r =
        w.h.post(
            &format!("/api/v1/cases/{case}/legal-hold"),
            &ada,
            json!({"reason": "police complaint"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(holds_no_delete_rule(&w).await);

    // N3: a shorter period whose change is not stored deletes nothing.
    let r = put(&w, &ada, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    w.pass(&lease).await.unwrap();
    let theirs = RetentionSettings {
        events_total_days: 500,
        ..RetentionSettings::default()
    };
    let rival = (
        w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap(),
        RetentionRecord {
            settings: theirs,
            updated_at: w.ago(0),
            updated_by: "eve".to_owned(),
            approval: None,
        },
    );
    let shorten = async |reason: &str| {
        let mut s = w.h.get(RET, &ada).await.json["settings"].clone();
        for field in ["events_hot_days", "credentials_days"] {
            s[field] = json!(30);
        }
        s["events_total_days"] = json!(100);
        let r =
            w.h.post(
                "/api/v1/admin/changes",
                &ada,
                json!({"change": {"kind": "retention", "settings": s}, "reason": reason}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        let change = format!("/api/v1/admin/changes/{}", r.json["id"].as_str().unwrap());
        let r =
            w.h.call_with(
                Method::POST,
                &format!("{change}/approve"),
                Some(&bob),
                Some(json!({})),
                &[("if-match", &r.etag())],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        w.h.post(&format!("{change}/execute"), &ada, json!({}))
            .await
    };
    *port.rival.lock().unwrap() = Some(rival);
    let r = shorten("overtaken").await;
    assert_eq!(r.code(), "approval_stale", "{}", r.text());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(w.events().await, 2);

    // Stored: the rows are still there until the pass it wakes, then only the recent one.
    let r = shorten("stored").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(w.events().await, 2);
    w.pass(&lease).await.unwrap();
    let gone = wait_until(Duration::from_secs(30), || async { w.events().await == 1 }).await;
    assert!(gone, "{} events left", w.events().await);
    drop(w);
    drop(ch);
}

impl World {
    /// The capture of `session`, tagged for expiry, known to the state store.
    async fn capture(&self, session: SessionId) -> Sha256Digest {
        let captures = self.backend.buckets().captures.clone();
        let stored = captures.put(Bytes::from_static(b"pcap")).await.unwrap();
        captures.set_expirable(&stored.sha256, true).await.unwrap();
        let record = ObjectRecord {
            id: Id::generate(self.env.as_ref()),
            kind: ObjectKind::Capture,
            sha256: stored.sha256.to_hex(),
            size: i64::try_from(stored.size).unwrap(),
            session_id: Some(session.to_string()),
            severity: None,
            flagged: false,
            legal_hold: false,
            source_ip: None,
        };
        let state = self.backend.shared().state().clone();
        state.create("test", &record).await.unwrap();
        stored.sha256
    }

    /// Whether the object is tagged for expiry, and whether it is held.
    async fn marks(&self, sha: &Sha256Digest) -> (bool, bool) {
        let captures = self.backend.buckets().captures.clone();
        (
            captures.expirable(sha).await.unwrap(),
            captures.legal_hold(sha).await.unwrap(),
        )
    }

    /// Holds `case` as `ada`.
    async fn hold(&self, case: &str) {
        let ada = self.h.token("ada", &["admin"]);
        let path = format!("/api/v1/cases/{case}/legal-hold");
        let r = self
            .h
            .post(&path, &ada, json!({"reason": "police complaint"}))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    }

    /// Attaches `session` to `case`.
    async fn attach(&self, case: &str, session: SessionId) {
        let ana = self.h.token("ana", &["analyst"]);
        let path = format!("/api/v1/cases/{case}/items");
        let item = json!({"kind": "session", "ref_id": session});
        let r = self.h.post(&path, &ana, item).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }
}

#[tokio::test]
async fn the_files_of_an_item_are_protected_before_the_item_is_answered() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(0, "recent", session).await;
    let sha = w.capture(session).await;
    let case = case_with(&w, &[]).await;
    w.attach(&case, session).await;
    assert_eq!(w.marks(&sha).await, (false, false));
    // Held: a new item's files are held with it, with no pass in between.
    let other: SessionId = Id::generate(w.env.as_ref());
    w.session_event(0, "more", other).await;
    let held = case_with(&w, &[]).await;
    w.hold(&held).await;
    let captures = w.backend.buckets().captures.clone();
    captures.set_expirable(&sha, true).await.unwrap();
    w.attach(&held, session).await;
    assert_eq!(w.marks(&sha).await, (false, true));
}

/// Releases the stored objects, then edits the case, so that the release cannot be stored.
struct Raced {
    inner: Arc<StoreRetention>,
    cases: std::sync::OnceLock<Arc<dyn Repository<ApiCase>>>,
}

impl RetentionGuard for Raced {
    fn baseline(&self) -> RetentionSettings {
        RetentionGuard::baseline(self.inner.as_ref())
    }

    fn shield(&self) -> rsh_base::BoxFuture<'_, Result<Shield, String>> {
        self.inner.shield()
    }

    fn cover(&self, case: CaseId) -> rsh_base::BoxFuture<'_, Result<(), String>> {
        self.inner.cover(case)
    }

    fn unmark(&self, case: CaseId) -> rsh_base::BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.unmark(case).await?;
            let repo = self.cases.get().unwrap();
            let key = case.to_string();
            let found = repo.get(&key).await.unwrap().unwrap();
            let mut edited = found.value;
            edited.tags.insert("meanwhile".into());
            repo.update(&key, found.revision, edited).await.unwrap();
            Ok(())
        })
    }

    fn preview<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<RetentionCounts, String>> {
        self.inner.preview(s)
    }

    fn last_pass(&self) -> rsh_base::BoxFuture<'_, Result<Option<RetentionPassView>, String>> {
        self.inner.last_pass()
    }
}

#[tokio::test]
async fn a_release_that_is_not_recorded_puts_the_object_holds_back() {
    let mut slot = None;
    let w = world_of(|r| {
        let guard = Arc::new(Raced {
            inner: r.clone(),
            cases: std::sync::OnceLock::new(),
        });
        slot = Some(guard.clone());
        (Some(r), guard)
    })
    .await;
    let guard = slot.unwrap();
    let cases = w.h.app.port::<dyn Repository<ApiCase>>().unwrap();
    assert!(guard.cases.set(cases).is_ok());
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(0, "recent", session).await;
    let sha = w.capture(session).await;
    let case = case_with(&w, &[]).await;
    w.attach(&case, session).await;
    w.hold(&case).await;
    assert_eq!(w.marks(&sha).await, (false, true));

    let r = release(&w, &case).await;
    assert!(!r.status.is_success(), "{}", r.text());
    let ana = w.h.token("ana", &["analyst"]);
    let r = w.h.get(&format!("/api/v1/cases/{case}"), &ana).await;
    assert!(r.json.get("legal_hold").is_some(), "{}", r.text());
    assert_eq!(w.marks(&sha).await, (false, true));
}

#[tokio::test]
async fn a_bucket_that_refuses_the_rules_leaves_the_events_table_alone() {
    let env = Arc::new(TestEnv::new(common::START, 9));
    let captures = Arc::new(MemoryObjects::new(env.clone()));
    let bucket = || Arc::new(MemoryObjects::new(env.clone()));
    let buckets = Buckets {
        captures: captures.clone(),
        artifacts: bucket(),
        samples: bucket(),
        profiles: bucket(),
    };
    let limits = QueryLimits::default();
    let events = Arc::new(MemoryEventStore::new(env.clone(), limits, 1000));
    let backend = Arc::new(StoreBackend::new(
        Arc::new(MemoryStateStore::new(env.clone())),
        events,
        limits,
        buckets,
        env.clone(),
        BackendLimits::default(),
    ));
    let w = world_on(env, backend, |r| (Some(r.clone()), r)).await;
    let ada = w.h.token("ada", &["admin"]);
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    assert!(holds_rules(&w, &RetentionPolicy::default()).await);

    captures.refuse_retention(true);
    let r = put(&w, &ada, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert!(holds_rules(&w, &RetentionPolicy::default()).await);
    captures.refuse_retention(false);
    let r = put(&w, &ada, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn a_file_named_by_an_event_is_attached_as_its_digest() {
    let w = world().await;
    let id = ArtifactId::generate(w.env.as_ref());
    let sha = "ab".repeat(32);
    let mut e = Event::new(w.ago(0), Dataset::File);
    e.event.id = Some("upload".to_owned());
    e.file = Some(File {
        hash: Some(Hashes {
            sha256: Some(sha.clone()),
            ..Hashes::default()
        }),
        ..File::default()
    });
    e.rshoney.artifact = Some(ArtifactDetail {
        id: Some(id.to_string()),
        ..ArtifactDetail::default()
    });
    let (batch, rejected) = EventBatch::from_events(&[e], 1 << 20);
    assert!(rejected.is_empty());
    w.backend.events().insert(&batch).await.unwrap();

    let case = case_with(&w, &[]).await;
    let ana = w.h.token("ana", &["analyst"]);
    let path = format!("/api/v1/cases/{case}/items");
    let item = |r: String| json!({"kind": "artifact", "ref_id": r});
    let r = w.h.post(&path, &ana, item(id.to_string())).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let got = w.h.get(&format!("/api/v1/cases/{case}"), &ana).await;
    assert_eq!(got.json["items"][0]["ref_id"], sha, "{}", got.text());

    // One no event names, and something that is no name at all: told what to paste.
    let other = ArtifactId::generate(w.env.as_ref()).to_string();
    for bad in [other, "loader.bin".to_owned()] {
        let r = w.h.post(&path, &ana, item(bad)).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
        assert!(r.text().contains("SHA-256"), "{}", r.text());
    }
}

#[tokio::test]
async fn a_trip_attached_before_trips_had_evidence_rows_is_evidence_at_the_next_pass() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "tripped", session).await;
    let trip = w.trip(session).await;
    let case = case_with(&w, &[]).await;
    // As an earlier server stored it: the item in the case document, no row the jobs read.
    let shared = w.backend.shared().clone();
    let plain = DocRepository::<ApiCase>::new(shared, "case", 100);
    let found = plain.get(&case).await.unwrap().unwrap();
    let mut doc = found.value;
    doc.items.push(ApiItem {
        id: CaseItemId::generate(w.env.as_ref()),
        kind: ApiItemKind::TokenTrip,
        ref_id: Some(trip),
        note_id: None,
        text: None,
        added_by: "user:ana".to_owned(),
        added_at: w.ago(1),
    });
    plain.update(&case, found.revision, doc).await.unwrap();

    let lease = w.lease();
    w.counted(&lease).await;
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(w.events().await, 1, "{record:?}");
}
