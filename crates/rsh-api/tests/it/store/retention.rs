//! Retention applied to the stores: `getRetention` says `enforced` only when the rules read
//! back and a pass has run with the settings in force, a change asks for a new pass, expired
//! rows go, one process at a time runs the passes, and the evidence of cases on legal hold
//! stays. On `rsh-store`'s doubles; the real ClickHouse TTL and S3 lifecycle read-back are
//! tested in `rsh-store`.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::Harness;
use http::{Method, StatusCode};
use rsh_api::ApiConfig;
use rsh_api::backend::StoreBackend;
use rsh_api::backend::lease::{Lease, LeaseRecord};
use rsh_api::backend::retention::StoreRetention;
use rsh_api::modules::admin::settings::{
    CURRENT, RetentionApplier, RetentionRecord, RetentionSettings,
};
use rsh_api::modules::detection::alerts::Alert;
use rsh_api::store::Repository;
use rsh_base::{Env, TestEnv};
use rsh_core::event::{Dataset, Event, SessionBlock};
use rsh_core::ids::Id;
use rsh_core::{AlertId, CaseId, SessionId, Severity, Timestamp};
use rsh_store::RetentionPolicy;
use rsh_store::events::{
    AggregateQuery, AggregateResult, Aggregation, EventBatch, Filter, TimeRange,
};
use rsh_store::state::StateStoreExt;
use rsh_store::state::model::{
    Case, CaseItem, CaseItemKind, CaseStatus, Honeytoken, TokenState, TokenTrip as TripRow,
};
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
    let env = Arc::new(TestEnv::new(common::START, 9));
    let backend = Arc::new(StoreBackend::memory(env.clone()));
    let retention = backend.retention(RetentionPolicy::default(), Duration::from_secs(3600), 0);
    let port = port(retention.clone());
    let h = Harness::build_on(backend.clone(), ApiConfig::default(), move |b| {
        b.with_port::<dyn RetentionApplier>(port)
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

    async fn events(&self) -> u64 {
        match self
            .backend
            .events()
            .aggregate(&AggregateQuery {
                range: TimeRange::new(self.ago(399), self.ago(0)),
                filter: Filter::All,
                aggregation: Aggregation::Count,
            })
            .await
            .unwrap()
        {
            AggregateResult::Count(n) => n,
            other => panic!("{other:?}"),
        }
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
    let lease = w.lease();
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.events_deleted, 1, "{record:?}");
    assert!(record.problems.is_empty(), "{record:?}");
    assert_eq!(w.events().await, 1);
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], true, "{}", r.text());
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
    ) -> rsh_base::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0.apply(s).await?;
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
        self.0.baseline()
    }

    fn changed(&self) {
        self.0.changed();
    }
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
    // Neither the rules nor the rows took the refused periods.
    assert!(holds_rules(&w, &RetentionPolicy::default()).await);
    let record = w.pass(&w.lease()).await.unwrap();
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
    ) -> rsh_base::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.inner.apply(s).await?;
            let rival = self.rival.lock().unwrap().take();
            if let Some((repo, record)) = rival {
                repo.update(CURRENT, 1, record).await.unwrap();
            }
            Ok(())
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
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(record.events_deleted, 1, "{record:?}");

    close(&w, &case).await;
    let record = w.pass(&lease).await.unwrap();
    assert!(!record.held, "{record:?}");
    assert_eq!(w.events().await, 0, "{record:?}");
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
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(w.events().await, 1, "{record:?}");

    let r = release(&w, &case).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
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

/// Cannot release the stored objects of a case.
struct Stuck(Arc<StoreRetention>);

impl RetentionApplier for Stuck {
    fn apply<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<(), String>> {
        self.0.apply(s)
    }

    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<Vec<String>, String>> {
        self.0.drift(s)
    }

    fn case_hold<'a>(
        &'a self,
        case: CaseId,
        held: bool,
    ) -> rsh_base::BoxFuture<'a, Result<(), String>> {
        if held {
            self.0.case_hold(case, true)
        } else {
            Box::pin(async { Err("object store: unreachable".to_owned()) })
        }
    }
}

#[tokio::test]
async fn a_release_that_fails_leaves_the_case_held() {
    let w = world_with(|r| Arc::new(Stuck(r))).await;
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
    w.pass(&w.lease()).await.unwrap();
    assert_eq!(w.events().await, 1);
}
