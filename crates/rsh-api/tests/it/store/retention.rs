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
use rsh_api::store::Repository;
use rsh_base::{Env, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::ids::Id;
use rsh_core::{Severity, Timestamp};
use rsh_store::RetentionPolicy;
use rsh_store::events::{
    AggregateQuery, AggregateResult, Aggregation, EventBatch, Filter, TimeRange,
};
use rsh_store::state::StateStoreExt;
use rsh_store::state::model::{Case, CaseItem, CaseItemKind, CaseStatus};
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

    fn stored(&self) {
        self.0.stored();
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
