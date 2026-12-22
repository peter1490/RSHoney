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
use rsh_api::modules::admin::settings::{RetentionApplier, RetentionRecord, RetentionSettings};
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
    let env = Arc::new(TestEnv::new(common::START, 9));
    let backend = Arc::new(StoreBackend::memory(env.clone()));
    let retention = backend.retention(RetentionPolicy::default(), Duration::from_secs(3600), 0);
    let port = retention.clone();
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
