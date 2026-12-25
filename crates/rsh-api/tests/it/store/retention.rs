//! Retention applied to the stores: `getRetention` says `enforced` only when the rules read
//! back and a pass has run with the settings in force, a change asks for a new pass, expired
//! rows go, one process at a time runs the passes, and the evidence of cases on legal hold
//! stays. On `rsh-store`'s doubles; the real ClickHouse TTL and S3 lifecycle read-back are
//! tested in `rsh-store`.

use super::common;
use super::docker::{clickhouse, clickhouse_query, stack_lock, wait_until};

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::Harness;
use http::{Method, StatusCode};
use rsh_api::ApiConfig;
use rsh_api::backend::docs::DocRepository;
use rsh_api::backend::lease::{Lease, LeaseRecord};
use rsh_api::backend::objects::Buckets;
use rsh_api::backend::retention::{PassRecord, RetentionLimits, StoreRetention};
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::ids::CaseItemId;
use rsh_api::inventory::StandInPolicy;
use rsh_api::modules::admin::settings::{
    AlertSessionCoverage, CURRENT, NotEnforced, RetentionApplier, RetentionCounts, RetentionGuard,
    RetentionPassView, RetentionRecord, RetentionSettings, Shield, Uncovered,
};
use rsh_api::modules::cases::model::{
    Case as ApiCase, CaseItem as ApiItem, CaseItemKind as ApiItemKind,
};
use rsh_api::modules::detection::alerts::Alert;
use rsh_api::store::Repository;
use rsh_base::{Env, SystemEnv, TestEnv};
use rsh_core::event::{ArtifactDetail, Dataset, Endpoint, Event, File, Hashes, SessionBlock};
use rsh_core::ids::{ArtifactId, Id};
use rsh_core::{AlertId, CaseId, SessionId, Severity, Sha256Digest, Timestamp};
use rsh_store::RetentionPolicy;
use rsh_store::config::QueryLimits;
use rsh_store::events::{DeleteRequest, EventBatch, Filter, MemoryEventStore, TimeRange};
use rsh_store::jobs::{Buckets as JobBuckets, DayDelete, EventClass, Jobs, alert_key_digest};
use rsh_store::objects::{MemoryObjects, ObjectKind};
use rsh_store::state::model::{
    Case, CaseItem, CaseItemKind, CaseStatus, Honeytoken, ObjectRecord, TokenState,
    TokenTrip as TripRow,
};
use rsh_store::state::{AlertDetails, MemoryStateStore, StateStoreExt};
use serde_json::{Value, json};

const RET: &str = "/api/v1/admin/retention";

#[path = "retention_recordings.rs"]
mod recordings;

struct World {
    env: Arc<TestEnv>,
    backend: Arc<StoreBackend>,
    retention: Arc<StoreRetention>,
    h: Harness,
    /// The doubles behind the backend, where it is made of them.
    doubles: Option<Doubles>,
}

#[derive(Clone)]
struct Doubles {
    events: Arc<MemoryEventStore>,
    captures: Arc<MemoryObjects>,
}

fn doubles(env: &Arc<TestEnv>) -> (Arc<StoreBackend>, Doubles) {
    let bucket = || Arc::new(MemoryObjects::new(env.clone()));
    let captures = bucket();
    let buckets = Buckets {
        captures: captures.clone(),
        artifacts: bucket(),
        samples: bucket(),
        profiles: bucket(),
    };
    let limits = QueryLimits::default();
    let events = Arc::new(MemoryEventStore::new(env.clone(), limits, 100_000));
    let backend = Arc::new(StoreBackend::new(
        Arc::new(MemoryStateStore::new(env.clone())),
        events.clone(),
        limits,
        buckets,
        env.clone(),
        BackendLimits::default(),
    ));
    (backend, Doubles { events, captures })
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
    let (backend, doubles) = doubles(&env);
    let mut w = world_on(env, backend, ports).await;
    w.doubles = Some(doubles);
    w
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
        doubles: None,
    }
}

impl World {
    fn doubles(&self) -> &Doubles {
        self.doubles.as_ref().expect("a world on the doubles")
    }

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
        let found = self.retention.drift(&settings).await.unwrap();
        found
            .into_iter()
            .map(|r| r.detail)
            .collect::<Vec<_>>()
            .join("; ")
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

/// The reason codes a view of the retention settings gives.
fn codes(view: &Value) -> Vec<String> {
    view["not_enforced"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["reason"].as_str().map(str::to_owned))
        .collect()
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
    // Nothing has set the rules of any store yet, and no pass has run.
    let found = codes(&r.json);
    assert_eq!(
        found.last().map(String::as_str),
        Some("no_pass"),
        "{}",
        r.text()
    );
    assert!(found.len() > 1, "{}", r.text());
    assert!(
        found[..found.len() - 1].iter().all(|c| c == "store_rules"),
        "{}",
        r.text()
    );
    let details = r.json["not_enforced"].as_array().unwrap();
    assert_eq!(
        details.last().unwrap()["detail"],
        "no expiry pass has run yet"
    );
    for store in ["events:", "captures bucket:", "profiles bucket:"] {
        assert!(
            details
                .iter()
                .any(|d| d["detail"].as_str().unwrap().starts_with(store)),
            "{store} {}",
            r.text()
        );
    }

    w.event(398, "expired").await;
    w.event(10, "kept").await;
    // A rule that deletes, left by an earlier run or set by hand.
    w.doubles().events.set_delete_rule(true);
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
    assert_eq!(codes(&r.json), ["counted_only"], "{}", r.text());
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
    assert!(r.json.get("not_enforced").is_none(), "{}", r.text());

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
    assert_eq!(codes(&r.json), ["settings_not_passed"], "{}", r.text());
    w.pass(&lease).await.unwrap();
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], true, "{}", r.text());

    // A rule changed behind the server's back is told, and the next pass puts it back.
    let other = RetentionPolicy {
        events_total_days: 200,
        ..RetentionPolicy::default()
    };
    w.backend.events().apply_retention(&other).await.unwrap();
    w.doubles().events.set_delete_rule(true);
    let r = w.h.get(RET, &admin).await;
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    let why = w.why(&r.json).await;
    assert!(why.contains("deletes rows by itself"), "{why}");
    assert!(
        codes(&r.json).contains(&"store_rules".to_owned()),
        "{}",
        r.text()
    );
    w.pass(&lease).await.unwrap();
    assert!(holds_no_delete_rule(&w).await);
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
    // No store deletes by itself.
    assert!(holds_no_delete_rule(&w).await);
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
        ("events_total_days", 365),
        ("internal_events_days", 365),
        ("credentials_days", 90),
        ("captures_days", 30),
        ("source_rollup_days", 365),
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
        s["internal_events_days"] = json!(365);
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
    ) -> rsh_base::BoxFuture<'a, Result<Vec<NotEnforced>, String>> {
        self.0.drift(s)
    }

    fn baseline(&self) -> Option<RetentionSettings> {
        RetentionApplier::baseline(self.0.as_ref())
    }

    fn changed(&self) {
        self.0.changed();
    }
}

/// Whether the events store holds no rule that deletes by itself.
async fn holds_no_delete_rule(w: &World) -> bool {
    let drift = w
        .backend
        .events()
        .retention_drift(&RetentionPolicy::default())
        .await
        .unwrap();
    !drift.iter().any(|d| d.contains("deletes rows by itself"))
}

/// Whether the events store holds the rules (the tier moves) of `policy`.
async fn holds_rules(w: &World, policy: &RetentionPolicy) -> bool {
    w.backend
        .events()
        .retention_drift(policy)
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
    assert_eq!(r.json["settings"]["events_total_days"], 365);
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
    ) -> rsh_base::BoxFuture<'a, Result<Vec<NotEnforced>, String>> {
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
async fn reopen(w: &World, case: &str) {
    let ana = w.h.token("ana", &["analyst"]);
    let path = format!("/api/v1/cases/{case}");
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
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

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
    // Still closed and inside its legal period (by the API's clock, which did not move): one
    // person cannot take its evidence away either.
    let r = link(&other).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    assert!(r.text().contains("legal period"), "{}", r.text());
    w.h.contract().check("linkAlertToCase", &r);
    // Open and not held: the move is how a wrong link is corrected, and it is audited.
    reopen(&w, &held).await;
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

    fn cover(&self, case: CaseId) -> rsh_base::BoxFuture<'_, Result<(), Uncovered>> {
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

    fn alert_sessions(
        &self,
        _: AlertId,
    ) -> rsh_base::BoxFuture<'_, Result<Option<AlertSessionCoverage>, String>> {
        Box::pin(async { Ok(None) })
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
    ) -> rsh_base::BoxFuture<'a, Result<Vec<NotEnforced>, String>> {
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
            .checked_add(Duration::from_secs(365 * 86_400))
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

/// Sets a delete rule on the events store, as a hand or an older version would.
async fn arm(w: &World) {
    w.doubles().events.set_delete_rule(true);
    assert!(!holds_no_delete_rule(w).await);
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
    assert_eq!(codes(&r.json), ["not_applied"], "{}", r.text());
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
    let counted = w.pass(&lease).await.unwrap();
    assert!(counted.would_delete.is_some(), "{counted:?}");
    assert_eq!(w.events().await, 2);
    w.env.advance(EVERY);
    w.pass(&lease).await.unwrap();
    let gone = wait_until(Duration::from_secs(30), || async { w.events().await == 1 }).await;
    assert!(gone, "{} events left", w.events().await);
    drop(w);
    drop(ch);
}

/// Findings 1 and 8 on a real ClickHouse: the delete rules of an older version are gone before
/// anything is counted or deleted, and a delete that is still under way when a hold comes is
/// stopped before the hold is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clickhouse_loses_nothing_held_to_an_old_rule_or_a_delete_under_way() {
    let _one = stack_lock().lock().await;
    let now = rsh_base::unix_seconds(&SystemEnv::new());
    let env = Arc::new(TestEnv::new(now, 34));
    let Some((ch, store)) = clickhouse(env.clone()).await else {
        return;
    };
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
    let w = world_on(env, backend, |r| (Some(r.clone()), r)).await;
    w.retention.set_limits(quick());
    let sql = |q: &str| clickhouse_query(&ch, q);

    // What an older version left: rules that delete, merges stopped, rows past them.
    sql("SYSTEM STOP TTL MERGES rsh.events");
    sql("ALTER TABLE rsh.events MODIFY TTL toDateTime(timestamp) + INTERVAL 30 DAY");
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(400, "evidence", session).await;
    w.event(400, "expired").await;
    w.retention.prepare(true).await.unwrap();
    assert!(holds_no_delete_rule(&w).await);
    sql("SYSTEM START TTL MERGES rsh.events");
    sql("OPTIMIZE TABLE rsh.events FINAL");
    assert_eq!(w.events().await, 2, "a rule acted after start-up");
    let lease = w.lease();
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.would_delete.unwrap().events, 2, "{record:?}");
    w.env.advance(EVERY);

    // The delete of the pass waits in the server while the hold comes.
    sql("SYSTEM STOP MERGES rsh.events");
    let pass = w.spawn_pass();
    w.until_pending().await;
    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;
    w.hold(&case).await;
    sql("SYSTEM START MERGES rsh.events");
    let record = pass.await.unwrap().unwrap();
    assert!(record.problems.is_empty(), "{record:?}");
    let gone = wait_until(Duration::from_secs(30), || async { w.events().await == 1 }).await;
    assert!(gone, "{} events left", w.events().await);
    assert_eq!(record.events_deleted, 1, "{record:?}");

    // The references are emptied, or lose a row, while a delete waits: it takes nothing, and
    // the pass says so.
    for damage in [
        "TRUNCATE TABLE rsh.events_refs",
        "ALTER TABLE rsh.events_refs DELETE WHERE kind = 'session' SETTINGS mutations_sync = 2",
    ] {
        w.event(400, "expired later").await;
        let before = w.events().await;
        w.env.advance(Duration::from_secs(901));
        sql("SYSTEM STOP MERGES rsh.events");
        let pass = w.spawn_pass();
        w.until_pending().await;
        sql(damage);
        sql("SYSTEM START MERGES rsh.events");
        let record = pass.await.unwrap().unwrap();
        let said = record.problems.iter().any(|p| p.contains("not whole"));
        assert!(said, "{damage}: {record:?}");
        assert_eq!(w.events().await, before, "{damage}");
    }

    // The events store stops answering: a hold is refused and nothing is recorded.
    w.retention.set_limits(RetentionLimits {
        protect_within: Duration::from_secs(2),
        ..quick()
    });
    let other = case_with(&w, &[]).await;
    let docker = |verb: &str| {
        let done = std::process::Command::new("docker")
            .args([verb, &ch.name])
            .status();
        assert!(done.unwrap().success(), "docker {verb}");
    };
    docker("pause");
    let refused = w.hold_status(&other).await;
    docker("unpause");
    assert_eq!(
        refused.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        refused.text()
    );
    let ana = w.h.token("ana", &["analyst"]);
    let seen = w.h.get(&format!("/api/v1/cases/{other}"), &ana).await;
    assert!(seen.json.get("legal_hold").is_none(), "{}", seen.text());
    w.hold(&other).await;
    drop(w);
    drop(ch);
}

/// A delete killed while it rewrites parts goes on for a moment, and can commit after it has
/// left the list of mutations. Nothing of it may commit after the protection is answered, and
/// the pass counts what really went.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clickhouse_commits_nothing_after_a_protection_has_killed_a_running_delete() {
    // Many short rounds: what a killed delete commits late shows in some of them only.
    const ROUNDS: u32 = 8;
    const PARTS: u64 = 4;
    const ROWS: u64 = 15_000;
    // Long enough that writing a part again outlasts a protection.
    const TEXT: u64 = 1500;
    let _one = stack_lock().lock().await;
    let now = rsh_base::unix_seconds(&SystemEnv::new());
    let env = Arc::new(TestEnv::new(now, 35));
    let Some((ch, store)) = clickhouse(env.clone()).await else {
        return;
    };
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
    let w = world_on(env, backend, |r| (Some(r.clone()), r)).await;
    w.retention.set_limits(quick());
    let sql = |q: &str| clickhouse_query(&ch, q);
    let events = w.backend.events().clone();
    w.counted(&w.lease()).await;
    // No merge: every insert stays a part of its own, and every part is rewritten.
    sql("ALTER TABLE rsh.events MODIFY SETTING max_bytes_to_merge_at_max_space_in_pool = 1");

    let mut wrong = Vec::new();
    let mut proved = 0;
    for round in 0..ROUNDS {
        sql("TRUNCATE TABLE rsh.events");
        // Half of every part is the case's already, so that each part is written again; the
        // other half is added to it while that happens.
        let kept: SessionId = Id::generate(w.env.as_ref());
        let session: SessionId = Id::generate(w.env.as_ref());
        let at = w.ago(400).unix_seconds();
        let inserts: Vec<String> = (0..PARTS)
            .map(|part| {
                format!(
                    "INSERT INTO rsh.events (timestamp, store_event_key, event_id, \
                     event_dataset, rshoney_session_id, store_text) \
                     SELECT toDateTime64({at}, 9), concat('k{round}-{part}-', toString(number)), \
                     concat('e{round}-{part}-', toString(number)), 'rshoney.http', \
                     if(number % 2 = 0, '{kept}', '{session}'), randomPrintableASCII({TEXT}) \
                     FROM numbers({ROWS})"
                )
            })
            .collect();
        sql(&inserts.join("; "));
        let case = case_with(&w, &[("alert", &w.alert(kept).await)]).await;
        let alert = w.alert(session).await;
        // The pass lease of the round before has run out.
        w.env.advance(Duration::from_secs(901));
        let pass = w.spawn_pass();
        w.until_pending().await;
        w.attach_alert(&case, &alert).await;
        let of_session = DeleteRequest {
            range: TimeRange::new(w.ago(401), w.ago(399)),
            filter: Filter::eq("rshoney_session_id", session.to_string()),
        };
        let answered = events.count_matching(&of_session).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let later = events.count_matching(&of_session).await.unwrap();
        proved += u32::from(answered > 0);
        if later != answered {
            wrong.push(format!(
                "round {round}: {} rows of the case went after the answer",
                answered - later
            ));
        }
        let record = pass.await.unwrap().unwrap();
        let left: u64 = sql("SELECT count() FROM rsh.events").parse().unwrap();
        let gone = PARTS * ROWS - left;
        if record.events_deleted != gone {
            wrong.push(format!(
                "round {round}: the pass records {} of the {gone} events that went",
                record.events_deleted
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(
        proved > 0,
        "every delete was over before the protection: nothing was tried"
    );
    drop(w);
    drop(ch);
}

impl World {
    /// The capture of `session`, known to the state store.
    async fn capture(&self, session: SessionId) -> Sha256Digest {
        let captures = self.backend.buckets().captures.clone();
        let stored = captures.put(Bytes::from_static(b"pcap")).await.unwrap();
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

    /// Whether the object is held.
    async fn held(&self, sha: &Sha256Digest) -> bool {
        let captures = self.backend.buckets().captures.clone();
        captures.legal_hold(sha).await.unwrap()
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

    /// Attaches `alert` to `case`.
    async fn attach_alert(&self, case: &str, alert: &str) {
        let ana = self.h.token("ana", &["analyst"]);
        let path = format!("/api/v1/cases/{case}/items");
        let item = json!({"kind": "alert", "ref_id": alert});
        let r = self.h.post(&path, &ana, item).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }

    async fn attach_status(&self, case: &str, alert: &str) -> common::Resp {
        let ana = self.h.token("ana", &["analyst"]);
        let path = format!("/api/v1/cases/{case}/items");
        let item = json!({"kind": "alert", "ref_id": alert});
        self.h.post(&path, &ana, item).await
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
    assert!(!w.held(&sha).await);
    // Held: a new item's files are held with it, with no pass in between.
    let other: SessionId = Id::generate(w.env.as_ref());
    w.session_event(0, "more", other).await;
    let held = case_with(&w, &[]).await;
    w.hold(&held).await;
    w.attach(&held, session).await;
    assert!(w.held(&sha).await);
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

    fn cover(&self, case: CaseId) -> rsh_base::BoxFuture<'_, Result<(), Uncovered>> {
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

    fn alert_sessions(
        &self,
        _: AlertId,
    ) -> rsh_base::BoxFuture<'_, Result<Option<AlertSessionCoverage>, String>> {
        Box::pin(async { Ok(None) })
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
    assert!(w.held(&sha).await);

    let r = release(&w, &case).await;
    assert!(!r.status.is_success(), "{}", r.text());
    let ana = w.h.token("ana", &["analyst"]);
    let r = w.h.get(&format!("/api/v1/cases/{case}"), &ana).await;
    assert!(r.json.get("legal_hold").is_some(), "{}", r.text());
    assert!(w.held(&sha).await);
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
        sessions_total: None,
    });
    plain.update(&case, found.revision, doc).await.unwrap();

    let lease = w.lease();
    w.counted(&lease).await;
    let record = w.pass(&lease).await.unwrap();
    assert!(record.held, "{record:?}");
    assert_eq!(w.events().await, 1, "{record:?}");
}

// Deletes in small steps, protections that wait for the step under way.

const MS: Duration = Duration::from_millis(1);

/// Short times, so that a test need not wait for the real ones.
fn quick() -> RetentionLimits {
    RetentionLimits {
        settle: 20 * MS,
        yield_after: 100 * MS,
        ..RetentionLimits::default()
    }
}

impl World {
    /// The jobs a pass uses, to act as a process that stopped part way.
    fn jobs<'a>(&'a self, policy: &'a RetentionPolicy) -> Jobs<'a> {
        Jobs {
            events: self.backend.events().as_ref(),
            state: self.backend.shared().state().as_ref(),
            objects: JobBuckets::new(),
            policy,
            actor: "test",
        }
    }

    /// Another replica over the same stores.
    async fn replica(&self) -> World {
        let mut other = world_on(self.env.clone(), self.backend.clone(), |r| {
            (Some(r.clone()), r)
        })
        .await;
        other.doubles.clone_from(&self.doubles);
        other
    }

    /// While `on`, a delete that is sent stays unfinished.
    fn stall(&self, on: bool) {
        self.doubles().events.stall_deletes(on);
    }

    /// The events each audited pass says it deleted, the passes that deleted none left out.
    async fn audited_events(&self) -> Vec<u64> {
        let state = self.backend.shared().state().clone();
        state
            .audit_records(0, 1000)
            .await
            .unwrap()
            .iter()
            .filter(|a| a.action == "retention.downsample")
            .filter_map(|a| {
                let details: Value = serde_json::from_str(&a.details).unwrap();
                details["events_expired"].as_u64()
            })
            .filter(|n| *n > 0)
            .collect()
    }

    async fn last_pass(&self) -> PassRecord {
        let passes = self.h.app.port::<dyn Repository<PassRecord>>().unwrap();
        passes.get("last").await.unwrap().unwrap().value
    }

    fn lose_references(&self) {
        self.doubles().events.lose_references();
    }

    async fn pending(&self) -> u64 {
        self.backend.events().pending_deletes().await.unwrap()
    }

    async fn until_pending(&self) {
        let sent = wait_until(Duration::from_secs(20), || async {
            self.pending().await > 0
        })
        .await;
        assert!(sent, "no delete was sent");
    }

    /// The day's delete of the events past every period, read from the cases now and not sent.
    async fn planned(&self, policy: &RetentionPolicy) -> DayDelete {
        let jobs = self.jobs(policy);
        let days = jobs.expired_days(EventClass::Everything).await.unwrap();
        jobs.plan_expired_day(EventClass::Everything, days[0])
            .await
            .unwrap()
            .unwrap()
    }

    /// Runs a pass in a task.
    fn spawn_pass(&self) -> tokio::task::JoinHandle<Option<PassRecord>> {
        let lease = self.lease();
        let settings = self
            .h
            .app
            .port::<dyn Repository<RetentionRecord>>()
            .unwrap();
        let retention = self.retention.clone();
        tokio::spawn(async move { retention.pass(settings.as_ref(), &lease).await.unwrap() })
    }

    async fn hold_status(&self, case: &str) -> common::Resp {
        let ada = self.h.token("ada", &["admin"]);
        let path = format!("/api/v1/cases/{case}/legal-hold");
        self.h
            .post(&path, &ada, json!({"reason": "police complaint"}))
            .await
    }
}

/// Finding 1: a delete left under way is stopped before the protection is answered, and one that
/// arrives afterwards, read from the cases before, spares what was protected.
#[tokio::test]
async fn a_delete_left_under_way_or_sent_late_takes_no_held_event() {
    let w = world().await;
    w.retention.set_limits(quick());
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    w.event(398, "expired").await;
    let policy = RetentionPolicy::default();
    let planned = w.planned(&policy).await;
    assert_eq!(planned.taken, 2);
    // Sent by a process that then died, or a client that gave up: it waits.
    w.stall(true);
    w.jobs(&policy).send_day_delete(&planned).await.unwrap();
    assert_eq!(w.pending().await, 1);

    let alert = w.alert(session).await;
    let case = case_with(&w, &[("alert", &alert)]).await;
    assert_eq!(
        w.pending().await,
        0,
        "the protection left a delete under way"
    );
    w.hold(&case).await;
    w.stall(false);
    assert_eq!(w.events().await, 2);

    // Sent only now, by a process that was suspended with what it had read before.
    w.jobs(&policy).send_day_delete(&planned).await.unwrap();
    assert_eq!(w.events().await, 1, "the evidence went");
    assert_eq!(w.jobs(&policy).gone_of(&planned).await.unwrap(), 1);
}

/// Finding 3: the lease of the rules ran out under a step; the other replica protects, stops the
/// delete that is still under way, and nothing held is lost.
#[tokio::test]
async fn a_protection_on_another_replica_after_a_lapsed_lock_keeps_the_evidence() {
    let a = world().await;
    a.retention.set_limits(RetentionLimits {
        yield_after: Duration::from_secs(600),
        ..RetentionLimits::default()
    });
    let session: SessionId = Id::generate(a.env.as_ref());
    a.session_event(398, "evidence", session).await;
    a.event(398, "expired").await;
    let lease = a.lease();
    a.counted(&lease).await;
    a.stall(true);
    let pass = a.spawn_pass();
    a.until_pending().await;
    let b = a.replica().await;
    b.retention.set_limits(quick());
    a.env
        .advance(RetentionLimits::default().lease + Duration::from_secs(1));

    let alert = b.alert(session).await;
    let case = case_with(&b, &[("alert", &alert)]).await;
    b.hold(&case).await;
    a.stall(false);
    let record = pass.await.unwrap().unwrap();
    assert_eq!(a.events().await, 2, "{record:?}");
    assert_eq!(record.events_deleted, 0, "{record:?}");
    // The next pass deletes what is not evidence (once the task's pass lease has run out).
    a.env.advance(Duration::from_secs(901));
    a.pass(&lease).await.unwrap();
    assert_eq!(a.events().await, 1);
}

#[tokio::test]
async fn a_protection_stops_the_step_under_way_and_the_pass_finishes_it_after() {
    let w = world().await;
    w.retention.set_limits(quick());
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    w.event(398, "expired").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.stall(true);
    let pass = w.spawn_pass();
    w.until_pending().await;

    // Answered while the pass runs, with no delete left that could take its evidence.
    let alert = w.alert(session).await;
    case_with(&w, &[("alert", &alert)]).await;
    w.stall(false);
    let record = pass.await.unwrap().unwrap();
    assert!(record.problems.is_empty(), "{record:?}");
    assert_eq!(record.events_deleted, 1, "{record:?}");
    assert_eq!(w.events().await, 1);
    assert_eq!(w.pending().await, 0);
}

#[tokio::test]
async fn a_step_that_does_not_finish_is_stopped_and_confirmed_gone() {
    let w = world().await;
    w.retention.set_limits(RetentionLimits {
        step: 100 * MS,
        ..quick()
    });
    w.event(398, "expired").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.stall(true);
    let record = w.pass(&lease).await.unwrap();
    assert!(record.more, "{record:?}");
    assert!(
        record.problems.iter().any(|p| p.contains("did not finish")),
        "{record:?}"
    );
    assert_eq!((record.events_deleted, w.pending().await), (0, 0));
    // Stopped for good: nothing runs when the store gets to it.
    w.stall(false);
    assert_eq!(w.events().await, 1);
    let case = case_with(&w, &[]).await;
    w.hold(&case).await;
}

/// A delete whose set of references is gone when it runs takes nothing, and the pass says so.
#[tokio::test]
async fn a_delete_whose_references_are_gone_is_stopped_and_reported() {
    let w = world().await;
    w.retention.set_limits(quick());
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(398, "evidence", session).await;
    w.event(398, "expired").await;
    case_with(&w, &[("alert", &w.alert(session).await)]).await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.stall(true);
    let pass = w.spawn_pass();
    w.until_pending().await;

    w.lose_references();
    w.stall(false);
    let record = pass.await.unwrap().unwrap();
    assert!(
        record.problems.iter().any(|p| p.contains("not whole")),
        "{record:?}"
    );
    assert!(record.more, "{record:?}");
    assert_eq!((record.events_deleted, w.events().await), (0, 2));
    assert_eq!(w.pending().await, 0);
    // The next pass writes the set again and takes what is due, and only that.
    w.env.advance(EVERY);
    let record = w.pass(&lease).await.unwrap();
    assert!(record.problems.is_empty(), "{record:?}");
    assert_eq!((record.events_deleted, w.events().await), (1, 1));
}

/// Leases are dated by each host's clock: a replica 90 seconds ahead takes the rules lock
/// that was just renewed. The pass that lost it sends no delete.
#[tokio::test]
async fn a_pass_whose_lock_a_fast_clock_took_sends_no_delete() {
    let w = world().await;
    w.retention.set_limits(quick());
    w.event(398, "expired").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.retention.set_limits(RetentionLimits {
        prepare: 200 * MS,
        ..quick()
    });
    let (stopped, go) = w.doubles().events.hold_next_count();
    let (pass_lease, retention) = (w.lease(), w.retention.clone());
    let settings = w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap();
    let pass = tokio::spawn(async move { retention.pass(settings.as_ref(), &pass_lease).await });
    stopped.await.unwrap();
    // The pass holds the lock and has not sent its delete. The other replica's clock says
    // that the lock ran out, though it was taken a moment ago.
    let leases = w.h.app.port::<dyn Repository<LeaseRecord>>().unwrap();
    let ahead = Lease::new(leases, "retention_rules", w.env.as_ref());
    let now = Timestamp::now(w.env.as_ref() as &dyn Env);
    let theirs = now.checked_add(Duration::from_secs(90)).unwrap();
    assert!(
        ahead
            .hold(theirs, RetentionLimits::default().lease)
            .await
            .unwrap()
    );
    go.send(()).unwrap();
    drop(pass.await.unwrap());
    let record = w.last_pass().await;
    assert!(
        record.problems.iter().any(|p| p.contains("lock was lost")),
        "{record:?}"
    );
    assert_eq!((record.events_deleted, w.events().await), (0, 1));
    assert_eq!(w.pending().await, 0);
}

/// What could not be told is named: the change is stored, the store that failed is not the
/// one of the stored files.
#[tokio::test]
async fn a_store_that_fails_to_protect_is_named() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(1, "evidence", session).await;
    let case = case_with(&w, &[]).await;
    let alert = w.alert(session).await;
    w.doubles().events.refuse_protected(true);
    let r = w.attach_status(&case, &alert).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert!(r.text().contains("events store"), "{}", r.text());
}

/// Finding 10: the lease of a process that died holding the rules blocks for about a minute.
#[tokio::test]
async fn a_lock_left_by_a_dead_process_is_not_held_for_ten_minutes() {
    let w = world().await;
    w.retention.set_limits(RetentionLimits {
        protect_within: 200 * MS,
        ..quick()
    });
    let leases = w.h.app.port::<dyn Repository<LeaseRecord>>().unwrap();
    let dead = Lease::new(leases, "retention_rules", w.env.as_ref());
    let now = Timestamp::now(w.env.as_ref() as &dyn Env);
    assert!(
        dead.hold(now, RetentionLimits::default().lease)
            .await
            .unwrap()
    );
    let case = case_with(&w, &[]).await;
    let r = w.hold_status(&case).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    let ana = w.h.token("ana", &["analyst"]);
    let got = w.h.get(&format!("/api/v1/cases/{case}"), &ana).await;
    assert!(got.json.get("legal_hold").is_none(), "{}", got.text());

    w.env.advance(Duration::from_secs(61));
    let r = w.hold_status(&case).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

/// Finding 4: a longer period never takes anything, a delete under way by the shorter one
/// included.
#[tokio::test]
async fn a_longer_period_stops_what_a_shorter_one_was_deleting() {
    let w = world().await;
    w.retention.set_limits(quick());
    let admin = w.h.token("ada", &["admin"]);
    w.event(398, "old").await;
    let lease = w.lease();
    w.counted(&lease).await;
    let planned = w.planned(&RetentionPolicy::default()).await;
    w.stall(true);
    w.jobs(&RetentionPolicy::default())
        .send_day_delete(&planned)
        .await
        .unwrap();

    let r = put(&w, &admin, |s| s["events_total_days"] = json!(500)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(w.pending().await, 0);
    w.stall(false);
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.events_deleted, 0, "{record:?}");
    assert_eq!(w.events().await, 1);
}

/// Finding 5: a shorter period is counted and shown before anything goes by it, whether it was
/// set here or by the configuration.
#[tokio::test]
async fn a_shorter_period_is_counted_first_every_time() {
    let w = world().await;
    let admin = w.h.token("ada", &["admin"]);
    let r = put(&w, &admin, |s| s["events_total_days"] = json!(800)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    w.event(500, "five-hundred").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 1);

    let r = put(&w, &admin, |s| s["events_total_days"] = json!(365)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    for _ in 0..2 {
        let record = w.pass(&lease).await.unwrap();
        assert_eq!(record.would_delete.unwrap().events, 1, "{record:?}");
        assert_eq!((record.events_deleted, w.events().await), (0, 1));
        let r = w.h.get(RET, &admin).await;
        assert_eq!(r.json["last_pass"]["counted_only"], true, "{}", r.text());
        assert_eq!(r.json["last_pass"]["counts"]["events"], 1, "{}", r.text());
        assert_eq!(r.json["enforced"], false, "{}", r.text());
        w.env.advance(EVERY / 4);
    }
    w.env.advance(EVERY);
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(
        (record.events_deleted, w.events().await),
        (1, 0),
        "{record:?}"
    );
}

#[tokio::test]
async fn a_shorter_configuration_is_counted_first_after_a_restart() {
    let w = world().await;
    w.event(300, "three-hundred").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 1);
    let settings = w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap();
    for shorter in [
        RetentionPolicy {
            events_total_days: 200,
            events_hot_days: 90,
            ..RetentionPolicy::default()
        },
        // A class that appears is a shorter period too.
        RetentionPolicy {
            events_total_days: 200,
            events_hot_days: 90,
            internal_events_days: Some(100),
            ..RetentionPolicy::default()
        },
    ] {
        // The server restarts with a shorter configuration.
        let restarted = w.backend.retention(shorter, EVERY, 0);
        let record = restarted
            .pass(settings.as_ref(), &lease)
            .await
            .unwrap()
            .unwrap();
        assert!(record.would_delete.is_some(), "{record:?}");
        assert_eq!(w.events().await, 1);
    }
}

#[tokio::test]
async fn a_pass_stops_when_the_settings_change_under_it() {
    let w = world().await;
    w.event(398, "one").await;
    w.event(399, "two").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.stall(true);
    let pass = w.spawn_pass();
    w.until_pending().await;
    let repo = w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap();
    let longer = RetentionPolicy {
        events_total_days: 500,
        ..RetentionPolicy::default()
    };
    let record = RetentionRecord {
        settings: rsh_api::backend::retention::settings_of(&longer),
        updated_at: w.ago(0),
        updated_by: "bob".to_owned(),
        approval: None,
    };
    repo.insert(CURRENT, record).await.unwrap();
    w.stall(false);
    let record = pass.await.unwrap().unwrap();
    assert!(record.more, "{record:?}");
    assert_eq!(
        (record.events_deleted, w.events().await),
        (1, 1),
        "{record:?}"
    );
    assert_eq!(w.audited_events().await, [1]);
}

/// What a pass had deleted is recorded and audited when another process takes it over.
#[tokio::test]
async fn a_pass_taken_over_records_and_audits_what_it_deleted() {
    let w = world().await;
    w.retention.set_limits(quick());
    w.event(398, "one").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.stall(true);
    let pass = w.spawn_pass();
    w.until_pending().await;
    // Its lease runs out, and another process takes it.
    w.env.advance(Duration::from_secs(901));
    let other = w.lease();
    let now = Timestamp::now(w.env.as_ref() as &dyn Env);
    assert!(other.hold(now, Duration::from_secs(900)).await.unwrap());
    w.stall(false);
    assert!(pass.await.unwrap().is_none());
    assert_eq!(w.events().await, 0);
    let record = w.last_pass().await;
    assert_eq!(record.events_deleted, 1, "{record:?}");
    assert!(record.more, "{record:?}");
    assert_eq!(w.audited_events().await, [1]);
}

/// So it is when a step fails: another process holds the rules and does not give them back.
#[tokio::test]
async fn a_pass_that_fails_records_and_audits_what_it_deleted() {
    let w = world().await;
    w.retention.set_limits(quick());
    w.event(398, "one").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.retention.set_limits(RetentionLimits {
        prepare: 200 * MS,
        ..quick()
    });
    w.stall(true);
    let (pass_lease, retention) = (w.lease(), w.retention.clone());
    let settings = w.h.app.port::<dyn Repository<RetentionRecord>>().unwrap();
    let pass = tokio::spawn(async move { retention.pass(settings.as_ref(), &pass_lease).await });
    w.until_pending().await;
    w.env.advance(Duration::from_secs(901));
    let leases = w.h.app.port::<dyn Repository<LeaseRecord>>().unwrap();
    let dead = Lease::new(leases, "retention_rules", w.env.as_ref());
    let now = Timestamp::now(w.env.as_ref() as &dyn Env);
    assert!(dead.hold(now, Duration::from_secs(600)).await.unwrap());
    w.stall(false);
    let failed = pass.await.unwrap().unwrap_err();
    assert_eq!(w.events().await, 0);
    let record = w.last_pass().await;
    assert_eq!(record.events_deleted, 1, "{record:?}");
    assert!(record.problems.contains(&failed), "{failed}: {record:?}");
    assert!(record.more, "{record:?}");
    assert_eq!(w.audited_events().await, [1]);
}

/// Finding 6: any number of references.
#[tokio::test]
async fn thousands_of_referenced_sessions_do_not_stop_the_passes() {
    let w = world().await;
    let state = w.backend.shared().state().clone();
    let case = Case {
        id: Id::generate(w.env.as_ref()),
        title: "campaign".into(),
        status: CaseStatus::Open,
        severity: Severity::High,
        summary: None,
        assignee: None,
        legal_hold: false,
        closed_at: None,
        retain_until: None,
    };
    state.create("test", &case).await.unwrap();
    let sessions: Vec<SessionId> = (0..2000).map(|_| Id::generate(w.env.as_ref())).collect();
    for session in &sessions {
        let item = CaseItem {
            id: Id::generate(w.env.as_ref()),
            case_id: case.id,
            item_kind: CaseItemKind::Session,
            item_ref: session.to_string(),
            note: None,
            sha256: None,
            added_by: None,
        };
        state.create("test", &item).await.unwrap();
    }
    w.session_event(398, "first", sessions[0]).await;
    w.session_event(398, "last", sessions[1999]).await;
    w.event(398, "other").await;
    let lease = w.lease();
    let record = w.pass(&lease).await.unwrap();
    assert_eq!(record.would_delete.unwrap().events, 1, "{record:?}");
    w.env.advance(EVERY);
    let record = w.pass(&lease).await.unwrap();
    assert!(record.problems.is_empty(), "{record:?}");
    assert_eq!(
        (record.events_deleted, w.events().await),
        (1, 2),
        "{record:?}"
    );
}

/// Finding 7: a rule of the bucket that cannot be removed refuses the protection, rather than
/// answer that the evidence is kept.
#[tokio::test]
async fn a_bucket_rule_that_cannot_be_removed_refuses_the_hold() {
    let w = world().await;
    let case = case_with(&w, &[]).await;
    let captures = w.doubles().captures.clone();
    captures.set_expiry_rule(true);
    captures.refuse_retention(true);
    let r = w.hold_status(&case).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert!(r.text().contains("nothing changed"), "{}", r.text());
    let ana = w.h.token("ana", &["analyst"]);
    let got = w.h.get(&format!("/api/v1/cases/{case}"), &ana).await;
    assert!(got.json.get("legal_hold").is_none(), "{}", got.text());

    captures.refuse_retention(false);
    w.hold(&case).await;
    let policy = RetentionPolicy::default();
    let drift = w.backend.buckets().captures.retention_drift(&policy).await;
    assert!(
        !drift
            .unwrap()
            .iter()
            .any(|d| d.contains("expires captures")),
        "the rule is still there"
    );
}

/// Finding 8: no rule of an earlier version acts once the server has started, so what the first
/// pass counts is still there.
#[tokio::test]
async fn delete_rules_are_gone_before_anything_is_counted() {
    let w = world().await;
    w.event(398, "old").await;
    w.doubles().events.set_delete_rule(true);
    w.doubles().captures.set_expiry_rule(true);
    w.retention.prepare(true).await.unwrap();
    assert!(holds_no_delete_rule(&w).await);
    let record = w.pass(&w.lease()).await.unwrap();
    assert_eq!(record.would_delete.unwrap().events, 1, "{record:?}");
    assert_eq!(w.events().await, 1);
}

#[tokio::test]
async fn retention_says_why_it_has_not_started() {
    let w = world().await;
    w.retention.set_limits(RetentionLimits {
        prepare: 100 * MS,
        ..quick()
    });
    let captures = w.doubles().captures.clone();
    captures.set_expiry_rule(true);
    captures.refuse_retention(true);
    assert!(w.retention.prepare(true).await.is_err());
    let r = w.h.get(RET, &w.h.token("ada", &["admin"])).await;
    let why = w.why(&r.json).await;
    assert!(why.contains("retention has not started"), "{why}");
    assert!(
        codes(&r.json).contains(&"not_started".to_owned()),
        "{}",
        r.text()
    );
    captures.refuse_retention(false);
    w.retention.prepare(true).await.unwrap();
    let why = w.why(&r.json).await;
    assert!(!why.contains("has not started"), "{why}");
}

/// Finding 11.
#[tokio::test]
async fn an_alert_of_a_closed_case_stays_linked_within_its_legal_period() {
    let w = world().await;
    let session: SessionId = Id::generate(w.env.as_ref());
    w.session_event(1, "evidence", session).await;
    let alert = w.alert(session).await;
    let (case, other) = (case_with(&w, &[]).await, case_with(&w, &[]).await);
    let ana = w.h.token("ana", &["analyst"]);
    let link = async |to: &str| {
        let path = format!("/api/v1/alerts/{alert}");
        let ana = w.h.token("ana", &["analyst"]);
        let etag = w.h.get(&path, &ana).await.etag();
        w.h.call_with(
            Method::POST,
            &format!("{path}/case"),
            Some(&ana),
            Some(json!({ "case_id": to })),
            &[("if-match", &etag)],
        )
        .await
    };
    assert_eq!(link(&case).await.status, StatusCode::OK);
    close(&w, &case).await;
    let r = link(&other).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    w.h.contract().check("linkAlertToCase", &r);
    let got = w.h.get(&format!("/api/v1/alerts/{alert}"), &ana).await;
    assert_eq!(got.json["case_id"], case, "{}", got.text());

    // Past the period, the closed case keeps nothing.
    w.h.env.advance(Duration::from_secs(396 * 86_400));
    let r = link(&other).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

impl World {
    /// An alert whose list was cut: it names two of `sessions`, all from one source, under a
    /// deduplication key over `grouped_by`.
    async fn cut_alert(&self, sessions: &[SessionId], grouped_by: &str) -> String {
        let source: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        for (i, session) in sessions.iter().enumerate() {
            let mut e = Event::new(self.ago(398), Dataset::Ssh);
            e.event.id = Some(format!("cut-{i}"));
            e.source = Some(Endpoint {
                ip: Some(source),
                ..Endpoint::default()
            });
            e.rshoney.session = Some(SessionBlock {
                id: Some(session.to_string()),
                ..Default::default()
            });
            let (batch, rejected) = EventBatch::from_events(&[e], 1 << 20);
            assert!(rejected.is_empty());
            self.backend.events().insert(&batch).await.unwrap();
        }
        let id = Id::generate(self.env.as_ref());
        let details = AlertDetails {
            id,
            rule: "brute".into(),
            title: "brute force".into(),
            severity: Severity::High,
            status: "open".into(),
            raised_at: self.ago(399),
            last_seen: self.ago(397),
            occurrences: 40,
            sessions: sessions.iter().take(2).map(ToString::to_string).collect(),
            decoy_id: None,
            decoys: Vec::new(),
            source_ip: Some(source),
            sources: vec![source.to_string()],
            actor_id: None,
            actors: Vec::new(),
            reasons: Vec::new(),
            dedup_key: Some(format!("brute/{}", alert_key_digest(&[grouped_by]))),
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
            sessions_total: Some(i64::try_from(sessions.len()).unwrap()),
            sessions_cut: Some(true),
        };
        let state = self.backend.shared().state().clone();
        state.create("test", &details).await.unwrap();
        id.to_string()
    }
}

/// A row from before the cut was recorded reads as cut when its list is long enough to have
/// been.
#[tokio::test]
async fn an_old_long_alert_of_unknown_completeness_reads_as_cut() {
    let w = world().await;
    let sessions: Vec<SessionId> = (0..40).map(|_| Id::generate(w.env.as_ref())).collect();
    let alert = w.cut_alert(&sessions, "203.0.113.9").await;
    let state = w.backend.shared().state().clone();
    let rows = state.list_all::<AlertDetails>(vec![], 10).await.unwrap();
    let mut old = rows[0].record.clone();
    old.sessions = sessions.iter().take(32).map(ToString::to_string).collect();
    old.sessions_cut = None;
    state
        .update("test", &old, rows[0].meta.revision)
        .await
        .unwrap();
    let ana = w.h.token("ana", &["analyst"]);
    let r = w.h.get(&format!("/api/v1/alerts/{alert}"), &ana).await;
    assert_eq!(
        (&r.json["sessions_total"], &r.json["sessions_cut"]),
        (&json!(40), &json!(true)),
        "{}",
        r.text()
    );
}

/// Finding 9: an alert that lists only some sessions says so, and a case that takes it keeps
/// them all, or says that it cannot.
#[tokio::test]
async fn a_cut_alert_says_so_and_keeps_every_session_its_grouping_names() {
    let w = world().await;
    let sessions: Vec<SessionId> = (0..5).map(|_| Id::generate(w.env.as_ref())).collect();
    let alert = w.cut_alert(&sessions, "203.0.113.9").await;
    let ana = w.h.token("ana", &["analyst"]);
    let contract = w.h.contract();
    let path = format!("/api/v1/alerts/{alert}");
    let r = w.h.get(&path, &ana).await;
    contract.check("getAlert", &r);
    assert_eq!(
        (&r.json["sessions_total"], &r.json["sessions_cut"]),
        (&json!(5), &json!(true)),
        "{}",
        r.text()
    );
    let case = case_with(&w, &[]).await;
    let linked =
        w.h.call_with(
            Method::POST,
            &format!("{path}/case"),
            Some(&ana),
            Some(json!({ "case_id": case })),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.text());
    contract.check("linkAlertToCase", &linked);
    let whole = json!({"sessions_total": 5, "sessions_kept": 5, "complete": true});
    assert_eq!(linked.json["evidence_sessions"], whole, "{}", linked.text());

    let other = case_with(&w, &[]).await;
    let items = format!("/api/v1/cases/{other}/items");
    let added =
        w.h.post(&items, &ana, json!({"kind": "alert", "ref_id": alert}))
            .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text());
    contract.check("addCaseItem", &added);
    assert_eq!(added.json["item"]["sessions_total"], 5, "{}", added.text());
    assert_eq!(added.json["evidence_sessions"], whole, "{}", added.text());
    let got = w.h.get(&format!("/api/v1/cases/{other}"), &ana).await;
    contract.check("getCase", &got);
    assert_eq!(got.json["items"][0]["sessions_total"], 5, "{}", got.text());

    // Every one of the five is evidence, not only the two the alert lists.
    let lease = w.lease();
    w.counted(&lease).await;
    w.pass(&lease).await.unwrap();
    assert_eq!(w.events().await, 5);
}

#[tokio::test]
async fn a_cut_alert_grouped_by_something_else_says_what_it_could_not_keep() {
    let w = world().await;
    let sessions: Vec<SessionId> = (0..5).map(|_| Id::generate(w.env.as_ref())).collect();
    let alert = w.cut_alert(&sessions, "act_someone").await;
    let case = case_with(&w, &[]).await;
    let ana = w.h.token("ana", &["analyst"]);
    let items = format!("/api/v1/cases/{case}/items");
    let added =
        w.h.post(&items, &ana, json!({"kind": "alert", "ref_id": alert}))
            .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text());
    assert_eq!(
        added.json["evidence_sessions"],
        json!({"sessions_total": 5, "sessions_kept": 2, "complete": false}),
        "{}",
        added.text()
    );
}

impl World {
    /// Runs retention in a task, as the server does, until the sender is used.
    fn spawn_run(
        &self,
    ) -> (
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (stop, told) = tokio::sync::oneshot::channel::<()>();
        let run = self
            .retention
            .clone()
            .run(self.h.app.state().clone(), async move {
                let _ = told.await;
            });
        (stop, tokio::spawn(run))
    }

    async fn unfinished_audits(&self) -> Vec<String> {
        self.audits_saying("retention.unfinished", "what").await
    }

    /// The member `key` of every audit entry of `action`.
    async fn audits_saying(&self, action: &str, key: &str) -> Vec<String> {
        let state = self.backend.shared().state().clone();
        state
            .audit_records(0, 1000)
            .await
            .unwrap()
            .iter()
            .filter(|a| a.action == action)
            .map(|a| {
                let details: Value = serde_json::from_str(&a.details).unwrap();
                details[key].as_str().unwrap_or_default().to_owned()
            })
            .collect()
    }
}

/// The server stops while a pass deletes: the delete is stopped, and what had already gone is
/// recorded and audited before `run` returns.
#[tokio::test]
async fn a_server_that_stops_during_a_pass_records_and_audits_what_went() {
    let w = world().await;
    w.retention.set_limits(quick());
    w.event(398, "one").await;
    w.event(397, "two").await;
    let lease = w.lease();
    w.counted(&lease).await;
    lease.release().await;
    w.stall(true);
    let (stop, run) = w.spawn_run();
    w.until_pending().await;
    // The delete of the first day finishes; that of the second stays under way.
    let (held, go) = w.doubles().events.hold_next_count();
    w.stall(false);
    held.await.unwrap();
    w.stall(true);
    go.send(()).unwrap();
    w.until_pending().await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("retention did not stop")
        .unwrap();
    assert_eq!(w.pending().await, 0);
    assert_eq!(w.events().await, 1);
    let record = w.last_pass().await;
    assert_eq!(record.events_deleted, 1, "{record:?}");
    assert!(record.more, "{record:?}");
    assert!(
        record.problems.iter().any(|p| p.contains("shutting down")),
        "{record:?}"
    );
    assert_eq!(w.audited_events().await, [1]);
    assert_eq!(
        w.audits_saying("retention.cut_short", "why").await,
        ["the server is shutting down"]
    );
    // Its end is recorded, so the next pass has nothing to say of it.
    let passes = w.h.app.port::<dyn Repository<PassRecord>>().unwrap();
    assert!(passes.get("under_way").await.unwrap().is_none());
}

/// A pass that dies leaves where it was; the next one says so, in its record and in the audit,
/// once.
#[tokio::test]
async fn a_pass_that_never_ended_is_said_by_the_next() {
    let w = world().await;
    w.retention.set_limits(quick());
    w.event(398, "one").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.stall(true);
    let pass = w.spawn_pass();
    w.until_pending().await;
    pass.abort();
    assert!(pass.await.is_err());
    // Its lease runs out.
    w.env.advance(Duration::from_secs(901));
    w.stall(false);
    let other = w.lease();
    let record = w.pass(&other).await.unwrap();
    let said = record
        .problems
        .iter()
        .find(|p| p.contains("did not record its end"))
        .unwrap_or_else(|| panic!("{record:?}"));
    assert!(said.contains("past the total period, day 2024"), "{said}");
    assert!(said.contains("not known"), "{said}");
    assert_eq!(w.unfinished_audits().await, std::slice::from_ref(said));
    w.env.advance(EVERY);
    let record = w.pass(&other).await.unwrap();
    assert!(
        record
            .problems
            .iter()
            .all(|p| !p.contains("did not record")),
        "{record:?}"
    );
    assert_eq!(w.unfinished_audits().await.len(), 1);
}

/// A send that got no answer is not said to have run nothing.
#[tokio::test]
async fn a_delete_that_got_no_answer_is_said_to_maybe_run() {
    let w = world().await;
    w.retention.set_limits(quick());
    w.event(398, "one").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.doubles().events.lose_answers(true);
    let record = w.pass(&lease).await.unwrap();
    assert!(record.more, "{record:?}");
    assert!(
        record.problems.iter().any(|p| p.contains("may still run")),
        "{record:?}"
    );
    assert!(
        record.problems.iter().all(|p| !p.contains("not deleted")),
        "{record:?}"
    );
}

/// On a server where nothing would tell when a delete is over, retention does not start and
/// no pass deletes; both say why.
#[tokio::test]
async fn retention_does_not_run_where_a_delete_cannot_be_seen_to_end() {
    let w = world().await;
    w.event(398, "one").await;
    let lease = w.lease();
    w.counted(&lease).await;
    w.doubles()
        .events
        .refuse_deletes(Some("the pool is too small".into()));
    let why = w.retention.prepare(true).await.unwrap_err();
    assert!(why.contains("the pool is too small"), "{why}");
    let record = w.pass(&lease).await.unwrap();
    assert!(
        record
            .problems
            .iter()
            .any(|p| p.contains("nothing is deleted") && p.contains("the pool is too small")),
        "{record:?}"
    );
    assert_eq!(w.events().await, 1);
    // Without retention there is nothing to send, and the server starts.
    w.retention.prepare(false).await.unwrap();
    w.doubles().events.refuse_deletes(None);
    w.retention.prepare(true).await.unwrap();
}

/// The view and the preview name nothing that retention does not reach: recordings are
/// registered, so `captures_days` acts on them.
#[tokio::test]
async fn the_view_and_the_preview_name_no_data_left_uncovered() {
    let w = world().await;
    let ada = w.h.token("ada", &["admin"]);
    for (operation, path) in [
        ("getRetention", "/api/v1/admin/retention"),
        ("previewRetention", "/api/v1/admin/retention/preview"),
    ] {
        let r = w.h.get(path, &ada).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        w.h.contract().check(operation, &r);
        assert!(r.json.get("not_covered").is_none(), "{}", r.text());
    }
}
