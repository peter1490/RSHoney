//! Retention and privacy jobs on seeded data, with a controlled clock (in-memory doubles).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{Env, TestEnv};
use rsh_core::event::{CredentialDetail, DecoyBlock, Endpoint, SessionBlock, User};
use rsh_core::ids::Id;
use rsh_core::ports::ObjectStore;
use rsh_core::{Dataset, Event, ExposureClass, Severity, Timestamp};
use rsh_store::config::QueryLimits;
use rsh_store::events::{
    AggregateQuery, AggregateResult, Aggregation, DeleteRequest, DimFilter, EventBatch, EventStore,
    Filter, MemoryEventStore, MetricValue, RefScope, Rollup, RollupQuery, Spare, TimeRange,
};
use rsh_store::jobs::{Buckets, EventClass, Jobs, alert_key_digest};
use rsh_store::objects::{MemoryObjects, ObjectKind, ObjectStoreExt};
use rsh_store::retention::RetentionPolicy;
use rsh_store::state::model::{
    Alert, AlertStatus, Case, CaseItem, CaseItemKind, CaseStatus, ErasureRequest, ErasureStatus,
    Honeytoken, ObjectRecord, TokenState, TokenTrip,
};
use rsh_store::state::{AlertDetails, MemoryStateStore, StateStore, StateStoreExt};

const ACTOR: &str = "system:retention";

struct World {
    env: Arc<TestEnv>,
    events: MemoryEventStore,
    state: MemoryStateStore,
    captures: MemoryObjects,
    samples: MemoryObjects,
    policy: RetentionPolicy,
}

impl World {
    fn new() -> Self {
        let env = Arc::new(TestEnv::default());
        let dyn_env: Arc<dyn Env> = env.clone();
        Self {
            events: MemoryEventStore::new(dyn_env.clone(), QueryLimits::default(), 100_000),
            state: MemoryStateStore::new(dyn_env.clone()),
            captures: MemoryObjects::new(dyn_env.clone()),
            samples: MemoryObjects::new(dyn_env),
            env,
            policy: RetentionPolicy {
                internal_events_days: Some(30),
                ..RetentionPolicy::default()
            },
        }
    }

    fn jobs(&self) -> Jobs<'_> {
        Jobs {
            events: &self.events,
            state: &self.state,
            objects: Buckets::new()
                .with(ObjectKind::Capture, &self.captures)
                .with(ObjectKind::Sample, &self.samples),
            policy: &self.policy,
            actor: ACTOR,
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    fn ago(&self, days: u64) -> Timestamp {
        self.now()
            .checked_sub(Duration::from_secs(days * 86_400))
            .unwrap()
    }

    async fn insert(&self, events: &[Event]) {
        let (batch, rejected) = EventBatch::from_events(events, 1 << 20);
        assert!(rejected.is_empty(), "{rejected:?}");
        self.events.insert(&batch).await.unwrap();
    }

    async fn count(&self, range: TimeRange, filter: Filter) -> u64 {
        match self
            .events
            .aggregate(&AggregateQuery {
                range,
                filter,
                aggregation: Aggregation::Count,
            })
            .await
            .unwrap()
        {
            AggregateResult::Count(n) => n,
            other => panic!("{other:?}"),
        }
    }

    async fn rollup_total(&self, rollup: Rollup, range: TimeRange, filters: Vec<DimFilter>) -> u64 {
        let rows = self
            .events
            .rollup(&RollupQuery {
                rollup,
                range,
                filters,
                group_by: vec![],
                order_by: None,
                limit: 10,
            })
            .await
            .unwrap();
        rows.iter()
            .filter_map(|r| match r.metrics.first() {
                Some((_, MetricValue::Count(n))) => Some(*n),
                _ => None,
            })
            .sum()
    }

    async fn object(
        &self,
        kind: ObjectKind,
        data: &'static [u8],
        f: impl FnOnce(&mut ObjectRecord),
    ) -> ObjectRecord {
        let store = match kind {
            ObjectKind::Sample => &self.samples,
            _ => &self.captures,
        };
        let stored = store.put(Bytes::from_static(data)).await.unwrap();
        let mut r = ObjectRecord {
            id: Id::generate(self.env.as_ref()),
            kind,
            sha256: stored.sha256.to_hex(),
            size: i64::try_from(stored.size).unwrap(),
            session_id: None,
            severity: Some(Severity::Low),
            flagged: false,
            legal_hold: false,
            source_ip: None,
        };
        f(&mut r);
        self.state.create(ACTOR, &r).await.unwrap();
        r
    }

    async fn case(&self, legal_hold: bool, items: &[(CaseItemKind, String)]) -> Case {
        self.case_of(CaseStatus::Open, legal_hold, None, items)
            .await
    }

    async fn case_of(
        &self,
        status: CaseStatus,
        legal_hold: bool,
        retain_until: Option<Timestamp>,
        items: &[(CaseItemKind, String)],
    ) -> Case {
        let c = Case {
            id: Id::generate(self.env.as_ref()),
            title: "incident".into(),
            status,
            severity: Severity::High,
            summary: None,
            assignee: None,
            legal_hold,
            closed_at: None,
            retain_until,
        };
        self.state.create(ACTOR, &c).await.unwrap();
        for (kind, r) in items {
            let item = CaseItem {
                id: Id::generate(self.env.as_ref()),
                case_id: c.id,
                item_kind: *kind,
                item_ref: r.clone(),
                note: None,
                sha256: None,
                added_by: None,
            };
            self.state.create(ACTOR, &item).await.unwrap();
        }
        c
    }

    async fn audit_actions(&self) -> Vec<String> {
        self.state
            .audit_records(0, 10_000)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.action)
            .collect()
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn event(at: Timestamp, dataset: Dataset, id: &str, src: &str) -> Event {
    let mut e = Event::new(at, dataset);
    e.event.id = Some(id.to_owned());
    e.source = Some(Endpoint {
        ip: Some(ip(src)),
        ..Default::default()
    });
    e
}

fn credential(at: Timestamp, id: &str, user: &str) -> Event {
    let mut e = event(at, Dataset::Credential, id, "203.0.113.50");
    e.user = Some(User {
        name: Some(user.into()),
        ..Default::default()
    });
    e.rshoney.credential = Some(CredentialDetail {
        service: Some("ssh".into()),
        secret_hash: Some(format!("hmac-{id}")),
        ..Default::default()
    });
    e
}

#[tokio::test]
async fn credentials_expire_but_user_names_stay_in_aggregate() {
    let w = World::new();
    let old = w.ago(100);
    let recent = w.ago(10);
    let mut evs = Vec::new();
    for (i, user) in ["root", "root", "admin", "oracle", "root"]
        .iter()
        .enumerate()
    {
        evs.push(credential(old, &format!("old-{i}"), user));
    }
    for i in 0..3 {
        evs.push(credential(recent, &format!("new-{i}"), "pi"));
    }
    evs.push(event(old, Dataset::Http, "http-old", "203.0.113.51"));
    w.insert(&evs).await;
    let window = TimeRange::new(w.ago(120), w.now());
    let users_before = w.rollup_total(Rollup::UsernameDaily, window, vec![]).await;
    assert_eq!(users_before, 8);
    assert_eq!(
        w.rollup_total(Rollup::CredentialDaily, window, vec![])
            .await,
        8
    );

    let report = w.jobs().expire_credentials().await.unwrap();
    assert_eq!(report.events_deleted, 5);
    assert_eq!(report.cutoff, w.ago(90));
    let all = w.count(window, Filter::All).await;
    assert_eq!(
        all, 4,
        "3 recent credential events and the HTTP event remain"
    );
    // User names stay in aggregate; per-secret rows of the old day are gone.
    assert_eq!(
        w.rollup_total(Rollup::UsernameDaily, window, vec![]).await,
        users_before
    );
    assert_eq!(
        w.rollup_total(Rollup::CredentialDaily, window, vec![])
            .await,
        3
    );

    let again = w.jobs().expire_credentials().await.unwrap();
    assert_eq!(again.events_deleted, 0);
    let actions = w.audit_actions().await;
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "retention.credentials")
            .count(),
        2
    );
    assert!(w.state.verify_audit().await.unwrap().broken.is_none());
}

#[tokio::test]
async fn downsample_rebuilds_settled_days_and_expires_old_data() {
    let w = World::new();
    let mut internal = event(w.ago(40), Dataset::Http, "internal-old", "10.1.2.3");
    internal.rshoney.decoy = Some(DecoyBlock {
        exposure: Some(ExposureClass::Internal),
        ..Default::default()
    });
    let mut internal_recent = internal.clone();
    internal_recent.timestamp = w.ago(5);
    internal_recent.event.id = Some("internal-recent".into());
    w.insert(&[
        event(w.ago(400), Dataset::Http, "too-old", "203.0.113.1"),
        event(w.ago(2_000), Dataset::Http, "ancient", "203.0.113.2"),
        event(w.ago(3), Dataset::Http, "recent", "203.0.113.3"),
        internal,
        internal_recent,
    ])
    .await;
    let ancient = TimeRange::new(w.ago(2_001), w.ago(1_999));
    assert_eq!(
        w.rollup_total(Rollup::EventsHourly, ancient, vec![]).await,
        1
    );

    let report = w.jobs().downsample(7).await.unwrap();
    let rebuilt = report.rebuilt.expect("days rebuilt");
    assert_eq!(rebuilt.to.unix_seconds() % 86_400, 0);
    assert!(rebuilt.to <= w.ago(2));
    assert_eq!(
        rebuilt.to.duration_since(rebuilt.from).unwrap(),
        Duration::from_secs(7 * 86_400)
    );
    assert_eq!(report.events_expired, 2, "events past 395 days");
    assert_eq!(
        report.internal_events_expired, 1,
        "internal events past 30 days"
    );
    // The hourly roll-up of the 2000-day-old event is past `aggregates_days` (1825).
    assert_eq!(
        w.rollup_total(Rollup::EventsHourly, ancient, vec![]).await,
        0
    );
    // Rebuilding kept the recent day's counts.
    let recent = TimeRange::new(w.ago(10), w.now());
    assert_eq!(
        w.rollup_total(Rollup::EventsHourly, recent, vec![]).await,
        2
    );

    let again = w.jobs().downsample(7).await.unwrap();
    assert_eq!(again.events_expired, 0);
    assert_eq!(again.internal_events_expired, 0);
    assert_eq!(
        w.rollup_total(Rollup::EventsHourly, recent, vec![]).await,
        2
    );
}

#[tokio::test]
async fn captures_expire_unless_kept() {
    let w = World::new();
    let plain = w
        .object(ObjectKind::Capture, b"plain capture", |_| {})
        .await;
    let flagged = w
        .object(ObjectKind::Capture, b"flagged", |r| r.flagged = true)
        .await;
    let held = w
        .object(ObjectKind::Capture, b"held", |r| r.legal_hold = true)
        .await;
    let severe = w
        .object(ObjectKind::Capture, b"severe", |r| {
            r.severity = Some(Severity::High)
        })
        .await;
    let in_case = w.object(ObjectKind::Capture, b"in a case", |_| {}).await;
    let in_session = w
        .object(ObjectKind::Capture, b"session in a case", |r| {
            r.session_id = Some("ses-42".into())
        })
        .await;
    let locked = w
        .object(ObjectKind::Capture, b"object-locked", |_| {})
        .await;
    let sample = w.object(ObjectKind::Sample, b"a sample", |_| {}).await;
    w.case(
        false,
        &[
            (CaseItemKind::Object, in_case.sha256.clone()),
            (CaseItemKind::Session, "ses-42".into()),
        ],
    )
    .await;
    let locked_sha = rsh_core::Sha256Digest::parse(&locked.sha256).unwrap();
    w.captures.set_legal_hold(&locked_sha, true).await.unwrap();

    // Nothing is old enough yet.
    let early = w.jobs().expire_captures().await.unwrap();
    assert_eq!((early.examined, early.deleted), (0, 0));

    w.env.advance(Duration::from_secs(31 * 86_400));
    let fresh = w.object(ObjectKind::Capture, b"fresh", |_| {}).await;
    let report = w.jobs().expire_captures().await.unwrap();
    assert_eq!(report.examined, 5, "{report:?}");
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_eq!(report.kept_severity, 1);
    assert_eq!(report.kept_case, 2);
    assert_eq!(report.kept_locked, 1);
    assert!(!report.more);
    let digest = |r: &ObjectRecord| rsh_core::Sha256Digest::parse(&r.sha256).unwrap();
    assert!(!w.captures.exists(&digest(&plain)).await.unwrap());
    assert!(
        w.state
            .get_any::<ObjectRecord>(plain.id)
            .await
            .unwrap()
            .is_none()
    );
    for kept in [
        &flagged,
        &held,
        &severe,
        &in_case,
        &in_session,
        &locked,
        &fresh,
    ] {
        assert!(w.captures.exists(&digest(kept)).await.unwrap(), "{kept:?}");
        assert!(
            w.state
                .get::<ObjectRecord>(kept.id)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        w.samples.exists(&digest(&sample)).await.unwrap(),
        "samples untouched"
    );

    let again = w.jobs().expire_captures().await.unwrap();
    assert_eq!(again.deleted, 0);
    assert_eq!(again.examined, 4);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "objects.expire")
    );
}

#[tokio::test]
async fn erasure_by_source_spares_held_evidence() {
    let w = World::new();
    let day = w.ago(1);
    let mut evs = Vec::new();
    for i in 0..5 {
        evs.push(event(
            day,
            Dataset::Http,
            &format!("seven-{i}"),
            "203.0.113.7",
        ));
    }
    for i in 0..3 {
        evs.push(event(
            day,
            Dataset::Ssh,
            &format!("eight-{i}"),
            "203.0.113.8",
        ));
    }
    for i in 0..2 {
        evs.push(event(
            day,
            Dataset::Http,
            &format!("other-{i}"),
            "198.51.100.1",
        ));
    }
    let mut in_held_session = event(day, Dataset::Ssh, "eight-session", "203.0.113.8");
    in_held_session.rshoney.session = Some(SessionBlock {
        id: Some("ses-held".into()),
        ..Default::default()
    });
    evs.push(in_held_session);
    w.insert(&evs).await;
    w.case(
        true,
        &[
            (CaseItemKind::Event, "seven-0".into()),
            (CaseItemKind::Session, "ses-held".into()),
        ],
    )
    .await;
    // A case that is only open is no legal hold: the erasure applies to what it names.
    w.case(false, &[(CaseItemKind::Event, "seven-1".into())])
        .await;
    let net = |s: &str| s.parse::<ipnet::IpNet>().unwrap();
    let gone = w
        .object(ObjectKind::Capture, b"capture of .7", |r| {
            r.source_ip = Some(net("203.0.113.7/32"))
        })
        .await;
    let kept = w
        .object(ObjectKind::Capture, b"held capture of .8", |r| {
            r.source_ip = Some(net("203.0.113.8/32"));
            r.legal_hold = true;
        })
        .await;
    let other = w
        .object(ObjectKind::Capture, b"capture of another", |r| {
            r.source_ip = Some(net("198.51.100.1/32"))
        })
        .await;
    let token = Honeytoken {
        id: Id::generate(w.env.as_ref()),
        kind: "aws-key".into(),
        label: "decoy key".into(),
        decoy_id: None,
        placement: None,
        fingerprint: "fp-1".into(),
        state: TokenState::Tripped,
    };
    w.state.create(ACTOR, &token).await.unwrap();
    let trip = TokenTrip {
        id: Id::generate(w.env.as_ref()),
        token_id: token.id,
        tripped_at: day,
        source_ip: Some(net("203.0.113.7/32")),
        event_key: None,
        detail: serde_json::json!({}),
    };
    w.state.create(ACTOR, &trip).await.unwrap();
    let request = ErasureRequest {
        id: Id::generate(w.env.as_ref()),
        subject: net("203.0.113.0/28"),
        requested_by: None,
        reason: "data subject request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::json!({}),
        completed_at: None,
    };
    w.state.create(ACTOR, &request).await.unwrap();
    let window = TimeRange::new(w.ago(3), w.now());
    let src = |a: &str| {
        vec![DimFilter {
            dim: "source_ip".into(),
            values: vec![a.into()],
        }]
    };
    assert_eq!(
        w.rollup_total(Rollup::SourceDaily, window, src("203.0.113.7"))
            .await,
        5
    );

    let report = w.jobs().erase_source(request.id).await.unwrap();
    assert_eq!(report.events_deleted, 7, "{report:?}");
    assert_eq!(report.objects_deleted, 1);
    assert_eq!(report.objects_held, 1);
    assert_eq!(report.token_trips_deleted, 1);
    assert_eq!(report.rollup_addresses, 2);
    let block = Filter::Cidr {
        column: "source_ip".into(),
        value: "203.0.113.0/28".into(),
    };
    assert_eq!(
        w.count(window, block.clone()).await,
        2,
        "held event and held session remain"
    );
    assert_eq!(w.count(window, Filter::All).await, 4);
    assert_eq!(
        w.rollup_total(Rollup::SourceDaily, window, src("203.0.113.7"))
            .await,
        0
    );
    assert_eq!(
        w.rollup_total(Rollup::SourceDaily, window, src("203.0.113.8"))
            .await,
        0
    );
    assert_eq!(
        w.rollup_total(Rollup::SourceDaily, window, src("198.51.100.1"))
            .await,
        2
    );
    let digest = |r: &ObjectRecord| rsh_core::Sha256Digest::parse(&r.sha256).unwrap();
    assert!(!w.captures.exists(&digest(&gone)).await.unwrap());
    assert!(w.captures.exists(&digest(&kept)).await.unwrap());
    assert!(w.captures.exists(&digest(&other)).await.unwrap());
    assert!(w.state.get::<TokenTrip>(trip.id).await.unwrap().is_none());
    let stored = w
        .state
        .get::<ErasureRequest>(request.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.record.status, ErasureStatus::Completed);
    assert_eq!(stored.record.report["events_deleted"], 7);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "erasure.execute")
    );

    let again = w.jobs().erase_source(request.id).await.unwrap();
    assert_eq!(again.events_deleted, 0);
    assert_eq!(again.objects_deleted, 0);
    assert_eq!(again.objects_held, 1);
    assert!(w.state.verify_audit().await.unwrap().broken.is_none());
}

/// Alerts naming an erased address only in an unusual notation are found and rewritten.
#[tokio::test]
async fn erasure_finds_addresses_written_in_other_notations() {
    let w = World::new();
    let now = w.now();
    let net = |s: &str| s.parse::<ipnet::IpNet>().unwrap();
    let texts = [
        "scan from 203.000.113.005",
        "callback ::ffff:cb00:7105 seen",
        "GET /?url=http%3A%2F%2F203%2E0%2E113%2E5%2F",
        "digits %32%30%33.%30.%31%31%33.%35",
    ];
    let unrelated = "from 203.000.113.205 and 198.51.100.113, 50% off";
    let mut alerts = Vec::new();
    let mut details = Vec::new();
    for title in texts.iter().chain([&unrelated]) {
        let alert = Alert {
            id: Id::generate(w.env.as_ref()),
            rule: "r".into(),
            severity: Severity::Medium,
            status: AlertStatus::Open,
            title: (*title).into(),
            summary: None,
            source_ip: None,
            session_id: None,
            actor_id: None,
            case_id: None,
            first_seen: now,
            last_seen: now,
            occurrences: 1,
            assignee: None,
        };
        w.state.create(ACTOR, &alert).await.unwrap();
        alerts.push(alert);
        let detail = AlertDetails {
            id: Id::generate(w.env.as_ref()),
            rule: "r".into(),
            title: "t".into(),
            severity: Severity::Medium,
            status: "open".into(),
            raised_at: now,
            last_seen: now,
            occurrences: 1,
            sessions: Vec::new(),
            decoy_id: None,
            decoys: Vec::new(),
            source_ip: None,
            sources: Vec::new(),
            actor_id: None,
            actors: Vec::new(),
            reasons: vec![(*title).into()],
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
            sessions_cut: None,
        };
        w.state.create(ACTOR, &detail).await.unwrap();
        details.push(detail);
    }
    let request = ErasureRequest {
        id: Id::generate(w.env.as_ref()),
        subject: net("203.0.113.0/28"),
        requested_by: None,
        reason: "data subject request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::json!({}),
        completed_at: None,
    };
    w.state.create(ACTOR, &request).await.unwrap();
    let report = w.jobs().erase_source(request.id).await.unwrap();
    assert_eq!(report.alerts_rewritten, 4, "{report:?}");
    assert_eq!(report.alert_details_rewritten, 4, "{report:?}");
    for (i, (a, d)) in alerts.iter().zip(&details).enumerate() {
        let a = w.state.get::<Alert>(a.id).await.unwrap().unwrap().record;
        let d = w
            .state
            .get::<AlertDetails>(d.id)
            .await
            .unwrap()
            .unwrap()
            .record;
        if i < texts.len() {
            for t in [&a.title, &d.reasons[0]] {
                assert!(t.contains("[erased]"), "{t}");
                assert!(!t.contains("7105") && !t.contains("113"), "{t}");
            }
        } else {
            assert_eq!(
                (a.title.as_str(), d.reasons[0].as_str()),
                (unrelated, unrelated)
            );
        }
    }
}

#[tokio::test]
async fn expiry_spares_the_evidence_of_cases_on_legal_hold() {
    let w = World::new();
    let session = |mut e: Event, id: &str| {
        e.rshoney.session = Some(SessionBlock {
            id: Some(id.into()),
            ..Default::default()
        });
        e
    };
    w.insert(&[
        session(credential(w.ago(100), "held-cred", "root"), "held-session"),
        credential(w.ago(100), "free-cred", "root"),
        session(
            event(w.ago(400), Dataset::Http, "in-session", "203.0.113.1"),
            "held-session",
        ),
        event(w.ago(400), Dataset::Http, "named", "203.0.113.2"),
        event(w.ago(400), Dataset::Http, "gone", "203.0.113.3"),
    ])
    .await;
    // A closed case that is not on hold holds nothing.
    w.case_of(
        CaseStatus::Closed,
        false,
        None,
        &[(CaseItemKind::Event, "free-cred".into())],
    )
    .await;
    w.case(
        true,
        &[
            (CaseItemKind::Session, "held-session".into()),
            (CaseItemKind::Event, "named".into()),
        ],
    )
    .await;

    let window = TimeRange::new(w.ago(401), w.ago(2));
    let report = w.jobs().expire_credentials().await.unwrap();
    assert_eq!(report.events_deleted, 1, "only the attempt nobody holds");
    let report = w.jobs().downsample(0).await.unwrap();
    assert_eq!(report.events_expired, 1, "only the event nobody holds");
    let left = w.count(window, Filter::All).await;
    assert_eq!(left, 3, "the held session and the named event stay");
}

fn in_session(mut e: Event, id: &str) -> Event {
    e.rshoney.session = Some(SessionBlock {
        id: Some(id.into()),
        ..Default::default()
    });
    e
}

#[tokio::test]
async fn retention_keeps_the_evidence_of_a_case_for_its_life_and_its_legal_period() {
    let w = World::new();
    let old = |id: &str| event(w.ago(400), Dataset::Http, id, "203.0.113.1");
    w.insert(&[
        old("open"),
        old("investigating"),
        old("closed"),
        old("kept-until"),
        old("period-over"),
        old("nobody"),
    ])
    .await;
    let item = |id: &str| [(CaseItemKind::Event, id.to_owned())];
    w.case(false, &item("open")).await;
    w.case_of(
        CaseStatus::Investigating,
        false,
        None,
        &item("investigating"),
    )
    .await;
    w.case_of(CaseStatus::Closed, false, None, &item("closed"))
        .await;
    let later = w.state.now().checked_add(Duration::from_secs(86_400));
    w.case_of(CaseStatus::Closed, false, later, &item("kept-until"))
        .await;
    let earlier = Some(w.ago(1));
    w.case_of(CaseStatus::Closed, false, earlier, &item("period-over"))
        .await;

    let report = w.jobs().downsample(0).await.unwrap();
    assert_eq!(report.events_expired, 3, "closed, period over, nobody's");
    let left = w
        .count(TimeRange::new(w.ago(401), w.ago(2)), Filter::All)
        .await;
    assert_eq!(left, 3);
}

#[tokio::test]
async fn an_alert_item_spares_the_events_and_captures_of_its_sessions() {
    let w = World::new();
    w.insert(&[
        in_session(event(w.ago(400), Dataset::Ssh, "a", "203.0.113.1"), "ses-a"),
        in_session(event(w.ago(400), Dataset::Ssh, "b", "203.0.113.2"), "ses-b"),
        event(w.ago(400), Dataset::Http, "gone", "203.0.113.3"),
    ])
    .await;
    let capture = w
        .object(ObjectKind::Capture, b"the alert's capture", |r| {
            r.session_id = Some("ses-b".into());
        })
        .await;
    let id = Id::generate(w.env.as_ref());
    let now = w.state.now();
    w.state
        .create(
            ACTOR,
            &AlertDetails {
                id,
                rule: "r".into(),
                title: "t".into(),
                severity: Severity::High,
                status: "open".into(),
                raised_at: now,
                last_seen: now,
                occurrences: 2,
                sessions: vec!["ses-a".into(), "ses-b".into()],
                decoy_id: None,
                decoys: Vec::new(),
                source_ip: None,
                sources: Vec::new(),
                actor_id: None,
                actors: Vec::new(),
                reasons: Vec::new(),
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
                sessions_cut: None,
            },
        )
        .await
        .unwrap();
    let case = w.case(true, &[(CaseItemKind::Alert, id.to_string())]).await;

    let report = w.jobs().downsample(0).await.unwrap();
    assert_eq!(report.events_expired, 1, "only the event of no session");
    let held = w.jobs().set_case_legal_hold(case.id, true).await.unwrap();
    assert_eq!(held.records_updated, 1, "{held:?}");
    let digest = rsh_core::Sha256Digest::parse(&capture.sha256).unwrap();
    assert!(w.captures.legal_hold(&digest).await.unwrap());

    // Attached to a case at all, the capture outlives its own period.
    w.env.advance(Duration::from_secs(40 * 86_400));
    w.jobs().set_case_legal_hold(case.id, false).await.unwrap();
    let report = w.jobs().expire_captures().await.unwrap();
    assert_eq!((report.deleted, report.kept_case), (0, 1), "{report:?}");
}

#[tokio::test]
async fn a_file_item_spares_the_events_about_that_file() {
    let w = World::new();
    let sha = "ab".repeat(32);
    let mut about = event(w.ago(400), Dataset::Http, "upload", "203.0.113.1");
    about.file =
        Some(serde_json::from_value(serde_json::json!({"hash": {"sha256": sha}})).unwrap());
    w.insert(&[
        about,
        event(w.ago(400), Dataset::Http, "gone", "203.0.113.3"),
    ])
    .await;
    w.case(false, &[(CaseItemKind::Object, sha.clone())]).await;
    let report = w.jobs().downsample(0).await.unwrap();
    assert_eq!(report.events_expired, 1, "only the event about no file");
}

#[tokio::test]
async fn legal_hold_propagates_to_objects() {
    let w = World::new();
    let obj = w.object(ObjectKind::Capture, b"evidence", |_| {}).await;
    let session_obj = w
        .object(ObjectKind::Sample, b"sample from the session", |r| {
            r.session_id = Some("ses-7".into())
        })
        .await;
    let a = w
        .case(
            false,
            &[
                (CaseItemKind::Object, obj.sha256.clone()),
                (CaseItemKind::Session, "ses-7".into()),
            ],
        )
        .await;
    let b = w
        .case(false, &[(CaseItemKind::Object, obj.sha256.clone())])
        .await;
    let digest = |r: &ObjectRecord| rsh_core::Sha256Digest::parse(&r.sha256).unwrap();

    let r = w.jobs().set_case_legal_hold(a.id, true).await.unwrap();
    assert_eq!(r.records_updated, 2, "{r:?}");
    assert_eq!(r.storage_holds_applied, 2);
    assert!(w.captures.legal_hold(&digest(&obj)).await.unwrap());
    assert!(w.samples.legal_hold(&digest(&session_obj)).await.unwrap());
    let rec = w.state.get::<ObjectRecord>(obj.id).await.unwrap().unwrap();
    assert!(rec.record.legal_hold);
    assert!(
        w.state
            .get::<Case>(a.id)
            .await
            .unwrap()
            .unwrap()
            .record
            .legal_hold
    );
    // Idempotent.
    let again = w.jobs().set_case_legal_hold(a.id, true).await.unwrap();
    assert_eq!(again.records_updated, 0);

    // A second held case keeps the shared object held when the first is released.
    w.jobs().set_case_legal_hold(b.id, true).await.unwrap();
    let r = w.jobs().set_case_legal_hold(a.id, false).await.unwrap();
    assert_eq!(
        r.records_updated, 1,
        "only the session object is released: {r:?}"
    );
    assert!(w.captures.legal_hold(&digest(&obj)).await.unwrap());
    assert!(!w.samples.legal_hold(&digest(&session_obj)).await.unwrap());
    w.jobs().set_case_legal_hold(b.id, false).await.unwrap();
    assert!(!w.captures.legal_hold(&digest(&obj)).await.unwrap());
    assert!(w.captures.delete(&digest(&obj)).await.unwrap());
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "case.legal_hold")
    );
}

/// An alert with its details, linked to `case` by one of them only: the alert names the
/// case, the case names nothing. The alert page writes the details; the row has a column for
/// other writers.
async fn linked_alert(w: &World, case: &Case, sessions: &[&str], on_row: bool) {
    let id = Id::generate(w.env.as_ref());
    let now = w.state.now();
    let alert = Alert {
        id,
        rule: "r".into(),
        severity: Severity::High,
        status: AlertStatus::Open,
        title: "t".into(),
        summary: None,
        source_ip: None,
        session_id: sessions.first().map(|s| (*s).to_owned()),
        actor_id: None,
        case_id: on_row.then_some(case.id),
        first_seen: now,
        last_seen: now,
        occurrences: 1,
        assignee: None,
    };
    w.state.create(ACTOR, &alert).await.unwrap();
    w.state
        .create(
            ACTOR,
            &AlertDetails {
                id,
                rule: "r".into(),
                title: "t".into(),
                severity: Severity::High,
                status: "open".into(),
                raised_at: now,
                last_seen: now,
                occurrences: 1,
                sessions: sessions.iter().skip(1).map(|s| (*s).to_owned()).collect(),
                decoy_id: None,
                decoys: Vec::new(),
                source_ip: None,
                sources: Vec::new(),
                actor_id: None,
                actors: Vec::new(),
                reasons: Vec::new(),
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
                case_id: (!on_row).then(|| case.id.to_string()),
                suppressed_by: None,
                sessions_total: None,
                sessions_cut: None,
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn an_alert_linked_from_the_alert_page_is_evidence_of_its_case() {
    let w = World::new();
    w.insert(&[
        in_session(event(w.ago(400), Dataset::Ssh, "a", "203.0.113.1"), "ses-a"),
        in_session(event(w.ago(400), Dataset::Ssh, "b", "203.0.113.2"), "ses-b"),
        in_session(event(w.ago(400), Dataset::Ssh, "c", "203.0.113.4"), "ses-c"),
        event(w.ago(400), Dataset::Http, "gone", "203.0.113.3"),
    ])
    .await;
    let capture = w
        .object(ObjectKind::Capture, b"the linked alert's capture", |r| {
            r.session_id = Some("ses-b".into());
        })
        .await;
    // On legal hold, with no item of its own.
    let case = w.case(true, &[]).await;
    linked_alert(&w, &case, &["ses-a", "ses-b"], false).await;
    linked_alert(&w, &case, &["ses-c"], true).await;

    let report = w.jobs().downsample(0).await.unwrap();
    assert_eq!(report.events_expired, 1, "only the event of no session");
    let held = w.jobs().set_case_legal_hold(case.id, true).await.unwrap();
    assert_eq!(held.records_updated, 1, "{held:?}");
    let digest = rsh_core::Sha256Digest::parse(&capture.sha256).unwrap();
    assert!(w.captures.legal_hold(&digest).await.unwrap());

    w.env.advance(Duration::from_secs(40 * 86_400));
    w.jobs().set_case_legal_hold(case.id, false).await.unwrap();
    let report = w.jobs().expire_captures().await.unwrap();
    assert_eq!((report.deleted, report.kept_case), (0, 1), "{report:?}");
}

#[tokio::test]
async fn a_closed_case_with_no_date_of_its_own_keeps_its_evidence_for_the_legal_period() {
    let w = World::new();
    w.insert(&[
        event(w.ago(400), Dataset::Http, "recent", "203.0.113.1"),
        event(w.ago(400), Dataset::Http, "long-ago", "203.0.113.2"),
    ])
    .await;
    for (name, closed) in [("recent", w.ago(10)), ("long-ago", w.ago(396))] {
        let case = w
            .case_of(
                CaseStatus::Closed,
                false,
                None,
                &[(CaseItemKind::Event, name.into())],
            )
            .await;
        let stored = w.state.get::<Case>(case.id).await.unwrap().unwrap();
        let mut record = stored.record.clone();
        record.closed_at = Some(closed);
        w.state
            .update(ACTOR, &record, stored.meta.revision)
            .await
            .unwrap();
    }
    let report = w.jobs().downsample(0).await.unwrap();
    assert_eq!(report.events_expired, 1, "only the case past its period");
}

#[tokio::test]
async fn the_preview_counts_what_the_jobs_then_delete() {
    let w = World::new();
    w.insert(&[
        in_session(credential(w.ago(100), "held-cred", "root"), "held"),
        credential(w.ago(100), "cred", "root"),
        // Past the total period as well: counted once.
        credential(w.ago(400), "ancient-cred", "root"),
        event(w.ago(400), Dataset::Http, "old", "203.0.113.3"),
        {
            let mut e = event(w.ago(40), Dataset::Http, "internal", "203.0.113.4");
            e.rshoney.decoy = Some(DecoyBlock {
                exposure: Some(ExposureClass::Internal),
                ..DecoyBlock::default()
            });
            e
        },
        event(w.ago(10), Dataset::Http, "recent", "203.0.113.5"),
    ])
    .await;
    w.object(ObjectKind::Capture, b"an old capture", |_| {})
        .await;
    w.object(ObjectKind::Capture, b"an old capture of the case", |r| {
        r.session_id = Some("held".into());
    })
    .await;
    w.env.advance(Duration::from_secs(31 * 86_400));
    w.case(false, &[(CaseItemKind::Session, "held".into())])
        .await;

    let preview = w.jobs().expiry_preview().await.unwrap();
    assert_eq!((preview.events, preview.captures), (4, 1), "{preview:?}");
    // Counting deletes nothing.
    assert_eq!(w.jobs().expiry_preview().await.unwrap(), preview);

    let credentials = w.jobs().expire_credentials().await.unwrap();
    let events = w.jobs().downsample(0).await.unwrap();
    let captures = w.jobs().expire_captures().await.unwrap();
    assert_eq!(
        credentials.events_deleted + events.events_expired + events.internal_events_expired,
        preview.events
    );
    assert_eq!(captures.deleted, preview.captures);
    let after = w.jobs().expiry_preview().await.unwrap();
    assert_eq!((after.events, after.captures), (0, 0), "{after:?}");
}

fn old(w: &World, id: &str, session: &str) -> Event {
    in_session(event(w.ago(400), Dataset::Http, id, "203.0.113.1"), session)
}

async fn left(w: &World) -> u64 {
    w.count(TimeRange::new(w.ago(403), w.ago(5)), Filter::All)
        .await
}

#[tokio::test]
async fn a_delete_under_way_spares_what_is_protected_before_it_runs() {
    let w = World::new();
    w.insert(&[old(&w, "a", "ses-a"), old(&w, "b", "ses-b")])
        .await;
    // Sent, and waiting behind a busy store.
    w.events.stall_deletes(true);
    let days = w.jobs().expired_days(EventClass::Everything).await.unwrap();
    assert_eq!(days.len(), 1);
    let taken = w
        .jobs()
        .delete_expired_day(EventClass::Everything, days[0])
        .await
        .unwrap();
    assert_eq!(taken, 2);
    assert_eq!(w.events.pending_deletes().await.unwrap(), 1);
    // A case is recorded and protected meanwhile: the delete, run later, spares it.
    let case = w
        .case(true, &[(CaseItemKind::Session, "ses-a".into())])
        .await;
    w.jobs().protect_case(case.id).await.unwrap();
    w.events.stall_deletes(false);
    assert_eq!(left(&w).await, 1, "the held session stays");
}

/// Lets one delete through, gives way before the next one, then lets all of them through.
struct GivesWayOnce(std::sync::atomic::AtomicUsize);

impl rsh_store::jobs::StepGate for GivesWayOnce {
    fn before_delete(&self, _: Duration) -> rsh_base::BoxFuture<'_, rsh_store::StoreResult<bool>> {
        let asked = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { Ok(asked != 1) })
    }
}

#[tokio::test]
async fn a_page_of_captures_left_part_way_is_counted_once() {
    let w = World::new();
    // Listed in the order they were stored: the kept one before the step gives way.
    let kept = w.object(ObjectKind::Capture, b"in a case", |_| {}).await;
    w.env.advance(Duration::from_secs(1));
    w.object(ObjectKind::Capture, b"first", |_| {}).await;
    w.env.advance(Duration::from_secs(1));
    w.object(ObjectKind::Capture, b"second", |_| {}).await;
    w.case(false, &[(CaseItemKind::Object, kept.sha256.clone())])
        .await;
    w.env.advance(Duration::from_secs(31 * 86_400));

    let gate = GivesWayOnce(std::sync::atomic::AtomicUsize::new(0));
    let jobs = w.jobs();
    let mut walk = jobs.capture_walk();
    let mut steps = 0;
    while !walk.done() {
        jobs.expire_captures_step(&mut walk, false, Some(&gate))
            .await
            .unwrap();
        steps += 1;
    }
    let report = &walk.report;
    assert_eq!(steps, 2, "{report:?}");
    assert_eq!(
        (report.examined, report.deleted, report.kept_case),
        (3, 2, 1),
        "{report:?}"
    );
}

#[tokio::test]
async fn a_capture_that_cannot_be_deleted_does_not_stop_the_others() {
    let w = World::new();
    let stuck = w.object(ObjectKind::Capture, b"stuck", |_| {}).await;
    w.env.advance(Duration::from_secs(1));
    w.object(ObjectKind::Capture, b"after it", |_| {}).await;
    w.env.advance(Duration::from_secs(31 * 86_400));
    w.captures
        .refuse_delete(rsh_core::digest::Sha256Digest::parse(&stuck.sha256).unwrap());

    let report = w.jobs().expire_captures().await.unwrap();
    assert_eq!((report.deleted, report.failed), (1, 1), "{report:?}");
    assert!(report.failures[0].contains(&stuck.sha256), "{report:?}");
}

#[tokio::test]
async fn an_erasure_whose_delete_is_stopped_says_so_on_its_request() {
    let w = World::new();
    w.insert(&[event(w.ago(1), Dataset::Http, "a", "203.0.113.7")])
        .await;
    let request = ErasureRequest {
        id: Id::generate(w.env.as_ref()),
        subject: "203.0.113.0/28".parse().unwrap(),
        requested_by: None,
        reason: "data subject request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::json!({}),
        completed_at: None,
    };
    w.state.create(ACTOR, &request).await.unwrap();
    w.events.stall_deletes(true);
    w.jobs().erase_source(request.id).await.unwrap_err();
    let stored = w.state.get::<ErasureRequest>(request.id).await.unwrap();
    let stored = stored.unwrap().record;
    assert_eq!(stored.status, ErasureStatus::Failed);
    let why = stored.report["error"].as_str().unwrap();
    assert!(why.contains("stopped"), "{why}");
    // Its set is gone: a delete sparing it has nothing to read, and takes nothing.
    w.events.stall_deletes(false);
    let spare = Spare {
        scope: RefScope::Erasure(request.id.to_string()),
        since: w.events.reference_mark().await.unwrap(),
    };
    let all = DeleteRequest {
        range: TimeRange::new(w.ago(3), w.now()),
        filter: Filter::All,
    };
    w.events.count_sparing(&all, &spare).await.unwrap_err();
    // It can be run again.
    w.jobs().erase_source(request.id).await.unwrap();
    let stored = w.state.get::<ErasureRequest>(request.id).await.unwrap();
    let stored = stored.unwrap().record;
    assert_eq!(stored.status, ErasureStatus::Completed);
    assert!(stored.report.get("error").is_none());
    assert_eq!(left(&w).await, 0);
}

#[tokio::test]
async fn a_step_stopped_before_it_ran_deletes_nothing() {
    let w = World::new();
    w.insert(&[old(&w, "a", "ses-a")]).await;
    w.events.stall_deletes(true);
    let days = w.jobs().expired_days(EventClass::Everything).await.unwrap();
    w.jobs()
        .delete_expired_day(EventClass::Everything, days[0])
        .await
        .unwrap();
    w.events.cancel_deletes().await.unwrap();
    w.events.stall_deletes(false);
    assert_eq!(left(&w).await, 1);
}

#[tokio::test]
async fn each_day_is_one_step() {
    let w = World::new();
    w.insert(&[
        event(w.ago(400), Dataset::Http, "a", "203.0.113.1"),
        event(w.ago(401), Dataset::Http, "b", "203.0.113.1"),
        event(w.ago(402), Dataset::Http, "c", "203.0.113.1"),
        event(w.ago(1), Dataset::Http, "young", "203.0.113.1"),
    ])
    .await;
    let days = w.jobs().expired_days(EventClass::Everything).await.unwrap();
    assert_eq!(days.len(), 3, "{days:?}");
    for (i, day) in days.iter().enumerate() {
        let taken = w
            .jobs()
            .delete_expired_day(EventClass::Everything, *day)
            .await
            .unwrap();
        assert_eq!(taken, 1);
        assert_eq!(w.events.len(), 3 - i);
    }
}

/// An alert whose list was cut: it names one session of `sessions` from one source, under a
/// deduplication key over `parts`.
async fn cut_alert(w: &World, parts: &[&str]) -> Id<rsh_core::ids::kind::Alert> {
    let id = Id::generate(w.env.as_ref());
    let source: IpAddr = "203.0.113.1".parse().unwrap();
    w.state
        .create(
            ACTOR,
            &AlertDetails {
                id,
                rule: "r".into(),
                title: "t".into(),
                severity: Severity::High,
                status: "open".into(),
                raised_at: w.ago(401),
                last_seen: w.ago(399),
                occurrences: 1,
                sessions: vec!["ses-listed".into()],
                decoy_id: None,
                decoys: Vec::new(),
                source_ip: Some(source),
                sources: vec!["203.0.113.1".into()],
                actor_id: None,
                actors: Vec::new(),
                reasons: Vec::new(),
                dedup_key: Some(format!("r/{}", alert_key_digest(parts))),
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
                sessions_total: Some(3),
                sessions_cut: Some(true),
            },
        )
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn the_sessions_a_cut_alert_leaves_out_are_found_by_its_grouping() {
    let w = World::new();
    w.insert(&[
        old(&w, "a", "ses-listed"),
        old(&w, "b", "ses-left-out"),
        in_session(
            event(w.ago(400), Dataset::Http, "c", "203.0.113.2"),
            "ses-other-source",
        ),
    ])
    .await;
    let alert = cut_alert(&w, &["203.0.113.1"]).await;
    let of_alert = w.jobs().alert_sessions(alert).await.unwrap();
    assert!(of_alert.complete, "{of_alert:?}");
    assert_eq!(of_alert.total, 2);
    assert!(of_alert.sessions.contains("ses-left-out"));
    w.case(false, &[(CaseItemKind::Alert, alert.to_string())])
        .await;
    let report = w.jobs().downsample(0).await.unwrap();
    assert_eq!(report.events_expired, 1, "only the other source's event");
    assert_eq!(left(&w).await, 2);
}

#[tokio::test]
async fn a_cut_alert_grouped_by_something_else_says_it_is_incomplete() {
    let w = World::new();
    w.insert(&[old(&w, "a", "ses-listed"), old(&w, "b", "ses-left-out")])
        .await;
    let alert = cut_alert(&w, &["some-finding", "203.0.113.1"]).await;
    let of_alert = w.jobs().alert_sessions(alert).await.unwrap();
    assert!(!of_alert.complete);
    assert_eq!(of_alert.total, 3, "what the engine counted");
    assert_eq!(of_alert.sessions.len(), 1);
}

#[tokio::test]
async fn a_count_changes_nothing_a_delete_under_way_reads() {
    let w = World::new();
    w.insert(&[old(&w, "a", "ses-a")]).await;
    let case = w
        .case(true, &[(CaseItemKind::Session, "ses-a".into())])
        .await;
    w.events.stall_deletes(true);
    // A delete of what no case holds: none here, but the set it reads is written.
    assert!(
        w.jobs()
            .expired_days(EventClass::Everything)
            .await
            .unwrap()
            .is_empty()
    );
    w.jobs().set_case_legal_hold(case.id, false).await.unwrap();
    assert_eq!(w.jobs().expiry_preview().await.unwrap().events, 0);
}
