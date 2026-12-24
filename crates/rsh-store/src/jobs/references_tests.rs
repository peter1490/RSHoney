//! Reference sets larger than what is kept in memory ([`SPILL_AT`] is 4 here), written to the
//! events store in parts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, TestEnv};
use rsh_core::event::{Dataset, Endpoint, Event, SessionBlock};
use rsh_core::ids::Id;
use rsh_core::ports::ObjectStore as _;
use rsh_core::{Severity, Timestamp};

use super::*;
use crate::config::QueryLimits;
use crate::events::{EventBatch, MemoryEventStore, SearchQuery};
use crate::objects::MemoryObjects;
use crate::state::MemoryStateStore;
use crate::state::model::{CaseStatus, ErasureRequest, ErasureStatus};

struct World {
    env: Arc<TestEnv>,
    events: MemoryEventStore,
    state: MemoryStateStore,
    objects: MemoryObjects,
    policy: RetentionPolicy,
}

impl World {
    fn new() -> Self {
        let env = Arc::new(TestEnv::default());
        let dyn_env: Arc<dyn Env> = env.clone();
        Self {
            events: MemoryEventStore::new(dyn_env.clone(), QueryLimits::default(), 10_000),
            state: MemoryStateStore::new(dyn_env.clone()),
            objects: MemoryObjects::new(dyn_env),
            policy: RetentionPolicy::default(),
            env,
        }
    }

    fn jobs(&self) -> Jobs<'_> {
        Jobs {
            events: &self.events,
            state: &self.state,
            objects: Buckets::new().with(ObjectKind::Artifact, &self.objects),
            policy: &self.policy,
            actor: "system:retention",
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    fn event(&self, id: &str, days_ago: u64, src: &str, session: Option<&str>) -> Event {
        let at = self
            .now()
            .checked_sub(Duration::from_secs(days_ago * 86_400))
            .unwrap();
        let mut e = Event::new(at, Dataset::Http);
        e.event.id = Some(id.to_owned());
        e.source = Some(Endpoint {
            ip: Some(src.parse::<IpAddr>().unwrap()),
            ..Default::default()
        });
        e.rshoney.session = session.map(|s| SessionBlock {
            id: Some(s.to_owned()),
            ..Default::default()
        });
        e
    }

    async fn insert(&self, events: &[Event]) {
        let (batch, rejected) = EventBatch::from_events(events, 1 << 20);
        assert!(rejected.is_empty(), "{rejected:?}");
        self.events.insert(&batch).await.unwrap();
    }

    async fn left(&self) -> Vec<String> {
        let range = TimeRange::new(
            self.now()
                .checked_sub(Duration::from_secs(398 * 86_400))
                .unwrap(),
            self.now().checked_add(Duration::from_secs(86_400)).unwrap(),
        );
        let q = SearchQuery::new(range, Filter::All, 1_000);
        let mut ids: Vec<String> = self
            .events
            .search(&q)
            .await
            .unwrap()
            .rows
            .into_iter()
            .filter_map(|r| match r.row.get("event_id") {
                Some(FlatValue::String(s)) => Some(s.clone()),
                _ => None,
            })
            .collect();
        ids.sort();
        ids
    }

    async fn case(&self, items: &[(CaseItemKind, String)]) -> Case {
        let case = Case {
            id: Id::generate(self.env.as_ref()),
            title: "incident".into(),
            status: CaseStatus::Open,
            severity: Severity::High,
            summary: None,
            assignee: None,
            legal_hold: true,
            closed_at: None,
            retain_until: None,
        };
        self.state.create("a", &case).await.unwrap();
        for (kind, r) in items {
            let item = CaseItem {
                id: Id::generate(self.env.as_ref()),
                case_id: case.id,
                item_kind: *kind,
                item_ref: r.clone(),
                note: None,
                sha256: None,
                added_by: None,
            };
            self.state.create("a", &item).await.unwrap();
        }
        case
    }

    /// Events `e-0` .. `e-29` of the address and two sessions; a case holding the first
    /// eleven, three keys and one session.
    async fn held(&self, src: &str) -> (Case, Vec<String>) {
        let mut events: Vec<Event> = (0..30)
            .map(|i| self.event(&format!("e-{i:02}"), 100, src, None))
            .collect();
        events.push(self.event("in-held", 100, src, Some("s-held")));
        events.push(self.event("in-free", 100, src, Some("s-free")));
        self.insert(&events).await;
        let mut items: Vec<(CaseItemKind, String)> = (0..11)
            .map(|i| (CaseItemKind::Event, format!("e-{i:02}")))
            .collect();
        items.extend((0..3).map(|i| (CaseItemKind::Event, format!("h:{i:032}"))));
        items.push((CaseItemKind::Session, "s-held".into()));
        let case = self.case(&items).await;
        let mut kept: Vec<String> = (0..11).map(|i| format!("e-{i:02}")).collect();
        kept.push("in-held".into());
        (case, kept)
    }
}

#[tokio::test]
async fn an_erasure_spares_a_set_written_in_parts() {
    let w = World::new();
    let (_, kept) = w.held("203.0.113.5").await;
    let request = ErasureRequest {
        id: Id::generate(w.env.as_ref()),
        subject: "203.0.113.5/32".parse().unwrap(),
        requested_by: None,
        reason: "request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::json!({}),
        completed_at: None,
    };
    w.state.create("a", &request).await.unwrap();
    let report = w.jobs().erase_source(request.id).await.unwrap();
    assert_eq!(w.left().await, kept);
    assert_eq!(report.events_deleted, 20);
    assert_eq!(report.held_event_ids, 11);
    assert_eq!(report.held_content_keys, 3);
    assert_eq!(report.held_sessions, 1);
    // The request's set is gone: a delete sent with it takes nothing.
    let spare = Spare {
        scope: RefScope::Erasure(request.id.to_string()),
        since: w.events.reference_mark().await.unwrap(),
    };
    assert!(
        w.events
            .count_sparing(&delete_all(&w), &spare)
            .await
            .is_err()
    );
}

fn delete_all(w: &World) -> DeleteRequest {
    DeleteRequest {
        range: TimeRange::new(min_timestamp(), w.now()),
        filter: Filter::All,
    }
}

#[tokio::test]
async fn expiry_and_protection_go_through_sets_written_in_parts() {
    let w = World::new();
    let (case, kept) = w.held("198.51.100.1").await;
    // Retention writes its set in parts and spares what it names.
    let since = w.events.reference_mark().await.unwrap();
    let held = w
        .jobs()
        .refs(Scope::Retention, Sink::Set(&RefScope::Retention))
        .await
        .unwrap();
    assert_eq!((held.event_ids(), held.keys()), (11, 3));
    assert!(held.references.event_ids.len() < SPILL_AT);
    let spare = Spare {
        scope: RefScope::Retention,
        since,
    };
    assert_eq!(
        w.events
            .count_sparing(&delete_all(&w), &spare)
            .await
            .unwrap(),
        20
    );
    // Written again, smaller, in one piece: the parts are replaced.
    let other = w.case(&[(CaseItemKind::Event, "e-29".into())]).await;
    w.jobs()
        .refs(Scope::One(other.id), Sink::Set(&RefScope::Retention))
        .await
        .unwrap();
    assert_eq!(
        w.events
            .count_sparing(&delete_all(&w), &spare)
            .await
            .unwrap(),
        31
    );
    // Protection adds to what every delete with an older mark spares.
    w.jobs().protect_case(case.id).await.unwrap();
    let deleted = w
        .events
        .delete_sparing(&delete_all(&w), &spare)
        .await
        .unwrap();
    assert_eq!(deleted, 19);
    let mut expected = kept.clone();
    expected.push("e-29".into());
    expected.sort();
    assert_eq!(w.left().await, expected);
}

#[tokio::test]
async fn a_part_of_another_set_is_not_sealed() {
    let w = World::new();
    let scope = RefScope::Retention;
    let set = w.events.open_references(&scope).await.unwrap();
    let mut references = References::default();
    references.event_ids.insert("e-1".into());
    w.events
        .append_references(&scope, set, &references)
        .await
        .unwrap();
    assert!(
        w.events
            .append_references(&RefScope::Preview, set, &references)
            .await
            .is_err()
    );
    // Fewer than were said to be there.
    assert!(w.events.seal_references(&scope, set, 2).await.is_err());
    let spare = Spare {
        scope,
        since: w.events.reference_mark().await.unwrap(),
    };
    assert!(
        w.events
            .count_sparing(&delete_all(&w), &spare)
            .await
            .is_err()
    );
}

/// Far more held sessions and digests than are kept in memory: every pass asks the stored
/// set, and finds in it what it would have found in memory.
#[tokio::test]
async fn every_pass_asks_a_set_written_in_parts() {
    let w = World::new();
    let source: IpAddr = "203.0.113.5".parse().unwrap();
    let mut items: Vec<(CaseItemKind, String)> = (0..12)
        .map(|i| (CaseItemKind::Session, format!("s-{i:02}")))
        .collect();
    let mut digests = Vec::new();
    for i in 0..15 {
        let bytes = bytes::Bytes::from(format!("file {i}"));
        digests.push(w.objects.put(bytes).await.unwrap().sha256.to_hex());
    }
    // The first six files are named by the case itself.
    items.extend(
        digests[..6]
            .iter()
            .map(|d| (CaseItemKind::Object, d.clone())),
    );
    w.case(&items).await;

    // One finding a session: twelve held, three not.
    for i in 0..15 {
        let finding = FindingRow {
            id: Id::generate(w.env.as_ref()),
            record_key: format!("finding-{i}"),
            stage: "credentials".into(),
            kind: "reuse".into(),
            severity: Severity::Low,
            detected_at: w.now(),
            source_ip: Some(source),
            session_id: Some(format!("s-{i:02}")),
            decoy_id: None,
            event_key: None,
            summary: "seen".into(),
            detail: serde_json::json!({}),
        };
        w.state.create("a", &finding).await.unwrap();
    }
    // Files 6 to 11 are of held sessions, 12 to 14 of nothing that is held.
    for (i, sha256) in digests.iter().enumerate() {
        let object = ObjectRecord {
            id: Id::generate(w.env.as_ref()),
            kind: ObjectKind::Artifact,
            sha256: sha256.clone(),
            size: 6,
            session_id: Some(if i < 12 {
                format!("s-{i:02}")
            } else {
                format!("s-{}", i + 100)
            }),
            severity: Some(Severity::Low),
            flagged: false,
            legal_hold: false,
            source_ip: Some("203.0.113.5/32".parse().unwrap()),
        };
        w.state.create("a", &object).await.unwrap();
    }

    let request = ErasureRequest {
        id: Id::generate(w.env.as_ref()),
        subject: "203.0.113.5/32".parse().unwrap(),
        requested_by: None,
        reason: "request".into(),
        status: ErasureStatus::Pending,
        report: serde_json::json!({}),
        completed_at: None,
    };
    w.state.create("a", &request).await.unwrap();
    let report = w.jobs().erase_source(request.id).await.unwrap();
    assert_eq!(report.held_sessions, 12);
    assert_eq!((report.findings_deleted, report.findings_held), (3, 12));
    assert_eq!((report.objects_deleted, report.objects_held), (3, 12));
    let scope = RefScope::Erasure(request.id.to_string());
    assert!(
        w.events
            .referenced(&scope, RefKind::Session, &["s-00".to_owned()])
            .await
            .is_err(),
        "the set of the request is gone once it is run"
    );
}

/// A set that lost rows answers nothing: a missing value must not read as one nobody names.
#[tokio::test]
async fn a_set_that_is_not_whole_answers_nothing() {
    let w = World::new();
    let scope = RefScope::Retention;
    let mut references = References::default();
    references.sessions.extend((0..6).map(|i| format!("s-{i}")));
    w.events.set_references(&scope, &references).await.unwrap();
    let asked = ["s-1".to_owned(), "s-9".to_owned()];
    let named = w
        .events
        .referenced(&scope, RefKind::Session, &asked)
        .await
        .unwrap();
    assert_eq!(named.into_iter().collect::<Vec<_>>(), ["s-1"]);
    let page = w
        .events
        .referenced_page(&scope, RefKind::Session, Some("s-1"), 3)
        .await
        .unwrap();
    assert_eq!(page, ["s-2", "s-3", "s-4"]);
    w.events.lose_references();
    assert!(
        w.events
            .referenced(&scope, RefKind::Session, &asked)
            .await
            .is_err()
    );
    assert!(
        w.events
            .referenced_page(&scope, RefKind::Session, None, 3)
            .await
            .is_err()
    );
}

/// Sessions and file digests leave memory with the event ids: what stays is less than one
/// part, and the stored set answers for the rest.
#[tokio::test]
async fn sessions_and_digests_leave_memory_with_the_rest() {
    let w = World::new();
    let items: Vec<(CaseItemKind, String)> = (0..10)
        .map(|i| (CaseItemKind::Session, format!("s-{i}")))
        .chain((0..10).map(|i| (CaseItemKind::Object, format!("{i:064}"))))
        .collect();
    w.case(&items).await;
    let scope = RefScope::Erasure("parts".into());
    let held = w
        .jobs()
        .refs(Scope::LegalHold, Sink::Set(&scope))
        .await
        .unwrap();
    assert!(
        held.references.len() < SPILL_AT,
        "{}",
        held.references.len()
    );
    let names = held.names(&w.events, &scope);
    assert_eq!(names.count(RefKind::Session).await.unwrap(), 10);
    assert_eq!(names.count(RefKind::Sha256).await.unwrap(), 10);
    assert!(
        names
            .has(RefKind::Sha256, &format!("{:064}", 7))
            .await
            .unwrap()
    );
    assert!(!names.has(RefKind::Session, "s-10").await.unwrap());
}
