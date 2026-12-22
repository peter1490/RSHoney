//! The pipeline tables of rsh-store (migration 0003): session and visit summaries, findings,
//! source links and alert details, written idempotently under redelivery, and the
//! tenant-of-truth rule on alert details (an analyst's triage survives the pipeline, the
//! pipeline's updates survive an analyst's change).

use std::sync::Arc;

use rsh_base::{Env, TestEnv};
use rsh_core::ids::{Id, kind as core};
use rsh_core::{ExposureClass, Severity, Timestamp};
use rsh_store::StoreError;
use rsh_store::state::{
    AlertDetails, FindingRow, SessionRow, SourceLinkRow, StateStoreExt, VisitRow,
};
use rsh_workers::harness::TEST_START_UNIX_SECS;
use rsh_workers::records::{
    AlertAction, AlertRecord, AlertState, CloseReason, Derived, DerivedRecord, FindingRecord,
    FindingSubject, LinkRecord, SessionPhase, SessionRecord, VisitSummary,
};
use rsh_workers::sinks::DerivedStore;
use rsh_workers::sinks::store::{DocKind, StoreBackends, StoreSinkSettings, StoreSinks};
use rsh_workers::stages::sessionise::summary::new_summary;
use serde_json::json;

fn env(seed: u64) -> Arc<TestEnv> {
    Arc::new(TestEnv::new(TEST_START_UNIX_SECS, seed))
}

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(i64::try_from(TEST_START_UNIX_SECS).unwrap() + secs).unwrap()
}

fn direct(env: &Arc<TestEnv>) -> (StoreBackends, StoreSinks) {
    let backends = StoreBackends::memory(env.clone());
    let sinks = StoreSinks::build(&backends, env.clone(), &StoreSinkSettings::default()).unwrap();
    (backends, sinks)
}

fn session(id: &str, version: u64, exposure: Option<ExposureClass>) -> DerivedRecord {
    let mut s = new_summary(id, ts(0));
    s.version = version;
    s.last_seen = ts(i64::try_from(version).unwrap() * 10);
    s.decoy.id = Some("dcy_files01".into());
    s.decoy.exposure = exposure;
    s.source.ip = Some("198.51.100.20".into());
    s.protocols = vec!["smb".into()];
    s.usernames = vec!["admin".into(), "x\u{0}y".into()];
    s.paths = vec!["\\\\FILES01\\share' OR 1=1 --".into()];
    s.counts.credentials = version;
    DerivedRecord::Session(Box::new(SessionRecord {
        phase: SessionPhase::Updated,
        summary: s,
    }))
}

fn alert(id: &str, sessions: &[&str], severity: Severity, count: u64, last: i64) -> AlertRecord {
    let mut a = AlertRecord::new("internal-decoy-touched", severity, "Internal decoy", "dk");
    a.alert_id = Some(id.into());
    a.action = if count == 1 {
        AlertAction::Opened
    } else {
        AlertAction::Updated
    };
    a.count = count;
    a.first_seen = Some(ts(0));
    a.last_seen = Some(ts(last));
    a.sources = vec!["198.51.100.20".into()];
    a.sessions = sessions.iter().map(|s| (*s).to_owned()).collect();
    a.reasons = vec!["SMB session from a workstation".into()];
    a
}

async fn details(b: &StoreBackends) -> Vec<rsh_store::state::Versioned<AlertDetails>> {
    b.state.list_all::<AlertDetails>(vec![], 100).await.unwrap()
}

#[tokio::test]
async fn session_rows_follow_versions_and_take_alert_severity_in_any_order() {
    let env = env(31);
    let (b, sinks) = direct(&env);
    let sid = Id::<core::Session>::generate(env.as_ref() as &dyn Env).to_string();
    // The alert arrives before the session's summary.
    sinks
        .derived
        .write(&[Derived::published(
            "al/1",
            DerivedRecord::Alert(alert("alr_ONE", &[&sid], Severity::High, 1, 0)),
        )])
        .await
        .unwrap();
    let recs = [
        Derived::stored("s/2", session(&sid, 2, Some(ExposureClass::Internal))),
        Derived::stored("s/1", session(&sid, 1, None)),
    ];
    sinks.derived.write(&recs).await.unwrap();
    let rows = b.state.list_all::<SessionRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0].record;
    assert_eq!(row.id.to_string(), sid);
    assert_eq!(
        row.version, 2,
        "an older summary never replaces a newer one"
    );
    assert_eq!(row.severity, Some(Severity::High));
    assert_eq!(row.exposure, Some(ExposureClass::Internal));
    assert_eq!(row.credential_count, 2);
    assert_eq!(row.usernames, vec!["admin".to_owned(), "xy".to_owned()]);
    assert_eq!(row.paths, vec!["\\\\FILES01\\share' OR 1=1 --".to_owned()]);
    assert_eq!(row.source_ip, "198.51.100.20".parse().ok());
    let rev = rows[0].meta.revision;
    // Replays change nothing.
    sinks.derived.write(&recs).await.unwrap();
    let rows = b.state.list_all::<SessionRow>(vec![], 10).await.unwrap();
    assert_eq!(rows[0].meta.revision, rev);
    // A later, higher alert raises the session; its details carry the decoy's exposure.
    sinks
        .derived
        .write(&[Derived::published(
            "al/2",
            DerivedRecord::Alert(alert("alr_TWO", &[&sid], Severity::Critical, 1, 30)),
        )])
        .await
        .unwrap();
    let rows = b.state.list_all::<SessionRow>(vec![], 10).await.unwrap();
    assert_eq!(rows[0].record.severity, Some(Severity::Critical));
    let d = details(&b).await;
    assert_eq!(d.len(), 2);
    let two = d
        .iter()
        .find(|x| x.record.severity == Severity::Critical)
        .unwrap();
    assert_eq!(two.record.decoy_exposure, Some(ExposureClass::Internal));
    assert_eq!(two.record.decoy_id.as_deref(), Some("dcy_files01"));
    assert_eq!(two.record.sessions, vec![sid.clone()]);
    // A lower alert does not lower it.
    sinks
        .derived
        .write(&[Derived::published(
            "al/3",
            DerivedRecord::Alert(alert("alr_THREE", &[&sid], Severity::Low, 1, 40)),
        )])
        .await
        .unwrap();
    let rows = b.state.list_all::<SessionRow>(vec![], 10).await.unwrap();
    assert_eq!(rows[0].record.severity, Some(Severity::Critical));
    // A summary whose identifier is not a session identifier has no row (its document stays).
    sinks
        .derived
        .write(&[Derived::stored("s/x", session("not-a-session", 1, None))])
        .await
        .unwrap();
    assert_eq!(
        b.state
            .list_all::<SessionRow>(vec![], 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A row written before the cut was recorded: nothing says whether its list was cut, and an
/// update must not say that it was not.
#[tokio::test]
async fn an_old_long_list_stays_of_unknown_completeness() {
    let env = env(33);
    let (b, sinks) = direct(&env);
    let listed: Vec<String> = (0..32).map(|i| format!("ses_{i}")).collect();
    let listed: Vec<&str> = listed.iter().map(String::as_str).collect();
    for (count, id) in [(1, "alr_LONG"), (1, "alr_SHORT")] {
        let sessions = if id == "alr_LONG" {
            &listed[..]
        } else {
            &listed[..31]
        };
        let record = alert(id, sessions, Severity::High, count, 0);
        sinks
            .derived
            .write(&[Derived::published(id, DerivedRecord::Alert(record))])
            .await
            .unwrap();
    }
    for row in details(&b).await {
        let mut old = row.record.clone();
        old.sessions_cut = None;
        old.sessions_total = None;
        b.state
            .update("test", &old, row.meta.revision)
            .await
            .unwrap();
    }
    for id in ["alr_LONG", "alr_SHORT"] {
        let record = alert(id, &["ses_0"], Severity::High, 2, 60);
        let key = format!("{id}/2");
        sinks
            .derived
            .write(&[Derived::published(&key, DerivedRecord::Alert(record))])
            .await
            .unwrap();
    }
    for row in details(&b).await {
        let expected = (row.record.sessions.len() < 32).then_some(false);
        assert_eq!(row.record.sessions_cut, expected, "{:?}", row.record);
    }
}

#[tokio::test]
async fn alert_details_keep_analyst_triage_and_pipeline_updates() {
    let env = env(32);
    let (b, sinks) = direct(&env);
    let open = [Derived::published(
        "a/1",
        DerivedRecord::Alert(alert("alr_TRIAGE", &["ses_x"], Severity::High, 1, 0)),
    )];
    sinks.derived.write(&open).await.unwrap();
    let d = details(&b).await;
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].record.status, "open");
    assert_eq!(d[0].record.occurrences, 1);
    assert_eq!(d[0].record.source_ip, "198.51.100.20".parse().ok());

    // An analyst acknowledges and assigns it, and links a case.
    let mut mine = d[0].record.clone();
    mine.status = "acknowledged".into();
    mine.assignee = Some("user:alice".into());
    mine.acknowledged_by = Some("user:alice".into());
    mine.case_id = Some("cas_example".into());
    b.state
        .update("user:alice", &mine, d[0].meta.revision)
        .await
        .unwrap();

    // The pipeline updates it: the triage survives.
    let renotify = [Derived::published(
        "a/2",
        DerivedRecord::Alert(alert(
            "alr_TRIAGE",
            &["ses_x", "ses_y"],
            Severity::High,
            5,
            60,
        )),
    )];
    sinks.derived.write(&renotify).await.unwrap();
    let d = details(&b).await;
    let r = &d[0].record;
    assert_eq!(r.status, "acknowledged");
    assert_eq!(r.assignee.as_deref(), Some("user:alice"));
    assert_eq!(r.case_id.as_deref(), Some("cas_example"));
    assert_eq!(r.occurrences, 5);
    assert_eq!(r.last_seen, ts(60));
    assert_eq!(r.sessions, vec!["ses_x".to_owned(), "ses_y".to_owned()]);

    // An analyst working from a stale read loses the race, re-reads and merges: the
    // pipeline's update survives the analyst's change.
    let stale = d[0].clone();
    sinks
        .derived
        .write(&[Derived::published(
            "a/3",
            DerivedRecord::Alert(alert("alr_TRIAGE", &["ses_x"], Severity::High, 7, 90)),
        )])
        .await
        .unwrap();
    let mut closing = stale.record.clone();
    closing.status = "closed".into();
    closing.closed_by = Some("user:alice".into());
    closing.close_reason = Some("true_positive".into());
    let err = b
        .state
        .update("user:alice", &closing, stale.meta.revision)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict { .. }), "{err:?}");
    let fresh = details(&b).await.remove(0);
    let mut closing = fresh.record.clone();
    closing.status = "closed".into();
    closing.closed_by = Some("user:alice".into());
    closing.close_reason = Some("true_positive".into());
    b.state
        .update("user:alice", &closing, fresh.meta.revision)
        .await
        .unwrap();
    let r = details(&b).await.remove(0);
    assert_eq!(r.record.occurrences, 7);
    assert_eq!(r.record.status, "closed");
    let rev = r.meta.revision;

    // The engine closing it later keeps the analyst's closing; replays change nothing.
    let mut close = alert("alr_TRIAGE", &["ses_x"], Severity::High, 7, 90);
    close.action = AlertAction::Closed;
    close.status = AlertState::Closed;
    let close = [Derived::published("a/4", DerivedRecord::Alert(close))];
    sinks.derived.write(&close).await.unwrap();
    sinks.derived.write(&open).await.unwrap();
    sinks.derived.write(&renotify).await.unwrap();
    let r = details(&b).await.remove(0);
    assert_eq!(r.record.closed_by.as_deref(), Some("user:alice"));
    assert_eq!(r.record.close_reason.as_deref(), Some("true_positive"));
    assert_eq!(r.meta.revision, rev);
    // The history keeps every revision.
    let hist = b
        .state
        .history(
            <AlertDetails as rsh_store::state::Entity>::TABLE,
            r.record.id.uuid(),
        )
        .await
        .unwrap();
    assert_eq!(hist.len() as i64, rev);
}

#[tokio::test]
async fn findings_visits_and_links_are_idempotent() {
    let env = env(33);
    let (b, sinks) = direct(&env);
    let finding = FindingRecord {
        stage: "novelty".into(),
        kind: "novel_request".into(),
        severity: Severity::Medium,
        detected_at: ts(5),
        subject: FindingSubject {
            source_ip: Some("203.0.113.50".into()),
            session_id: Some("ses_n".into()),
            decoy_id: Some("dcy_web".into()),
            event_key: Some("e:1".into()),
        },
        summary: "never seen before".into(),
        detail: json!({ "score": 0.97, "blob": "z".repeat(40_000), "nul": "a\u{0}b" }),
    };
    let f = [Derived::stored("f/1", DerivedRecord::Finding(finding))];
    sinks.derived.write(&f).await.unwrap();
    sinks.derived.write(&f).await.unwrap();
    let rows = b.state.list_all::<FindingRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].meta.revision, 1);
    assert_eq!(rows[0].record.record_key, "f/1");
    assert_eq!(rows[0].record.detail["truncated"], json!(true));

    let visit = |version: u64| VisitSummary {
        visit_id: "vis_0123456789abcdef0123456789".into(),
        version,
        closed: version > 1,
        close_reason: None,
        source_ip: "203.0.113.50".into(),
        first_seen: ts(0),
        last_seen: ts(i64::try_from(version).unwrap() * 100),
        sessions: vec!["ses_n".into()],
        session_count: version,
        decoys: vec!["dcy_web".into()],
        decoy_count: 1,
        protocols: vec!["http".into()],
    };
    sinks
        .derived
        .write(&[
            Derived::stored("v/2", DerivedRecord::Visit(visit(2))),
            Derived::stored("v/1", DerivedRecord::Visit(visit(1))),
        ])
        .await
        .unwrap();
    let rows = b.state.list_all::<VisitRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record.version, 2);
    assert!(rows[0].record.closed);

    let link = |strength: f64| LinkRecord {
        link_type: "shared_credential".into(),
        from: "203.0.113.50".into(),
        to: "198.51.100.20".into(),
        strength,
        evidence: vec!["credential:hash".into()],
    };
    let l = [Derived::stored("l/1", DerivedRecord::Link(link(0.5)))];
    sinks.derived.write(&l).await.unwrap();
    sinks.derived.write(&l).await.unwrap();
    let rows = b.state.list_all::<SourceLinkRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].meta.revision, 1);
    sinks
        .derived
        .write(&[Derived::stored("l/2", DerivedRecord::Link(link(f64::NAN)))])
        .await
        .unwrap();
    let rows = b.state.list_all::<SourceLinkRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record.strength, 0.0);
}

#[tokio::test]
async fn a_visit_row_follows_its_key_and_a_retraction_only_closes_what_is_there() {
    let env = env(34);
    let (b, sinks) = direct(&env);
    let visit = |id: &str, version: u64, first: i64| VisitSummary {
        visit_id: format!("vis_{id}"),
        version,
        closed: false,
        close_reason: None,
        source_ip: "203.0.113.51".into(),
        first_seen: ts(first),
        last_seen: ts(200),
        sessions: vec!["ses_a".into()],
        session_count: 1,
        decoys: vec!["dcy_web".into()],
        decoy_count: 1,
        protocols: vec!["http".into()],
    };
    let retraction = |id: &str, version: u64| VisitSummary {
        closed: true,
        close_reason: Some(CloseReason::Superseded),
        sessions: Vec::new(),
        session_count: 0,
        decoys: Vec::new(),
        decoy_count: 0,
        protocols: Vec::new(),
        ..visit(id, version, 150)
    };
    let write = async |v: VisitSummary| {
        let key = format!("visit:{}:v{}", v.visit_id, v.version);
        let d = [Derived::stored(key, DerivedRecord::Visit(v))];
        sinks.derived.write(&d).await.unwrap();
    };
    // An event older than the visit's first arrives late: the same row, found by its key.
    write(visit("a", 1, 100)).await;
    write(visit("a", 2, 50)).await;
    let rows = b.state.list_all::<VisitRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record.version, 2);
    assert_eq!(rows[0].record.first_seen, ts(50));
    // Retractions: of nothing, older than the row, and newer.
    write(retraction("never-written", 9)).await;
    write(retraction("a", 1)).await;
    let rows = b.state.list_all::<VisitRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].record.closed);
    write(retraction("a", 3)).await;
    let rows = b.state.list_all::<VisitRow>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0].record;
    assert!(row.closed && row.sessions.is_empty() && row.session_count == 0);
    assert_eq!(row.close_reason.as_deref(), Some("superseded"));
    assert_eq!((row.first_seen, row.last_seen), (ts(50), ts(200)));
    // No document for an identifier that never was a visit.
    let docs = sinks.docs.list(DocKind::Visit, 10).await.unwrap();
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0].version, Some(3));
}
