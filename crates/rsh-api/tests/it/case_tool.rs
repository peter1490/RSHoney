//! The templated HTTPS case tool against a local stand-in: a case is created once, updated
//! after, notes go once, status and assignee come and go by polling without undoing what
//! nobody changed. Invented tool and values.

use super::common;
use super::json_server::{self, JsonServer, Request};

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Harness, relaxed};
use http::{Method, StatusCode};
use rsh_api::backend::lease::{Lease, LeaseRecord};
use rsh_api::connectors::case_tool::CaseTemplate;
use rsh_api::deploy::DeployConfig;
use rsh_api::modules::admin::settings::{
    AlertSessionCoverage, RetentionCounts, RetentionGuard, RetentionPassView, RetentionSettings,
    Shield, Uncovered,
};
use rsh_api::modules::cases::model::{Case, CaseItem, CaseStatus};
use rsh_api::modules::cases::ports::{CaseToolSync, MemoryCaseTool, RemoteCase};
use rsh_api::modules::cases::sync::{PollReport, poll, poll_under};
use rsh_api::store::Repository;
use rsh_core::{AlertId, CaseId, Timestamp};
use serde_json::{Value, json};

const TEMPLATE: &str = r#"
system: tracker
find: { path: "/api/cases?external={{case_id}}", key: "/0/id" }
create:
  method: POST
  path: "/api/cases"
  body: { title: "{{title}}", external: "{{case_id}}", state: "{{status}}", owner: "{{assignee}}", note: "from {{case_id}}" }
  key: "/id"
update:
  method: PATCH
  path: "/api/cases/{{key}}"
  body: { title: "{{title}}", state: "{{status}}", owner: "{{assignee}}" }
comment:
  method: POST
  path: "/api/cases/{{key}}/comments"
  body: { message: "{{comment}}", ref: "{{comment_id}}" }
get:
  path: "/api/cases/{{key}}"
  status: "/state"
  assignee: "/owner"
  updated_at: "/updated"
link: "https://tracker.example.test/cases/{{key}}"
status: { open: New, investigating: InProgress, closed: Resolved }
also: { Duplicate: closed }
assignee_prefix: "user:"
"#;

#[derive(Default)]
struct Tool {
    cases: BTreeMap<String, Value>,
    comments: Vec<(String, Value)>,
    creations: usize,
    /// Answer 500 to the next creation after doing it.
    lose_next_answer: bool,
}

async fn tracker(tool: Arc<Mutex<Tool>>) -> JsonServer {
    json_server::serve(Arc::new(move |r: &Request| {
        let mut t = tool.lock().unwrap();
        let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        let (path, query) = r.target.split_once('?').unwrap_or((&r.target, ""));
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let ok = |v: Value| (200, v.to_string().into_bytes());
        match (r.method.as_str(), parts.as_slice()) {
            ("GET", ["api", "cases"]) => {
                let external = query.strip_prefix("external=").unwrap_or("");
                ok(t.cases
                    .iter()
                    .filter(|(_, c)| c["external"] == external)
                    .map(|(k, _)| json!({"id": k}))
                    .collect())
            }
            ("POST", ["api", "cases"]) => {
                t.creations += 1;
                let key = format!("T-{}", t.creations);
                let mut case = body;
                case["updated"] = json!("2026-01-01T00:00:00Z");
                t.cases.insert(key.clone(), case);
                if std::mem::take(&mut t.lose_next_answer) {
                    return (500, Vec::new());
                }
                ok(json!({"id": key}))
            }
            ("GET", ["api", "cases", key]) => match t.cases.get(*key) {
                Some(c) => ok(c.clone()),
                None => (404, Vec::new()),
            },
            ("PATCH", ["api", "cases", key]) => match t.cases.get_mut(*key) {
                Some(c) => {
                    for (k, v) in body.as_object().unwrap() {
                        c[k] = v.clone();
                    }
                    ok(c.clone())
                }
                None => (404, Vec::new()),
            },
            ("POST", ["api", "cases", key, "comments"]) => {
                let key = (*key).to_owned();
                t.comments.push((key, body));
                ok(json!({}))
            }
            _ => (404, Vec::new()),
        }
    }))
    .await
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("case-tool-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn write(&self, file: &str, text: &str) -> PathBuf {
        let p = self.0.join(file);
        std::fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &Dir, server: &JsonServer) -> DeployConfig {
    let mut c = DeployConfig::default();
    c.dev.memory_stores = true;
    c.case_tool.url = Some(server.url(""));
    c.case_tool.template_file = Some(dir.write("tracker.yaml", TEMPLATE));
    c.case_tool.token_file = Some(dir.write("token", "tool-token\n"));
    c.case_tool.ca_file = Some(dir.write("ca.pem", &server.pem));
    c
}

async fn harness(config: &DeployConfig) -> Harness {
    let tool: Arc<dyn CaseToolSync> = Arc::new(config.case_tool.build().unwrap().unwrap());
    Harness::build(relaxed(), move |b| b.with_port::<dyn CaseToolSync>(tool)).await
}

fn writes(server: &JsonServer) -> Vec<(String, String)> {
    server
        .take()
        .into_iter()
        .filter(|r| r.method != "GET")
        .map(|r| (r.method, r.target))
        .collect()
}

/// The `idempotency-key` of every update in the requests seen so far.
fn update_keys(server: &JsonServer) -> Vec<String> {
    server
        .take()
        .into_iter()
        .filter(|r| r.method == "PATCH")
        .map(|r| r.header("idempotency-key").to_owned())
        .collect()
}

#[tokio::test]
async fn a_case_is_created_once_and_moves_both_ways_by_polling() {
    let tool = Arc::new(Mutex::new(Tool::default()));
    let server = tracker(tool.clone()).await;
    let dir = Dir::new("both-ways");
    let config = config(&dir, &server);
    config.validate().unwrap();
    let h = harness(&config).await;
    let ann = h.token("ann", &["analyst"]);
    let r = h
        .post(
            "/api/v1/cases",
            &ann,
            json!({"title": "Loader on a branch decoy", "assignee": "user:ann"}),
        )
        .await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    let case = format!("/api/v1/cases/{id}");
    let r = h
        .post(
            &format!("{case}/items"),
            &ann,
            json!({"kind": "note", "text": "first note"}),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text());

    // Nothing is linked: the poller leaves it alone.
    assert_eq!(poll(h.app.state()).await.unwrap(), PollReport::default());

    // The answer to the creation is lost: the next attempt finds the case, no second one.
    tool.lock().unwrap().lose_next_answer = true;
    let sync = format!("{case}/sync");
    let r = h.call(Method::POST, &sync, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    h.env.advance(Duration::from_secs(60));
    let r = h.call(Method::POST, &sync, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    h.contract().check("syncCase", &r);
    assert_eq!(r.json["case"]["external"]["key"], "T-1");
    assert_eq!(r.json["case"]["external"]["system"], "tracker");
    assert_eq!(
        r.json["case"]["external"]["url"],
        "https://tracker.example.test/cases/T-1"
    );
    {
        let t = tool.lock().unwrap();
        assert_eq!(t.creations, 1);
        let c = &t.cases["T-1"];
        assert_eq!(c["state"], "New");
        assert_eq!(c["owner"], "ann");
        assert_eq!(c["note"], format!("from {id}"));
        assert_eq!(t.comments.len(), 1);
        assert_eq!(t.comments[0].1["message"], "first note");
    }
    let requests = server.take();
    assert!(
        requests
            .iter()
            .all(|r| r.header("authorization") == "Bearer tool-token")
    );
    let created = requests
        .iter()
        .find(|r| r.method == "POST" && r.target == "/api/cases")
        .unwrap();
    assert_eq!(created.header("idempotency-key"), id);

    // Nothing moved: polling only reads.
    h.env.advance(Duration::from_secs(60));
    let report = poll(h.app.state()).await.unwrap();
    assert_eq!((report.polled, report.synchronised), (1, 0));
    assert!(writes(&server).is_empty());

    // Closed in the tool: it comes back, and nothing is pushed for it.
    {
        let mut t = tool.lock().unwrap();
        let c = t.cases.get_mut("T-1").unwrap();
        c["state"] = json!("Resolved");
        c["owner"] = json!("bob");
    }
    let report = poll(h.app.state()).await.unwrap();
    assert_eq!(report.synchronised, 1);
    assert!(writes(&server).is_empty());
    let r = h.get(&case, &ann).await;
    assert_eq!(r.json["status"], "closed");
    assert_eq!(r.json["assignee"], "user:bob");
    assert_eq!(r.json["resolution"], "Closed in tracker.");

    // Reopened here: pushed by the next poll, although the tool's clock says it changed
    // later than we did.
    tool.lock().unwrap().cases.get_mut("T-1").unwrap()["updated"] = json!("2030-01-01T00:00:00Z");
    h.env.advance(Duration::from_secs(60));
    let etag = h.get(&case, &ann).await.etag();
    let r = h
        .call_with(
            Method::PATCH,
            &case,
            Some(&ann),
            Some(json!({"status": "investigating"})),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(poll(h.app.state()).await.unwrap().synchronised, 1);
    let first_update = update_keys(&server);
    assert_eq!(first_update.len(), 1);
    assert_eq!(tool.lock().unwrap().cases["T-1"]["state"], "InProgress");
    assert_eq!(h.get(&case, &ann).await.json["status"], "investigating");

    // A state the template does not know is left as it is, whatever we push.
    tool.lock().unwrap().cases.get_mut("T-1").unwrap()["state"] = json!("Waiting");
    h.env.advance(Duration::from_secs(60));
    let r = h
        .post(
            &format!("{case}/items"),
            &ann,
            json!({"kind": "note", "text": "second note"}),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text());
    assert_eq!(poll(h.app.state()).await.unwrap().synchronised, 1);
    let next_update = update_keys(&server);
    assert_eq!(next_update.len(), 1);
    assert_ne!(next_update, first_update);
    let t = tool.lock().unwrap();
    assert_eq!(t.cases["T-1"]["state"], "Waiting");
    assert_eq!(t.creations, 1);
    // Each note once.
    let notes: Vec<&Value> = t.comments.iter().map(|c| &c.1["message"]).collect();
    assert_eq!(notes, vec!["first note", "second note"]);
}

#[test]
fn a_template_or_configuration_that_cannot_work_is_refused() {
    CaseTemplate::parse(TEMPLATE).unwrap();
    for (from, to) in [
        ("{{title}}", "{{secret}}"),
        ("path: \"/api/cases\"", "path: \"api/cases\""),
        ("key: \"/id\"", "key: \"id\""),
        ("method: PATCH", "method: DELETE"),
        ("closed: Resolved }", "done: Resolved }"),
        ("Duplicate: closed", "Duplicate: gone"),
        ("system: tracker", "system: \"\""),
        ("{{case_id}}\", key", "{{title}}\", key"),
        ("from {{case_id}}", "from {{case_id"),
    ] {
        let bad = TEMPLATE.replacen(from, to, 1);
        assert_ne!(bad, TEMPLATE, "{from}");
        assert!(CaseTemplate::parse(&bad).is_err(), "{from} -> {to}");
    }
    assert!(DeployConfig::default().case_tool.build().unwrap().is_none());
    let base = || {
        let mut c = DeployConfig::default();
        c.dev.memory_stores = true;
        c.case_tool.url = Some("https://tracker.example.test".into());
        c.case_tool.template_file = Some("/nonexistent".into());
        c.case_tool.token_file = Some("/nonexistent".into());
        c
    };
    base().validate().unwrap();
    assert!(base().case_tool.build().is_err());
    type Change = fn(&mut DeployConfig);
    let changes: [Change; 5] = [
        |c| c.case_tool.url = Some("http://tracker.example.test".into()),
        |c| c.case_tool.url = None,
        |c| c.case_tool.token_file = None,
        |c| c.case_tool.template_file = None,
        |c| c.case_tool.poll_secs = 5,
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut c = base();
        change(&mut c);
        assert!(c.validate().is_err(), "change {i}");
    }
}

/// What happens here while the tool is being asked.
type Meanwhile = Box<dyn FnOnce() -> rsh_base::BoxFuture<'static, ()> + Send>;

/// A case tool during whose next answer something else happens.
#[derive(Default)]
struct Slow {
    inner: MemoryCaseTool,
    meanwhile: Mutex<Vec<Meanwhile>>,
    /// Takes no comment for now.
    muted: AtomicBool,
}

impl CaseToolSync for Slow {
    fn system(&self) -> String {
        self.inner.system()
    }

    fn push<'a>(
        &'a self,
        c: &'a Case,
        k: Option<&'a str>,
    ) -> rsh_base::BoxFuture<'a, Result<RemoteCase, String>> {
        self.inner.push(c, k)
    }

    fn pull<'a>(
        &'a self,
        k: &'a str,
    ) -> rsh_base::BoxFuture<'a, Result<Option<RemoteCase>, String>> {
        Box::pin(async move {
            let out = self.inner.pull(k).await;
            let next = self.meanwhile.lock().unwrap().pop();
            if let Some(next) = next {
                next().await;
            }
            out
        })
    }

    fn comments(&self) -> bool {
        true
    }

    fn comment<'a>(
        &'a self,
        k: &'a str,
        i: &'a CaseItem,
    ) -> rsh_base::BoxFuture<'a, Result<bool, String>> {
        if self.muted.load(Ordering::SeqCst) {
            return Box::pin(async { Ok(false) });
        }
        self.inner.comment(k, i)
    }
}

async fn slow() -> (Arc<Slow>, Harness) {
    let tool = Arc::new(Slow::default());
    let port: Arc<dyn CaseToolSync> = tool.clone();
    let h = Harness::build(relaxed(), move |b| b.with_port::<dyn CaseToolSync>(port)).await;
    (tool, h)
}

/// A case linked to the tool: its id and its key there.
async fn linked(h: &Harness, title: &str) -> (String, String) {
    let ann = h.token("ann", &["analyst"]);
    let r = h.post("/api/v1/cases", &ann, json!({"title": title})).await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    let sync = format!("/api/v1/cases/{id}/sync");
    let r = h.call(Method::POST, &sync, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let key = r.json["remote"]["key"].as_str().unwrap().to_owned();
    (id, key)
}

#[tokio::test]
async fn an_edit_during_a_poll_does_not_reopen_the_case_in_the_tool() {
    let (tool, h) = slow().await;
    let (id, key) = linked(&h, "x").await;
    h.env.advance(Duration::from_secs(60));
    let now = common::env_now(h.env.as_ref());
    tool.inner
        .edit_remote(&key, Some(CaseStatus::Closed), None, now);

    let repo = h.app.port::<dyn Repository<Case>>().unwrap();
    let edited = id.clone();
    tool.meanwhile.lock().unwrap().push(Box::new(move || {
        Box::pin(async move {
            let v = repo.get(&edited).await.unwrap().unwrap();
            let mut c = v.value;
            c.tags.insert("triaged".into());
            repo.update(&edited, v.revision, c).await.unwrap();
        })
    }));
    let ann = h.token("ann", &["analyst"]);
    for i in 0..3 {
        h.env.advance(Duration::from_secs(300));
        let report = poll(h.app.state()).await.unwrap();
        assert_eq!(report.failed, 0, "poll {i}: {report:?}");
        let ours = h.get(&format!("/api/v1/cases/{id}"), &ann).await;
        assert_eq!(ours.json["status"], "closed", "poll {i}: {}", ours.text());
        assert_eq!(ours.json["tags"], json!(["triaged"]), "poll {i}");
        let theirs = tool.inner.pull(&key).await.unwrap().unwrap().status;
        assert_eq!(theirs, Some(CaseStatus::Closed), "poll {i}");
    }
}

#[tokio::test]
async fn a_poll_keeps_its_lease_while_it_works_and_stops_without_it() {
    let (tool, h) = slow().await;
    for title in ["a", "b", "c"] {
        linked(&h, title).await;
    }
    let repo = h.app.port::<dyn Repository<LeaseRecord>>().unwrap();
    let ours = Lease::new(repo.clone(), "case_sync", h.env.as_ref());
    let other = Arc::new(Lease::new(repo, "case_sync", h.env.as_ref()));
    let held = Duration::from_secs(600);
    assert!(
        ours.hold(common::env_now(h.env.as_ref()), held)
            .await
            .unwrap()
    );
    let taken = Arc::new(Mutex::new(Vec::new()));
    // Each case takes six minutes; the other process tries to take over during each.
    let step = |minutes: u64| -> Meanwhile {
        let (env, other, taken) = (h.env.clone(), other.clone(), taken.clone());
        Box::new(move || {
            Box::pin(async move {
                env.advance(Duration::from_secs(minutes * 60));
                let got = other.hold(common::env_now(env.as_ref()), held).await;
                taken.lock().unwrap().push(got.unwrap());
            })
        })
    };
    tool.meanwhile
        .lock()
        .unwrap()
        .extend([step(6), step(6), step(6)]);
    h.env.advance(Duration::from_secs(60));
    for (_, key) in [
        ("", "CASE-000001"),
        ("", "CASE-000002"),
        ("", "CASE-000003"),
    ] {
        let now = common::env_now(h.env.as_ref());
        tool.inner
            .edit_remote(key, Some(CaseStatus::Closed), None, now);
    }
    let report = poll_under(h.app.state(), &ours).await.unwrap();
    assert_eq!(report.polled, 3, "{report:?}");
    assert_eq!(*taken.lock().unwrap(), [false, false, false]);

    // A case that outlasts the lease: the other process takes it, and this pass stops.
    for key in ["CASE-000001", "CASE-000002", "CASE-000003"] {
        h.env.advance(Duration::from_secs(60));
        let now = common::env_now(h.env.as_ref());
        tool.inner
            .edit_remote(key, Some(CaseStatus::Open), None, now);
    }
    tool.meanwhile.lock().unwrap().push(step(11));
    taken.lock().unwrap().clear();
    let report = poll_under(h.app.state(), &ours).await.unwrap();
    assert_eq!(*taken.lock().unwrap(), [true]);
    assert_eq!(report.polled, 1, "{report:?}");
}

/// A guard that notes what it was asked, and cannot reach the stores while `down`.
#[derive(Default)]
struct Guard {
    calls: Mutex<Vec<&'static str>>,
    down: AtomicBool,
}

impl RetentionGuard for Guard {
    fn baseline(&self) -> RetentionSettings {
        RetentionSettings::default()
    }

    fn shield(&self) -> rsh_base::BoxFuture<'_, Result<Shield, String>> {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                return Err("events store unreachable".to_owned());
            }
            self.calls.lock().unwrap().push("shield");
            Ok(Shield::new(()))
        })
    }

    fn cover(&self, _: CaseId) -> rsh_base::BoxFuture<'_, Result<(), Uncovered>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push("cover");
            Ok(())
        })
    }

    fn unmark(&self, _: CaseId) -> rsh_base::BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn preview<'a>(
        &'a self,
        _: &'a RetentionSettings,
    ) -> rsh_base::BoxFuture<'a, Result<RetentionCounts, String>> {
        Box::pin(async { Err("not counted here".to_owned()) })
    }

    fn last_pass(&self) -> rsh_base::BoxFuture<'_, Result<Option<RetentionPassView>, String>> {
        Box::pin(async { Ok(None) })
    }

    fn alert_sessions(
        &self,
        _: AlertId,
    ) -> rsh_base::BoxFuture<'_, Result<Option<AlertSessionCoverage>, String>> {
        Box::pin(async { Ok(None) })
    }
}

#[tokio::test]
async fn a_closure_from_the_tool_is_dated_and_a_reopening_protects_the_evidence_first() {
    let tool = Arc::new(MemoryCaseTool::default());
    let guard = Arc::new(Guard::default());
    let ports: (Arc<dyn CaseToolSync>, Arc<dyn RetentionGuard>) = (tool.clone(), guard.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn CaseToolSync>(ports.0)
            .with_port::<dyn RetentionGuard>(ports.1)
    })
    .await;
    let (id, key) = linked(&h, "x").await;
    let ann = h.token("ann", &["analyst"]);
    let case = format!("/api/v1/cases/{id}");
    let theirs = |status| {
        h.env.advance(Duration::from_secs(60));
        let now = common::env_now(h.env.as_ref());
        tool.edit_remote(&key, Some(status), None, now);
        h.env.advance(Duration::from_secs(60));
    };

    theirs(CaseStatus::Closed);
    assert_eq!(poll(h.app.state()).await.unwrap().failed, 0);
    let r = h.get(&case, &ann).await;
    let at = |name: &str| -> Timestamp { serde_json::from_value(r.json[name].clone()).unwrap() };
    let legal = Duration::from_secs(365 * 86_400);
    assert_eq!(
        at("retain_until"),
        at("closed_at").checked_add(legal).unwrap(),
        "{}",
        r.text()
    );
    assert!(
        guard.calls.lock().unwrap().is_empty(),
        "nothing is released"
    );

    // Reopened there while the stores cannot be told to keep the evidence: it stays closed.
    theirs(CaseStatus::Investigating);
    guard.down.store(true, Ordering::SeqCst);
    assert_eq!(poll(h.app.state()).await.unwrap().failed, 1);
    let r = h.get(&case, &ann).await;
    assert_eq!(r.json["status"], "closed", "{}", r.text());

    guard.down.store(false, Ordering::SeqCst);
    h.env.advance(Duration::from_secs(60));
    assert_eq!(poll(h.app.state()).await.unwrap().failed, 0);
    let r = h.get(&case, &ann).await;
    assert_eq!(r.json["status"], "investigating", "{}", r.text());
    assert!(r.json.get("retain_until").is_none(), "{}", r.text());
    assert_eq!(*guard.calls.lock().unwrap(), ["shield", "cover"]);
}

#[tokio::test]
async fn a_note_sent_for_a_change_that_was_not_stored_is_not_sent_again() {
    let tool = Arc::new(Slow::default());
    let guard = Arc::new(Guard::default());
    let ports: (Arc<dyn CaseToolSync>, Arc<dyn RetentionGuard>) = (tool.clone(), guard.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn CaseToolSync>(ports.0)
            .with_port::<dyn RetentionGuard>(ports.1)
    })
    .await;
    let (id, key) = linked(&h, "x").await;
    let ann = h.token("ann", &["analyst"]);
    let case = format!("/api/v1/cases/{id}");
    let theirs = |status| {
        h.env.advance(Duration::from_secs(60));
        let now = common::env_now(h.env.as_ref());
        tool.inner.edit_remote(&key, Some(status), None, now);
        h.env.advance(Duration::from_secs(60));
    };
    // A note that has not gone when the tool closes the case.
    tool.muted.store(true, Ordering::SeqCst);
    let note = json!({"kind": "note", "text": "seen"});
    let r = h.post(&format!("{case}/items"), &ann, note).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    theirs(CaseStatus::Closed);
    assert_eq!(poll(h.app.state()).await.unwrap().failed, 0);
    assert!(tool.inner.comment_texts(&key).is_empty());
    tool.muted.store(false, Ordering::SeqCst);

    // The tool reopens the case; the note goes, and the reopening cannot be stored.
    theirs(CaseStatus::Investigating);
    guard.down.store(true, Ordering::SeqCst);
    assert_eq!(poll(h.app.state()).await.unwrap().failed, 1);
    assert_eq!(tool.inner.comment_texts(&key), ["seen"]);
    assert_eq!(h.get(&case, &ann).await.json["status"], "closed");
    guard.down.store(false, Ordering::SeqCst);
    h.env.advance(Duration::from_secs(60));
    assert_eq!(poll(h.app.state()).await.unwrap().failed, 0);
    assert_eq!(h.get(&case, &ann).await.json["status"], "investigating");
    assert_eq!(tool.inner.comment_texts(&key), ["seen"]);
}

#[tokio::test]
async fn an_edit_made_while_a_case_was_synchronised_goes_with_the_next_pass() {
    let (tool, h) = slow().await;
    let (id, key) = linked(&h, "old title").await;
    h.env.advance(Duration::from_secs(60));
    let repo = h.app.port::<dyn Repository<Case>>().unwrap();
    let (edited, env) = (id.clone(), h.env.clone());
    tool.meanwhile.lock().unwrap().push(Box::new(move || {
        Box::pin(async move {
            let v = repo.get(&edited).await.unwrap().unwrap();
            let mut c = v.value;
            c.title = "new title".into();
            c.updated_at = common::env_now(env.as_ref());
            repo.update(&edited, v.revision, c).await.unwrap();
        })
    }));
    let ann = h.token("ann", &["analyst"]);
    let sync = format!("/api/v1/cases/{id}/sync");
    let r = h.call(Method::POST, &sync, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    assert_eq!(tool.inner.pushed(&key).unwrap().title, "old title");
    h.env.advance(Duration::from_secs(60));
    assert_eq!(poll(h.app.state()).await.unwrap().synchronised, 1);
    assert_eq!(tool.inner.pushed(&key).unwrap().title, "new title");
}
