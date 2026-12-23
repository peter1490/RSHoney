//! The attached `attribute` stage: results in the event, findings, lane state across
//! checkpoints and kills, caps, hostile input, configuration errors, pass-through.

use crate::stage_attribute_support as attr_support;
use crate::support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use attr_support::{attribute_config, findings_of, fixture, http, services, ssh_exec};
use proptest::prelude::*;
use rsh_core::{AttackStage, Dataset, Severity, SourceClass};
use rsh_workers::harness::{Harness, HarnessBuilder};
use rsh_workers::records::DerivedRecord;
use rsh_workers::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher};
use rsh_workers::state::MemoryStateBackend;
use serde_json::json;

/// Identifiers of the illustrative actors fixture.
const ACTOR_NET: &str = "act_01m9s8qrs0e4hs4d2pf2dbsqqg";
const ACTOR_HOST: &str = "act_01m9s8qrs0e2nrzvebn63pags1";
const UA: &str = "python-requests/2.31.0";

/// The type the stage looks up in `Services` for actor attribution (source → actor).
type ActorLookup = Arc<dyn Fn(&str) -> Option<(String, f64)> + Send + Sync>;

fn builder(cfg: serde_json::Value) -> HarnessBuilder {
    Harness::builder()
        .services(services())
        .stage_config("attribute", cfg)
}

fn counter(h: &Harness, name: &str) -> u64 {
    h.metrics()
        .map(|m| m.stage_custom.get(&["attribute", name]))
        .unwrap_or(0)
}

fn panics(h: &Harness, stage: &str) -> u64 {
    h.metrics()
        .map(|m| {
            m.stage(stage)
                .panics
                .load(std::sync::atomic::Ordering::Relaxed)
        })
        .unwrap_or(0)
}

#[test]
fn spec_is_attached_and_ordered() {
    let spec = rsh_workers::stages::attribute::SPEC;
    assert_eq!(spec.name, "attribute");
    assert!(!spec.placeholder);
    assert_eq!(spec.produces, &["attribution"]);
    let b = Harness::builder();
    let plan = b.pipeline_builder().plan().unwrap();
    let names = plan.stage_names();
    let pos = |n: &str| names.iter().position(|s| *s == n).unwrap();
    assert!(pos("enrich") < pos("attribute"));
    assert!(pos("credentials") < pos("attribute"));
    assert!(pos("attribute") < pos("sessionise"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_attribution_and_actor_and_raises_findings() {
    let env = support::test_env(3);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let mut h = builder(attribute_config())
        .env(env.clone())
        .start()
        .await
        .unwrap();
    let ev = http(
        "/remote/hostcheck_validate",
        UA,
        &sid,
        "203.0.113.77",
        &decoy,
        1,
        1,
    );
    h.send_event(&ev, "farm-1").await.unwrap();
    h.settle().await.unwrap();

    let stored = h.stored_events();
    assert_eq!(stored.len(), 1);
    let (key, out) = &stored[0];
    let schema = support::schema();
    assert!(
        support::schema_errors(&schema, out).is_empty(),
        "{:?}",
        support::schema_errors(&schema, out)
    );
    let a = out.rshoney.attribution.as_ref().unwrap();
    let vulns = a.vuln.clone().unwrap();
    // The producer's value first, the stage's after.
    assert_eq!(
        vulns,
        vec!["CVE-2024-21762".to_owned(), "CVE-2099-0101".to_owned()]
    );
    assert_eq!(a.stage, Some(Some(AttackStage::Trigger)));
    assert_eq!(a.tool, Some(Some("illustrative-http-client".to_owned())));
    assert_eq!(a.technique.clone().unwrap(), vec!["T1190".to_owned()]);
    let conf = a.confidence.flatten().unwrap();
    assert!((0.0..=1.0).contains(&conf));
    let actor = out.rshoney.actor.as_ref().unwrap();
    assert_eq!(
        actor.id.as_deref(),
        Some(ACTOR_HOST),
        "most specific network wins"
    );
    assert_eq!(actor.confidence, Some(0.9));

    let derived = h.derived();
    let f = findings_of(&derived, "attribute");
    let kinds: BTreeSet<&str> = f.iter().map(|(_, k, _)| k.as_str()).collect();
    assert!(kinds.contains("exploit_attempt"), "{kinds:?}");
    assert!(kinds.contains("stage_advanced"), "{kinds:?}");
    assert!(kinds.contains("tool_identified"), "{kinds:?}");
    for (k, _, _) in &f {
        assert!(k.starts_with(&format!("{key}/attribute/finding/")), "{k}");
    }
    let exploit = derived
        .iter()
        .find_map(|(_, d)| match d {
            DerivedRecord::Finding(f) if f.kind == "exploit_attempt" => Some(f.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(exploit.severity, Severity::Medium);
    assert_eq!(exploit.detail["vuln"], json!("CVE-2099-0101"));
    assert_eq!(exploit.detail["stage"], json!("trigger"));
    assert_eq!(exploit.subject.session_id.as_deref(), Some(sid.as_str()));
    assert_eq!(exploit.subject.event_key.as_deref(), Some(key.as_str()));
    // Published as well.
    assert_eq!(findings_of(&h.published(), "attribute").len(), f.len());
    assert_eq!(counter(&h, "attributed"), 1);
    assert_eq!(counter(&h, "actor_attributed"), 1);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multi_step_rule_fires_once_per_session() {
    let env = support::test_env(4);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let ip = "203.0.113.5";
    let mut h = builder(attribute_config())
        .env(env.clone())
        .start()
        .await
        .unwrap();
    let evs = [
        http("/eg-api/upload", UA, &sid, ip, &decoy, 1, 1),
        http("/eg-uploads/x.php", UA, &sid, ip, &decoy, 3, 2),
        http("/eg-uploads/x.php", UA, &sid, ip, &decoy, 5, 3),
    ];
    for ev in &evs {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    let f = findings_of(&h.derived(), "attribute");
    let exec: Vec<_> = f
        .iter()
        .filter(|(_, k, d)| k == "exploit_attempt" && d["vuln"] == json!("CVE-2099-0102"))
        .collect();
    assert_eq!(exec.len(), 1, "{f:?}");
    assert_eq!(exec[0].2["stage"], json!("execution"));
    let tools = f.iter().filter(|(_, k, _)| k == "tool_identified").count();
    assert_eq!(tools, 1, "a tool is reported once per session");
    let stored = h.stored_events();
    let last = stored
        .iter()
        .map(|(_, e)| e)
        .find(|e| e.event.id.as_deref() == Some(&format!("{:032x}", 2)))
        .unwrap();
    let a = last.rshoney.attribution.as_ref().unwrap();
    assert_eq!(a.stage, Some(Some(AttackStage::Execution)));
    assert!(
        a.vuln
            .clone()
            .unwrap()
            .contains(&"CVE-2099-0102".to_owned())
    );
    // An SSH command in another session of the same source: interactive stage.
    let sid2 = support::session_id(&env);
    h.send_event(&ssh_exec("uname -a", &sid2, ip, &decoy, 7, 4), "farm-1")
        .await
        .unwrap();
    h.settle().await.unwrap();
    let f = findings_of(&h.derived(), "attribute");
    assert!(
        f.iter()
            .any(|(_, k, d)| k == "stage_advanced" && d["to"] == json!("interactive")),
        "{f:?}"
    );
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn source_lists_classify_and_report_once() {
    let env = support::test_env(5);
    let decoy = support::decoy_id(&env);
    let mut h = builder(attribute_config())
        .env(env.clone())
        .start()
        .await
        .unwrap();
    for i in 0..3u64 {
        let sid = support::session_id(&env);
        let ev = http("/", UA, &sid, "192.0.2.10", &decoy, i as i64, i);
        h.send_event(&ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    for (_, ev) in h.stored_events() {
        let a = ev.rshoney.attribution.as_ref().unwrap();
        assert_eq!(a.source_class, Some(Some(SourceClass::ResearchScanner)));
    }
    let f = findings_of(&h.derived(), "attribute");
    let classified: Vec<_> = f
        .iter()
        .filter(|(_, k, _)| k == "source_classified")
        .collect();
    assert_eq!(
        classified.len(),
        1,
        "a class is reported when it changes: {f:?}"
    );
    assert_eq!(classified[0].2["class"], json!("research_scanner"));
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_actor_lookup_from_services_comes_first() {
    let env = support::test_env(6);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let lookup: ActorLookup =
        Arc::new(|ip: &str| (ip == "203.0.113.77").then(|| (ACTOR_NET.to_owned(), 0.42)));
    let mut services = services();
    services.insert(lookup);
    let mut h = Harness::builder()
        .env(env.clone())
        .services(services)
        .stage_config(
            "attribute",
            json!({ "actors_file": fixture("attribute", "illustrative-actors.yaml") }),
        )
        .start()
        .await
        .unwrap();
    h.send_event(&http("/", UA, &sid, "203.0.113.77", &decoy, 1, 1), "farm-1")
        .await
        .unwrap();
    h.settle().await.unwrap();
    let ev = &h.stored_events()[0].1;
    let actor = ev.rshoney.actor.as_ref().unwrap();
    assert_eq!(actor.id.as_deref(), Some(ACTOR_NET));
    assert_eq!(actor.confidence, Some(0.42));
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_section_events_pass_through_unchanged() {
    let env = support::test_env(7);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let mut h = Harness::builder()
        .env(env.clone())
        .services(services())
        .start()
        .await
        .unwrap();
    let inputs: Vec<_> = support::samples()
        .into_iter()
        .enumerate()
        .map(|(i, e)| support::readdress(e, &sid, "203.0.113.77", &decoy, i as i64, i as u64))
        .collect();
    for ev in &inputs {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    let stored = h.stored_events();
    assert!(!stored.is_empty());
    for (_, ev) in &stored {
        let src = inputs.iter().find(|i| i.event.id == ev.event.id).unwrap();
        assert_eq!(ev.rshoney.attribution, src.rshoney.attribution);
        assert_eq!(ev.rshoney.actor, src.rshoney.actor);
    }
    assert!(findings_of(&h.derived(), "attribute").is_empty());
    let m = h.metrics().unwrap();
    assert!(
        m.stage_custom
            .snapshot()
            .keys()
            .all(|k| k.first().map(String::as_str) != Some("attribute"))
    );
    h.finish().await.unwrap();
}

#[test]
fn configuration_mistakes_fail_the_check() {
    let ok = builder(attribute_config()).pipeline_builder().check();
    assert!(ok.is_ok(), "{ok:?}");
    let check = |cfg: serde_json::Value| {
        builder(cfg)
            .pipeline_builder()
            .check()
            .err()
            .map(|e| e.to_string())
    };
    let dir = tempfile::tempdir().unwrap();
    let bad_actor = dir.path().join("actors.yaml");
    std::fs::write(
        &bad_actor,
        "version: 1\nactors:\n  - id: act_not-an-id\n    confidence: 0.5\n    cidrs: [\"192.0.2.0/24\"]\n",
    )
    .unwrap();
    let bad_cidr = dir.path().join("cidr.yaml");
    std::fs::write(
        &bad_cidr,
        format!("version: 1\nactors:\n  - id: {ACTOR_NET}\n    confidence: 0.5\n    cidrs: [\"192.0.2.0/99\"]\n"),
    )
    .unwrap();
    let bad_rule = dir.path().join("rules.yaml");
    std::fs::write(
        &bad_rule,
        "version: 1\nsignatures:\n  - id: r\n    when: { field: http.nope, equals: x }\n    yields: { stage: trigger }\n",
    )
    .unwrap();
    let bad_regex = dir.path().join("regex.yaml");
    std::fs::write(
        &bad_regex,
        "version: 1\nsignatures:\n  - id: r\n    when: { field: http.path, regex: '(' }\n    yields: { stage: trigger }\n",
    )
    .unwrap();
    let cases = [
        json!({ "unknown": 1 }),
        json!({ "findings": { "min_confidence": 2.0 } }),
        json!({ "state": { "max_sessions": 0 } }),
        json!({ "rules": ["/nonexistent/rsh-workers-attribute.yaml"] }),
        json!({ "rules": [bad_rule] }),
        json!({ "rules": [bad_regex] }),
        json!({ "actors_file": bad_actor }),
        json!({ "actors_file": bad_cidr }),
        json!({ "classifier_file": fixture("attribute", "illustrative-actors.yaml") }),
    ];
    for cfg in cases {
        let err = check(cfg.clone());
        let msg = err.unwrap_or_else(|| panic!("{cfg} was accepted"));
        assert!(msg.contains("attribute"), "{msg}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_restores_sessions_and_sources() {
    let env = support::test_env(8);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let ip = "203.0.113.9";
    let evs = [
        http("/eg-api/upload", UA, &sid, ip, &decoy, 1, 1),
        http("/eg-uploads/x.php", UA, &sid, ip, &decoy, 3, 2),
        http("/eg-uploads/y.php", UA, &sid, ip, &decoy, 4, 3),
    ];

    // Uninterrupted.
    let mut h = builder(attribute_config())
        .env(env.clone())
        .start()
        .await
        .unwrap();
    for ev in &evs {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    let reference = findings_of(&h.derived(), "attribute");
    let reference_events = h.stored_events();
    h.finish().await.unwrap();

    // Stopped after the first event, restarted from its checkpoint.
    let state = MemoryStateBackend::new();
    let (events, derived, published) = (
        MemoryEventStore::new(10_000),
        MemoryDerivedStore::new(10_000),
        MemoryPublisher::new(10_000),
    );
    let run = || {
        builder(attribute_config())
            .env(env.clone())
            .state(state.clone())
            .sinks(events.clone(), derived.clone(), published.clone())
    };
    let mut h = run().start().await.unwrap();
    h.send_event(&evs[0], "farm-1").await.unwrap();
    h.settle().await.unwrap();
    h.finish().await.unwrap();
    let mut h = run().start().await.unwrap();
    for ev in &evs[1..] {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    let restarted = findings_of(&h.derived(), "attribute");
    assert_eq!(restarted, reference);
    assert!(
        restarted
            .iter()
            .any(|(_, k, d)| k == "exploit_attempt" && d["vuln"] == json!("CVE-2099-0102")),
        "the sequence started before the restart completes after it"
    );
    let mut a: Vec<_> = h.stored_events();
    let mut b = reference_events;
    a.sort_by(|x, y| x.0.cmp(&y.0));
    b.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(a, b);
    h.finish().await.unwrap();
}

/// A class that needs two commands of one session: the feature tracker of the first is in the
/// checkpoint, so a restart between them changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn feature_trackers_accumulate_across_a_restart() {
    let env = support::test_env(12);
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    let evs = [
        ssh_exec("uname -a", &sid, "203.0.113.90", &decoy, 1, 1),
        ssh_exec("id", &sid, "203.0.113.90", &decoy, 3, 2),
    ];
    let classes = |h: &Harness| {
        findings_of(&h.derived(), "attribute")
            .into_iter()
            .filter(|(_, k, _)| k == "source_classified")
            .map(|(_, _, d)| (d["class"].clone(), d["confidence"].clone()))
            .collect::<Vec<_>>()
    };
    // Without the weight of the interactive stage, one command is not enough and two are.
    let dir = tempfile::tempdir().unwrap();
    let classifier = dir.path().join("illustrative-two-commands.yaml");
    std::fs::write(
        &classifier,
        "# UNVERIFIED — not captured from a reference system\n\
         interactive_min_commands: 2\n\
         weights:\n  hands_on_interactive_stage: 0.0\n",
    )
    .unwrap();
    let mut cfg = attribute_config();
    cfg["classifier_file"] = json!(classifier);
    let run = |state: MemoryStateBackend| builder(cfg.clone()).env(env.clone()).state(state);

    for ev in &evs {
        let mut h = run(MemoryStateBackend::new()).start().await.unwrap();
        h.send_event(ev, "farm-1").await.unwrap();
        h.settle().await.unwrap();
        assert_eq!(classes(&h), [], "one command alone decides nothing");
        h.finish().await.unwrap();
    }

    let mut h = run(MemoryStateBackend::new()).start().await.unwrap();
    for ev in &evs {
        h.send_event(ev, "farm-1").await.unwrap();
        h.settle().await.unwrap();
    }
    let reference = classes(&h);
    h.finish().await.unwrap();
    assert_eq!(reference.len(), 1, "{reference:?}");
    assert_eq!(reference[0].0, json!("hands_on_operator"));

    let state = MemoryStateBackend::new();
    let mut h = run(state.clone()).start().await.unwrap();
    h.send_event(&evs[0], "farm-1").await.unwrap();
    h.settle().await.unwrap();
    assert_eq!(classes(&h), []);
    h.finish().await.unwrap();
    let mut h = run(state).start().await.unwrap();
    h.send_event(&evs[1], "farm-1").await.unwrap();
    h.settle().await.unwrap();
    assert_eq!(classes(&h), reference);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_and_restart_give_the_same_keys_and_records() {
    let env = support::test_env(9);
    let decoys = [support::decoy_id(&env), support::decoy_id(&env)];
    let targets = [
        "/eg-api/upload",
        "/remote/hostcheck_validate",
        "/eg-uploads/a.php",
        "/index.html",
    ];
    let mut msgs = Vec::new();
    let mut n = 0u64;
    for s in 0..24usize {
        let sid = support::session_id(&env);
        let ip = if s % 5 == 0 {
            "192.0.2.44".to_owned()
        } else {
            format!("203.0.113.{}", s % 6)
        };
        for (j, t) in targets.iter().enumerate() {
            n += 1;
            let ev = http(t, UA, &sid, &ip, &decoys[s % 2], (s * 11 + j) as i64, n);
            msgs.push(serde_json::to_vec(&ev).unwrap());
        }
        n += 1;
        let ev = ssh_exec(
            "uname -a",
            &sid,
            &ip,
            &decoys[s % 2],
            (s * 11 + 6) as i64,
            n,
        );
        msgs.push(serde_json::to_vec(&ev).unwrap());
    }
    let setup: attr_support::Setup = Arc::new(|| {
        let mut m = BTreeMap::new();
        m.insert("attribute".to_owned(), attribute_config());
        (m, services())
    });
    let reference =
        attr_support::kill_restart_matches_reference(&msgs, setup, 3, &["attribute"]).await;
    let f = findings_of(&reference.derived.records(), "attribute");
    assert!(f.iter().any(|(_, k, _)| k == "exploit_attempt"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caps_bound_the_lane_under_a_flood() {
    let env = support::test_env(10);
    let decoy = support::decoy_id(&env);
    let cfg = json!({
        "rules": [fixture("attribute", "illustrative-rules.yaml")],
        "state": { "max_sessions": 4, "max_sources": 3, "max_reported_per_session": 1 },
    });
    let mut h = builder(cfg)
        .env(env.clone())
        .configure(|c| c.lanes = 1)
        .start()
        .await
        .unwrap();
    for i in 0..40u64 {
        let sid = support::session_id(&env);
        let ip = format!("203.0.113.{}", i + 1);
        h.send_event(
            &http(
                "/remote/hostcheck_validate",
                UA,
                &sid,
                &ip,
                &decoy,
                i as i64,
                i,
            ),
            "farm-1",
        )
        .await
        .unwrap();
    }
    h.settle().await.unwrap();
    assert_eq!(counter(&h, "sessions_evicted"), 36);
    assert_eq!(counter(&h, "sources_evicted"), 37);
    // One key remembered per session: the tool (second key) is refused and counted.
    assert!(
        counter(&h, "reported_overflow") >= 40,
        "{}",
        counter(&h, "reported_overflow")
    );
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_sessions_expire_on_lane_time() {
    let env = support::test_env(11);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let cfg = json!({
        "rules": [fixture("attribute", "illustrative-rules.yaml")],
        "state": { "session_idle_secs": 60 },
    });
    let mut h = builder(cfg).env(env.clone()).start().await.unwrap();
    let ip = "203.0.113.20";
    h.send_event(
        &http("/eg-api/upload", UA, &sid, ip, &decoy, 0, 1),
        "farm-1",
    )
    .await
    .unwrap();
    // Another session of the same source moves the lane clock past the idle window.
    let other = support::session_id(&env);
    h.send_event(&http("/", UA, &other, ip, &decoy, 120, 2), "farm-1")
        .await
        .unwrap();
    // Late step of the first session: its state is gone, the rule does not complete.
    h.send_event(
        &http("/eg-uploads/x.php", UA, &sid, ip, &decoy, 121, 3),
        "farm-1",
    )
    .await
    .unwrap();
    h.settle().await.unwrap();
    let f = findings_of(&h.derived(), "attribute");
    assert!(
        !f.iter()
            .any(|(_, k, d)| k == "exploit_attempt" && d["vuln"] == json!("CVE-2099-0102")),
        "{f:?}"
    );
    assert!(counter(&h, "sessions_expired") >= 1);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_reaches_findings_events_or_metrics() {
    let env = support::test_env(12);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let mut h = builder(attribute_config())
        .env(env.clone())
        .start()
        .await
        .unwrap();
    let ip = "203.0.113.77";
    h.send_event(
        &attr_support::credential("admin", support::SAMPLE_PASSWORD, &sid, ip, &decoy, 1, 1),
        "farm-1",
    )
    .await
    .unwrap();
    h.send_event(
        &http("/remote/hostcheck_validate", UA, &sid, ip, &decoy, 2, 2),
        "farm-1",
    )
    .await
    .unwrap();
    h.settle().await.unwrap();
    let secret = support::SAMPLE_PASSWORD.as_bytes();
    for (_, ev) in h.stored_events() {
        assert!(!support::contains(
            &serde_json::to_vec(&ev).unwrap(),
            secret
        ));
    }
    for (_, d) in h.derived() {
        assert!(!support::contains(&serde_json::to_vec(&d).unwrap(), secret));
    }
    let rendered = h.metrics().unwrap().render();
    assert!(!support::contains(rendered.as_bytes(), secret));
    h.finish().await.unwrap();
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn hostile_json() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::from),
        any::<i64>().prop_map(serde_json::Value::from),
        ".{0,40}".prop_map(serde_json::Value::from),
    ];
    leaf.prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(serde_json::Value::Array),
            prop::collection::btree_map(".{0,8}", inner, 0..4)
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, ..ProptestConfig::default() })]

    #[test]
    fn hostile_content_never_panics(
        targets in prop::collection::vec(".{0,300}", 1..6),
        uas in prop::collection::vec(".{0,200}", 1..3),
        headers in prop::collection::vec((".{0,30}", ".{0,200}"), 0..12),
        commands in prop::collection::vec(".{0,200}", 0..3),
        route in ".{0,80}",
        profile in ".{0,40}",
        protocol in ".{0,40}",
        extra in hostile_json(),
        raw in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        runtime().block_on(async {
            let env = support::test_env(13);
            let decoy = support::decoy_id(&env);
            let sid = support::session_id(&env);
            let mut h = builder(attribute_config()).env(env.clone()).start().await.unwrap();
            let mut n = 0u64;
            for (i, t) in targets.iter().enumerate() {
                n += 1;
                let ua = &uas[i % uas.len()];
                let mut ev = http(t, ua, &sid, "203.0.113.77", &decoy, i as i64, n);
                let d = ev.rshoney.http.get_or_insert_with(Default::default);
                let hs = d.request_headers.get_or_insert_with(Vec::new);
                for (name, value) in &headers {
                    hs.push(rsh_core::event::HeaderField {
                        name: Some(name.clone()),
                        value: Some(value.clone()),
                        ..Default::default()
                    });
                }
                d.raw_target = Some(t.clone());
                let r = ev.response_mut();
                r.route = Some(route.clone());
                r.extra.insert("pack".into(), extra.clone());
                r.extra.insert("stage".into(), extra.clone());
                ev.decoy_mut().profile = Some(profile.clone());
                ev.network.get_or_insert_with(Default::default).protocol = Some(protocol.clone());
                h.send_event(&ev, "farm-1").await.unwrap();
            }
            for (i, c) in commands.iter().enumerate() {
                n += 1;
                let mut ev = ssh_exec(c, &sid, "203.0.113.77", &decoy, 10 + i as i64, n);
                ev.process.get_or_insert_with(Default::default).command_line = Some(c.clone());
                h.send_event(&ev, "farm-1").await.unwrap();
            }
            h.send_raw(raw.clone(), "farm-1").await.unwrap();
            h.settle().await.unwrap();
            assert_eq!(panics(&h, "attribute"), 0);
            let m = h.metrics().unwrap();
            assert_eq!(m.stage("attribute").failures.load(std::sync::atomic::Ordering::Relaxed), 0);
            h.finish().await.unwrap();
        });
    }
}

#[test]
fn every_fixture_starts_unverified() {
    for name in [
        "illustrative-rules.yaml",
        "illustrative-classifier.yaml",
        "illustrative-actors.yaml",
    ] {
        let text = std::fs::read_to_string(fixture("attribute", name)).unwrap();
        assert!(
            text.starts_with("# UNVERIFIED — not captured from a reference system"),
            "{name}"
        );
    }
    let _ = Dataset::Http;
}
