//! Each rule kind through the engine: conditions, windows at boundaries, sequences with
//! out-of-order and late events, first-seen and absence.

mod common;

use common::*;
use rsh_alert::AlertAction;
use rsh_base::Env;
use serde_json::{Value, json};

fn login(src: &str, user: &str) -> Value {
    json!({"event": {"dataset": "rshoney.credential"}, "source": {"ip": src}, "user": {"name": user},
           "rshoney": {"decoy": {"id": "dcy_1"}}})
}

#[test]
fn single_event_condition_types() {
    let env = env();
    let rules = r#"
  - id: c.all
    version: 1
    severity: medium
    title: t
    when:
      all:
        - { field: source.ip, cidr: [10.0.0.0/8] }
        - { field: url.path, prefix: /remote/ }
        - { field: url.path, regex: "hostcheck_(validate|check)$" }
        - { field: http.request.method, in: [POST, PUT] }
        - { field: user_agent.original, contains: curl, ci: true }
        - { field: destination.port, gte: 443 }
        - { field: rshoney.novelty, lt: 0.5 }
        - { field: rshoney.decoy.planted_at, older_than: 1h }
        - { field: "@timestamp", after: "2026-01-01T00:00:00Z" }
        - { field: rshoney.response.fidelity, exists: true }
        - not: { field: rshoney.attribution.tool, exists: true }
"#;
    let mut e = engine(pack(rules), env.clone());
    let good = json!({
        "source": {"ip": "10.1.2.3"}, "url": {"path": "/remote/hostcheck_validate"},
        "http": {"request": {"method": "POST"}}, "user_agent": {"original": "CURL/8.0"},
        "destination": {"port": 443}, "rshoney": {"novelty": 0.07, "response": {"fidelity": "exact"},
        "decoy": {"planted_at": "2026-12-13T00:00:00Z"}}
    });
    assert_eq!(
        opened_rules(&e.process(&ev(&env, good.clone()))),
        vec!["c.all"]
    );
    for (path, bad) in [
        ("source", json!({"ip": "11.1.2.3"})),
        ("url", json!({"path": "/remote/other"})),
        ("destination", json!({"port": 80})),
    ] {
        let mut x = good.clone();
        x[path] = bad;
        x["n"] = json!(path);
        let mut e = engine(pack(rules), env.clone());
        assert!(e.process(&ev(&env, x)).is_empty(), "{path}");
    }
}

#[test]
fn sliding_distinct_threshold_more_than_five_users() {
    let env = env();
    let rules = r#"
  - id: t.users
    version: 1
    severity: low
    title: "{{$distinct}} users from {{source.ip}}"
    summary: "{{$values}}"
    when: { field: event.dataset, eq: rshoney.credential }
    threshold: { window: 10m, by: [source.ip, rshoney.decoy.id], distinct: user.name, gt: 5 }
"#;
    let mut e = engine(pack(rules), env.clone());
    for u in ["a", "b", "c", "d", "e"] {
        assert!(e.process(&ev(&env, login("192.0.2.1", u))).is_empty());
        // Repeating a user name does not count.
        assert!(e.process(&ev(&env, login("192.0.2.1", u))).is_empty());
        advance(&env, 30);
    }
    // Another source does not contribute.
    assert!(e.process(&ev(&env, login("192.0.2.2", "f"))).is_empty());
    let a = e.process(&ev(&env, login("192.0.2.1", "f")));
    let alert = opened(&a)[0];
    assert_eq!(alert.title, "6 users from 192.0.2.1");
    assert_eq!(alert.summary, "a, b, c, d, e, f");
    assert_eq!(alert.dedup_values, vec!["192.0.2.1", "dcy_1"]);
    // Still above: updates the same alert.
    let a = e.process(&ev(&env, login("192.0.2.1", "g")));
    assert_eq!(kinds(&a), vec!["updated"]);
}

#[test]
fn sliding_window_boundary_is_exclusive_at_window_length() {
    let env = env();
    let rules = r#"
  - id: t.two
    version: 1
    severity: low
    title: t
    when: { field: k, eq: 1 }
    threshold: { window: 10m, by: [], gte: 2 }
"#;
    let mut e = engine(pack(rules), env.clone());
    assert!(e.process(&ev(&env, json!({"k": 1}))).is_empty());
    advance(&env, 600);
    // Exactly 10 minutes later: the first event is outside (t - 10m, t].
    assert!(e.process(&ev(&env, json!({"k": 1}))).is_empty());
    advance(&env, 599);
    assert_eq!(
        opened_rules(&e.process(&ev(&env, json!({"k": 1})))),
        vec!["t.two"]
    );
}

#[test]
fn tumbling_window_resets_at_bucket_edge() {
    let env = env();
    let rules = r#"
  - id: t.tumble
    version: 1
    severity: low
    title: t
    when: { field: k, eq: 1 }
    threshold: { window: 1h, type: tumbling, by: [], gte: 3 }
"#;
    let mut e = engine(pack(rules), env.clone());
    // START is aligned on an hour: 00:59:00 and 00:59:30 fall in the first bucket.
    advance(&env, 59 * 60);
    assert!(e.process(&ev(&env, json!({"k": 1}))).is_empty());
    advance(&env, 30);
    assert!(e.process(&ev(&env, json!({"k": 1}))).is_empty());
    advance(&env, 30);
    // 01:00:00 opens a new bucket.
    assert!(e.process(&ev(&env, json!({"k": 1}))).is_empty());
    assert!(e.process(&ev(&env, json!({"k": 1}))).is_empty());
    assert_eq!(
        opened_rules(&e.process(&ev(&env, json!({"k": 1})))),
        vec!["t.tumble"]
    );
}

const SEQ: &str = r#"
  - id: s.trigger-cred
    version: 1
    severity: high
    title: "chain for {{$group}}"
    sequence:
      ordered: true
      within: 1d
      by: ["rshoney.actor.id || source.ip"]
      steps:
        - name: trigger
          when: { field: rshoney.attribution.stage, eq: trigger }
        - name: credential
          when: { field: rshoney.credential.result, eq: accepted }
"#;

fn trigger(actor: Option<&str>, ip: &str) -> Value {
    let mut v = json!({"source": {"ip": ip}, "rshoney": {"attribution": {"stage": "trigger", "vuln": ["CVE-2024-3400"]}}});
    if let Some(a) = actor {
        v["rshoney"]["actor"] = json!({"id": a});
    }
    v
}
fn accepted(actor: Option<&str>, ip: &str) -> Value {
    let mut v = json!({"source": {"ip": ip}, "user": {"name": "svc_backup"}, "rshoney": {"credential": {"result": "accepted"}}});
    if let Some(a) = actor {
        v["rshoney"]["actor"] = json!({"id": a});
    }
    v
}

#[test]
fn sequence_in_order_with_key_fallback() {
    let env = env();
    let mut e = engine(pack(SEQ), env.clone());
    assert!(
        e.process(&ev(&env, trigger(None, "198.51.100.5")))
            .is_empty()
    );
    advance(&env, 3_600);
    let a = e.process(&ev(&env, accepted(None, "198.51.100.5")));
    let alert = opened(&a)[0];
    assert_eq!(alert.title, "chain for 198.51.100.5");
    assert_eq!(alert.evidence.len(), 2);
    assert!(alert.entities.vulnerability.contains("CVE-2024-3400"));
    assert!(alert.entities.user.contains("svc_backup"));
    assert_eq!(alert.event_count, 2);
}

#[test]
fn sequence_completes_when_steps_arrive_out_of_order() {
    let env = env();
    let mut e = engine(pack(SEQ), env.clone());
    advance(&env, 7_200);
    // The credential use (event time now) arrives first ...
    assert!(
        e.process(&ev(&env, accepted(Some("act_9"), "203.0.113.1")))
            .is_empty()
    );
    // ... then the trigger, stamped one hour earlier, arrives late but within lateness of
    // the sequence span: the chain is in order by event time.
    let a = e.process(&ev_ago(&env, 3_600, trigger(Some("act_9"), "203.0.113.2")));
    assert_eq!(opened_rules(&a), vec!["s.trigger-cred"]);
}

#[test]
fn sequence_ignores_reverse_event_time_order() {
    let env = env();
    let mut e = engine(pack(SEQ), env.clone());
    advance(&env, 7_200);
    assert!(
        e.process(&ev(&env, trigger(Some("act_9"), "203.0.113.1")))
            .is_empty()
    );
    // A credential use whose event time precedes the trigger does not complete the chain.
    assert!(
        e.process(&ev_ago(&env, 600, accepted(Some("act_9"), "203.0.113.1")))
            .is_empty()
    );
}

#[test]
fn sequence_drops_events_too_late_for_the_span() {
    let env = env();
    let mut e = engine(pack(SEQ), env.clone());
    advance(&env, 3 * 86_400);
    assert!(
        e.process(&ev(&env, accepted(Some("act_1"), "203.0.113.1")))
            .is_empty()
    );
    // Older than now - (1 day + 5 min lateness): dropped and counted.
    let a = e.process(&ev_ago(
        &env,
        86_400 + 301,
        trigger(Some("act_1"), "203.0.113.1"),
    ));
    assert!(a.is_empty());
    assert_eq!(e.stats().rules["s.trigger-cred"].late_events, 1);
}

#[test]
fn first_seen_new_values_each_get_an_alert() {
    let env = env();
    let rules = r#"
  - id: f.vuln
    version: 1
    severity: medium
    title: "new {{$values}}"
    when: { field: rshoney.attribution.vuln, exists: true }
    first_seen: { value: rshoney.attribution.vuln }
"#;
    let mut e = engine(pack(rules), env.clone());
    let v = |cves: Value| json!({"rshoney": {"attribution": {"vuln": cves}}, "source": {"ip": "192.0.2.9"}});
    let a = e.process(&ev(&env, v(json!(["CVE-1"]))));
    assert_eq!(opened(&a)[0].title, "new CVE-1");
    assert!(e.process(&ev(&env, v(json!(["CVE-1"])))).is_empty());
    let a = e.process(&ev(&env, v(json!(["CVE-1", "CVE-2"]))));
    assert_eq!(opened(&a)[0].title, "new CVE-2");
    assert_eq!(e.open_alerts().len(), 2);
    assert_eq!(e.state_store_stats().entries, 2);
}

#[test]
fn first_seen_change_reports_source_class_changes() {
    let env = env();
    let rules = r#"
  - id: f.class
    version: 1
    severity: low
    title: "{{source.ip}}: {{$values}}"
    when: { field: rshoney.attribution.source_class, exists: true }
    first_seen: { value: rshoney.attribution.source_class, by: [source.ip], mode: change }
"#;
    let mut e = engine(pack(rules), env.clone());
    let c = |ip: &str, class: &str| json!({"source": {"ip": ip}, "rshoney": {"attribution": {"source_class": class}}});
    assert!(
        e.process(&ev(&env, c("192.0.2.1", "commodity_bot")))
            .is_empty(),
        "first value is recorded silently"
    );
    assert!(
        e.process(&ev(&env, c("192.0.2.1", "commodity_bot")))
            .is_empty()
    );
    assert!(
        e.process(&ev(&env, c("192.0.2.2", "hands_on_operator")))
            .is_empty()
    );
    let a = e.process(&ev(&env, c("192.0.2.1", "hands_on_operator")));
    assert_eq!(
        opened(&a)[0].title,
        "192.0.2.1: commodity_bot → hands_on_operator"
    );
}

#[test]
fn absence_for_declared_and_learned_groups() {
    let env = env();
    let rules = r#"
  - id: a.silent
    version: 1
    severity: medium
    title: "{{rshoney.decoy.id}} silent for {{$idle}}"
    when: { field: rshoney.decoy.id, exists: true }
    absence: { after: 6h, by: [rshoney.decoy.id], expected: [dcy_declared] }
    auto_close: 1h
"#;
    let mut e = engine(pack(rules), env.clone());
    e.process(&ev(
        &env,
        json!({"rshoney": {"decoy": {"id": "dcy_learned"}}}),
    ));
    advance(&env, 5 * 3_600);
    assert!(e.tick(env.now()).is_empty());
    advance(&env, 3_600);
    let a = e.tick(env.now());
    let mut titles: Vec<String> = opened(&a).iter().map(|x| x.title.clone()).collect();
    titles.sort();
    assert_eq!(
        titles,
        vec!["dcy_declared silent for 6h", "dcy_learned silent for 6h"]
    );
    let alert = opened(&a)[0];
    assert!(alert.evidence.is_empty());
    assert_eq!(alert.entities.decoy.len(), 1);

    // dcy_learned speaks again; both alerts go quiet for their 1 h auto-close. dcy_declared
    // stays silent and is reported again 6 h after its last report.
    advance(&env, 1_800);
    e.process(&ev(
        &env,
        json!({"rshoney": {"decoy": {"id": "dcy_learned"}}}),
    ));
    advance(&env, 1_800);
    let a = e.tick(env.now());
    assert_eq!(
        kinds(&a),
        vec!["closed", "closed"],
        "both quiet for 1 h since the firing"
    );
    advance(&env, 5 * 3_600);
    let a = e.tick(env.now());
    assert_eq!(opened(&a).len(), 1);
    assert_eq!(opened(&a)[0].title, "dcy_declared silent for 12h");
}

#[test]
fn match_rule_events_without_timestamp_use_engine_clock() {
    let env = env();
    let mut e = engine(
        pack("  - {id: m, version: 1, severity: low, title: t, when: {field: k, eq: 1}}\n"),
        env.clone(),
    );
    let a = e.process(&json!({"k": 1}));
    let alert = opened(&a)[0];
    assert_eq!(alert.first_seen, now(&env));
    assert_eq!(e.stats().timestamps_missing, 1);
    // Far-future timestamps are clamped to the clock.
    let a = e.process(&json!({"k": 1, "@timestamp": "2099-01-01T00:00:00Z"}));
    assert!(matches!(&a[0], AlertAction::Updated { alert, .. } if alert.last_seen == now(&env)));
    assert_eq!(e.stats().timestamps_clamped, 1);
    // Non-objects and ignored datasets.
    assert!(e.process(&json!([1, 2])).is_empty());
    assert!(
        e.process(&json!({"k": 1, "event": {"dataset": "rshoney.alert"}}))
            .is_empty()
    );
    assert_eq!(e.stats().events_rejected, 1);
    assert_eq!(e.stats().events_ignored, 1);
}
