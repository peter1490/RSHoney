//! Compiler unit tests (helpers; the pipeline is exercised end to end in
//! `tests/compiler_e2e.rs`).

use super::*;
use crate::compiler::ir::PartIr;
use rsh_profile::spec::{ConnectionSpec, ExactMatchSpec, ResponseSpec};

#[test]
fn flow_names_have_no_dots_and_are_bounded() {
    assert_eq!(
        flow_name("after-", "flow.login-then-account.0"),
        "after-flow-login-then-account-0"
    );
    assert_eq!(flow_name("enter-", &"x".repeat(300)).len(), 128);
}

#[test]
fn merged_latency_classes_resolve_per_answer() {
    let mut alias = HashMap::new();
    assert_eq!(merged_latency(&alias, "a", "fast-again"), "fast-again");
    alias.insert("a\nfast-again".to_owned(), "fast".to_owned());
    alias.insert("a\nfast".to_owned(), "quick".to_owned());
    // Chains resolve to their end; other answers and other classes are untouched.
    assert_eq!(merged_latency(&alias, "a", "fast-again"), "quick");
    assert_eq!(merged_latency(&alias, "a", "slow"), "slow");
    assert_eq!(merged_latency(&alias, "b", "fast-again"), "fast-again");
    // A cycle (never built by the compiler) still ends.
    alias.insert("a\nquick".to_owned(), "fast-again".to_owned());
    let _ = merged_latency(&alias, "a", "fast");
}

#[test]
fn empty_request_tokens_are_keyed_by_an_exact_class_rule() {
    let key = crate::compiler::plan::KeyPlan::Exact {
        method: b"GET".to_vec(),
        target: Vec::new(),
    };
    let (m, conds) = key.matcher();
    assert!(matches!(m, MatchSpec::Class(ref c) if c.validated));
    assert_eq!(conds.len(), 2);
    assert!(
        matches!(&conds[1], ConditionSpec::Target(t) if t.equals.as_ref().is_some_and(|e| e.0.is_empty()))
    );
    let key = crate::compiler::plan::KeyPlan::Exact {
        method: b"GET".to_vec(),
        target: b"/".to_vec(),
    };
    assert!(matches!(key.matcher(), (MatchSpec::Exact(_), ref c) if c.is_empty()));
}

#[test]
fn route_ids_are_sanitised() {
    assert_eq!(ident("e2e-http.get-root.0"), "e2e-http.get-root.0");
    assert_eq!(ident("/odd id"), "r-odd-id");
    assert!(ident(&"a".repeat(500)).len() <= 128);
}

#[test]
fn content_length_is_split_only_when_it_equals_the_body() {
    let rx = b"Content-Length: 35\r\nXContent-Length: 35";
    let parts = [PartIr {
        range: 0..18,
        field: None,
    }];
    let (name, digits, rest) = emit::content_length_split(&parts, rx, 35).unwrap();
    assert_eq!(&rx[name], b"Content-Length: ");
    assert_eq!(&rx[digits], b"35");
    assert!(rest.is_empty());
    assert!(emit::content_length_split(&parts, rx, 34).is_none());
    let other = [PartIr {
        range: 20..39,
        field: None,
    }];
    assert!(emit::content_length_split(&other, rx, 35).is_none());
    let with_field = [PartIr {
        range: 0..18,
        field: Some("f".into()),
    }];
    assert!(emit::content_length_split(&with_field, rx, 35).is_none());
}

#[test]
fn a_written_value_is_echoed_only_when_the_configuration_says_so() {
    assert!(!CompilerConfig::default().echo_written_values);
    let on = CompilerConfig::from_yaml("echo_written_values: true").unwrap();
    assert!(on.echo_written_values);
}

#[test]
fn configuration_is_validated() {
    assert!(CompilerConfig::from_yaml("generalise: { holdout: 1.0 }\n").is_err());
    assert!(CompilerConfig::from_yaml("generalise: { min_members: 1 }\n").is_err());
    assert!(CompilerConfig::from_yaml("unknown: 1\n").is_err());
    let c = CompilerConfig::from_yaml("profile: { vendor: v }\npartial: true\n").unwrap();
    assert_eq!(c.profile.vendor.as_deref(), Some("v"));
    assert!(c.partial);
    assert_eq!(c.inline_body_max, 256);
}

fn route(id: &str, target: &str, status: &str) -> RouteSpec {
    RouteSpec {
        id: id.into(),
        layer: None,
        matcher: MatchSpec::Exact(ExactMatchSpec {
            method: ByteLit(b"GET".to_vec()),
            target: ByteLit(target.as_bytes().to_vec()),
        }),
        when: None,
        priority: 0,
        response: ResponseSpec {
            status: Some(TemplateSource::Text(status.into())),
            headers: Vec::new(),
            body: None,
            framing: rsh_profile::spec::FramingSpec::ContentLength,
            connection: ConnectionSpec::Close,
            line_ending: rsh_profile::spec::LineEndingSpec::Crlf,
            send_body: true,
            raw: None,
            handler: None,
            silent: false,
        },
        latency: None,
        vars: IndexMap::new(),
        events: Vec::new(),
        signature: None,
        stage: None,
        handoff: false,
        evidence: None,
        before_body: None,
        forms: Vec::new(),
    }
}

#[test]
fn learn_diff_classifies_added_removed_changed_and_generalised() {
    let old: BTreeMap<String, RouteSpec> = [
        ("a".to_owned(), route("a", "/a", "HTTP/1.1 200 OK")),
        ("b".to_owned(), route("b", "/b", "HTTP/1.1 200 OK")),
        ("c".to_owned(), route("c", "/c", "HTTP/1.1 200 OK")),
    ]
    .into_iter()
    .collect();
    let new = vec![
        route("a", "/a", "HTTP/1.1 200 OK"),
        route("b", "/b", "HTTP/1.1 404 Not Found"),
        route("d", "/d", "HTTP/1.1 200 OK"),
        route("class.x", "/x", "HTTP/1.1 404 Not Found"),
    ];
    let mut prov = Provenance::default();
    for (r, tier) in [
        ("a", "exact"),
        ("b", "exact"),
        ("d", "exact"),
        ("class.x", "class"),
    ] {
        prov.routes.push(RouteProvenance {
            route: r.into(),
            tier: tier.into(),
            members: vec!["m".into()],
            exemplar: RunRef::default(),
            wire: Vec::new(),
            generators: BTreeMap::new(),
            derived: None,
        });
    }
    let (added, removed, changed, generalised, unchanged) =
        learn::diff_routes(&old, None, &new, &prov);
    assert_eq!(
        added.iter().map(|c| c.route.as_str()).collect::<Vec<_>>(),
        ["d"]
    );
    assert_eq!(
        removed.iter().map(|c| c.route.as_str()).collect::<Vec<_>>(),
        ["c"]
    );
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].detail, "response");
    assert_eq!(
        generalised
            .iter()
            .map(|c| c.route.as_str())
            .collect::<Vec<_>>(),
        ["class.x"]
    );
    assert_eq!(unchanged, 1);
}

#[test]
fn replica_dispositions_map_to_engine_actions() {
    use crate::replica::after_of;
    use rsh_http::After;
    use rsh_profile::ConnectionDisposition as D;
    assert_eq!(after_of(D::KeepAlive), After::KeepAlive);
    assert_eq!(after_of(D::Close), After::Close);
    assert_eq!(after_of(D::Reset), After::Reset);
    assert_eq!(
        after_of(D::Hang(std::time::Duration::from_millis(1500))),
        After::Hang { duration_ms: 1500 }
    );
}

fn exchange(req: &str) -> (Vec<u8>, Vec<u8>) {
    (
        req.as_bytes().to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )
}

#[test]
fn send_bounds_end_each_burst_of_sends() {
    let a = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
    let b = "GET /b HTTP/1.1\r\nHost: x\r\n\r\n";
    let r = crate::analysis::tests::run(0, 1, "p", 0, &[exchange(a), exchange(b)], &[]);
    assert_eq!(
        request::send_bounds(&r.run),
        vec![a.len(), a.len() + b.len()]
    );
}

#[test]
fn a_late_server_fin_is_an_idle_close_and_an_early_one_is_not() {
    use crate::capture::model::{OutcomeKind, Party};
    let mut r = crate::analysis::tests::run(
        0,
        1,
        "p",
        0,
        &[exchange("GET / HTTP/1.1\r\nHost: x\r\n\r\n")],
        &[],
    );
    // The helper's response arrives at 100 µs.
    r.run.outcome.kind = OutcomeKind::Fin;
    r.run.outcome.by = Party::Server;
    r.run.outcome.t_us = 65_000_100;
    assert_eq!(plan::idle_gap_us(&r.run), Some(65_000_000));
    r.run.outcome.by = Party::Client;
    assert_eq!(plan::idle_gap_us(&r.run), None);
    // A client write after the last response: the server was waiting for the client.
    r.run.outcome.by = Party::Server;
    r.run.events.push(crate::capture::model::ChunkEvent {
        t_us: 200,
        dir: crate::capture::model::Dir::Tx,
        off: 0,
        len: 1,
    });
    assert_eq!(plan::idle_gap_us(&r.run), None);
}

#[test]
fn requests_with_a_withheld_body_are_not_complete() {
    let policy = rsh_http::ConnPolicy::default();
    let full = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi";
    let r = crate::analysis::tests::run(0, 1, "p", 0, &[exchange(full)], &[]);
    let (ex, _) = request::split_exchanges(&r.tx, &request::send_bounds(&r.run), &policy);
    assert!(plan::requests_complete(&r, &ex));
    let withheld =
        "POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 20\r\n\r\n";
    let r = crate::analysis::tests::run(0, 1, "p", 0, &[exchange(withheld)], &[]);
    let (ex, _) = request::split_exchanges(&r.tx, &request::send_bounds(&r.run), &policy);
    assert!(!plan::requests_complete(&r, &ex), "{ex:?}");
}

#[test]
fn route_files_too_large_for_the_loader_are_split_in_order() {
    let routes: Vec<RouteSpec> = (0..9)
        .map(|i| route(&format!("r{i}"), &format!("/{i}"), "HTTP/1.1 200 OK"))
        .collect();
    let one = route_files(&routes, usize::MAX).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].0, "routes/compiled.yaml");
    let most = one[0].1.len() / 3;
    let parts = route_files(&routes, most).unwrap();
    assert!(parts.len() > 2, "{}", parts.len());
    // Path order is the order of the routes, which the loader keeps.
    let names: Vec<&String> = parts.iter().map(|(n, _)| n).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    let mut ids = Vec::new();
    for (name, text) in &parts {
        assert!(text.len() <= most, "{} > {most}", text.len());
        let file: RouteFileSpec = rsh_profile::spec::from_yaml(name, text.as_bytes()).unwrap();
        ids.extend(file.routes.into_iter().map(|r| r.id));
    }
    let expected: Vec<String> = routes.iter().map(|r| r.id.clone()).collect();
    assert_eq!(ids, expected);
    assert!(route_files(&[], most).unwrap().is_empty());
}

#[test]
fn a_replay_sends_the_persona_facts_and_keeps_those_the_persona_does_not_hold() {
    let reference: crate::target::TargetDef = serde_yaml_ng::from_str(
        "ref: illustrative\nvariant: A\nhost: a.test\nservices: {}\n\
         facts: { host: [ref-01], users.emails: [a@a.test] }\n",
    )
    .unwrap();
    let t = candidate_target(
        &reference,
        &serde_json::json!({"host": "decoy-01"}),
        "replica",
    );
    assert_eq!(t.variant, "replica");
    assert_eq!(t.facts["host"], ["decoy-01"]);
    assert_eq!(t.facts["users.emails"], ["a@a.test"]);
}
