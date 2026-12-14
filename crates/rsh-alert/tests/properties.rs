//! Property tests: arbitrary JSON events and arbitrary rule files never panic and finish in
//! bounded time.

mod common;

use std::time::{Duration, Instant};

use common::*;
use proptest::prelude::*;
use rsh_alert::{EngineConfig, Limits, RulePack};
use rsh_base::Env;
use serde_json::{Map, Value};

/// Keys that rules read, so arbitrary events often reach rule paths.
const KEYS: &[&str] = &[
    "rshoney",
    "decoy",
    "id",
    "exposure",
    "attribution",
    "source_class",
    "stage",
    "vuln",
    "source",
    "ip",
    "event",
    "dataset",
    "@timestamp",
    "user",
    "name",
    "honeytoken",
    "action",
    "observed_on",
    "credential",
    "directory_match",
    "confirmed_valid",
    "triage",
    "status",
    "estate",
    "product_run",
    "exposed_assets",
    "artifact",
    "family",
    "containment",
    "breach",
    "actor",
    "session",
    "k",
    "v",
    "rshoney.decoy.id",
    "source.ip",
];
const STRINGS: &[&str] = &[
    "internal",
    "external_branded",
    "tripped",
    "production",
    "research_scanner",
    "commodity_bot",
    "targeted",
    "own_tooling",
    "hands_on_operator",
    "execution",
    "interactive",
    "trigger",
    "rshoney.credential",
    "rshoney.command",
    "rshoney.alert",
    "confirmed",
    "candidate",
    "10.1.2.3",
    "::ffff:10.0.0.1",
    "203.0.113.5",
    "CVE-2024-21762",
    "2026-12-14T00:00:00Z",
    "2026-12-13T23:59:59.999+01:00",
    "9999-12-31T23:59:59Z",
    "-0001-01-01T00:00:00Z",
    "",
    "x",
];

fn arb_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<f64>()
            .prop_map(|f| serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)),
        prop::sample::select(STRINGS).prop_map(|s| Value::String(s.to_owned())),
        ".{0,40}".prop_map(Value::String),
    ]
}

fn arb_json() -> impl Strategy<Value = Value> {
    arb_leaf().prop_recursive(6, 64, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::vec(
                (
                    prop_oneof![prop::sample::select(KEYS).prop_map(str::to_owned), ".{0,8}"],
                    inner
                ),
                0..8
            )
            .prop_map(|kv| Value::Object(kv.into_iter().collect::<Map<String, Value>>())),
        ]
    })
}

fn arb_event() -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => prop::collection::vec((prop::sample::select(KEYS).prop_map(str::to_owned), arb_json()), 0..10)
            .prop_map(|kv| Value::Object(kv.into_iter().collect())),
        1 => arb_json(),
    ]
}

fn all_rules() -> RulePack {
    let mut p = RulePack::default_pack().unwrap();
    for mut r in RulePack::example_pack().unwrap().rules {
        r.enabled = true;
        p.rules.push(r);
    }
    p
}

fn small_limits() -> EngineConfig {
    EngineConfig {
        limits: Limits {
            max_groups_per_rule: 64,
            max_entries_per_group: 32,
            max_open_alerts: 64,
            max_absence_groups: 64,
            ..Limits::default()
        },
        ..EngineConfig::default()
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_events_never_panic(events in prop::collection::vec((arb_event(), 0u64..4_000), 1..40)) {
        let env = env();
        let mut e = engine_cfg(all_rules(), env.clone(), small_limits());
        let start = Instant::now();
        for (ev, gap) in &events {
            advance(&env, *gap);
            for a in e.process(ev) {
                prop_assert!(serde_json::to_string(&a).is_ok());
            }
            if gap % 7 == 0 {
                e.tick(env.now());
            }
        }
        let snap = e.snapshot().to_json().unwrap();
        let mut r = engine_cfg(all_rules(), env.clone(), small_limits());
        r.restore(rsh_alert::EngineSnapshot::from_json(&snap).unwrap()).unwrap();
        prop_assert!(start.elapsed() < Duration::from_secs(20));
        prop_assert!(e.open_alerts().len() <= 64);
    }

    #[test]
    fn arbitrary_events_stamped_now_never_panic(events in prop::collection::vec(arb_event(), 1..40)) {
        let env = env();
        let mut e = engine_cfg(all_rules(), env.clone(), small_limits());
        for ev in events {
            let ev = match ev {
                Value::Object(_) => common::ev(&env, ev),
                other => other,
            };
            let _ = e.process(&ev);
            advance(&env, 13);
        }
        let _ = e.tick(env.now());
    }

    #[test]
    fn arbitrary_rule_text_never_panics(src in ".{0,400}") {
        let _ = RulePack::from_yaml(&src);
        let _ = EngineConfig::from_yaml(&src);
    }

    #[test]
    fn arbitrary_rule_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        let src = String::from_utf8_lossy(&bytes);
        let _ = RulePack::from_yaml(&src);
    }
}

// Structured random rule files: plausible shapes with random operators, operands, kinds and
// keys, so the loader's every branch and the engine's every rule kind see odd input. Each file
// is generated either well-typed (it should load, so the engine runs it) or hostile (it mixes
// in wrong operands, unknown keys and broken templates, so the loader must reject it cleanly).

fn pick<T: Clone + std::fmt::Debug + 'static>(
    valid: bool,
    good: &[T],
    bad: &[T],
) -> BoxedStrategy<T> {
    let good = prop::sample::select(good.to_vec());
    if valid {
        good.boxed()
    } else {
        prop_oneof![1 => good, 1 => prop::sample::select(bad.to_vec())].boxed()
    }
}

fn arb_leaf_condition(valid: bool) -> BoxedStrategy<String> {
    let field = prop::sample::select(KEYS.to_vec());
    let typed = prop_oneof![
        (
            prop::sample::select(vec!["eq", "ne"]),
            prop::sample::select(vec!["1", "-3.5", "true", "x", "''", "internal"])
        )
            .prop_map(|(o, v)| (o, v.to_owned())),
        (
            prop::sample::select(vec!["in", "not_in"]),
            prop::sample::select(vec!["[a, b, 1]", "[internal, true]"])
        )
            .prop_map(|(o, v)| (o, v.to_owned())),
        prop::sample::select(vec![
            "10.0.0.0/8",
            "[10.0.0.0/8, '2001:db8::/32']",
            "'::/0'"
        ])
        .prop_map(|v| ("cidr", v.to_owned())),
        (
            prop::sample::select(vec!["prefix", "suffix", "contains"]),
            "[a-z0-9 ._-]{0,12}"
        )
            .prop_map(|(o, v)| (o, format!("'{v}'"))),
        prop::sample::select(vec!["'(a+)+$'", "'^CVE-\\d{4}-'", "'.*'"])
            .prop_map(|v| ("regex", v.to_owned())),
        (
            prop::sample::select(vec!["gt", "gte", "lt", "lte"]),
            -5i64..20
        )
            .prop_map(|(o, n)| (o, n.to_string())),
        (
            prop::sample::select(vec!["before", "after"]),
            prop::sample::select(vec!["2026-01-01T00:00:00Z", "2027-06-01T12:00:00+02:00"])
        )
            .prop_map(|(o, v)| (o, v.to_owned())),
        (
            prop::sample::select(vec!["older_than", "newer_than"]),
            prop::sample::select(vec!["1h", "10m", "2d"])
        )
            .prop_map(|(o, v)| (o, v.to_owned())),
        any::<bool>().prop_map(|b| ("exists", b.to_string())),
    ];
    let hostile = (
        prop::sample::select(vec![
            "eq",
            "in",
            "cidr",
            "regex",
            "gt",
            "before",
            "older_than",
            "exists",
            "equals",
            "",
        ]),
        prop::sample::select(vec![
            "null",
            "[]",
            "{a: 1}",
            "bad/99",
            "'(unclosed'",
            "x",
            "[1, [2]]",
        ]),
    )
        .prop_map(|(o, v)| (o, v.to_owned()));
    let op = if valid {
        typed.boxed()
    } else {
        prop_oneof![1 => typed, 1 => hostile].boxed()
    };
    (field, op, any::<bool>())
        .prop_map(|(f, (o, v), ci)| {
            if o.is_empty() {
                format!("{{field: '{f}'}}")
            } else if ci
                && !matches!(
                    o,
                    "gt" | "gte"
                        | "lt"
                        | "lte"
                        | "exists"
                        | "before"
                        | "after"
                        | "older_than"
                        | "newer_than"
                        | "cidr"
                )
            {
                format!("{{field: '{f}', {o}: {v}, ci: true}}")
            } else {
                format!("{{field: '{f}', {o}: {v}}}")
            }
        })
        .boxed()
}

fn arb_condition(valid: bool) -> BoxedStrategy<String> {
    let min = usize::from(valid);
    arb_leaf_condition(valid)
        .prop_recursive(4, 16, 4, move |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), min..4)
                    .prop_map(|v| format!("{{all: [{}]}}", v.join(", "))),
                prop::collection::vec(inner.clone(), min..4)
                    .prop_map(|v| format!("{{any: [{}]}}", v.join(", "))),
                inner.clone().prop_map(|c| format!("{{not: {c}}}")),
                Just("true".to_owned()),
            ]
        })
        .boxed()
}

fn arb_kind(valid: bool) -> BoxedStrategy<String> {
    let by = pick(
        valid,
        &[
            "[source.ip]",
            "['rshoney.actor.id || source.ip', k]",
            "[rshoney.decoy.id]",
        ],
        &["[]", "[a b]", "x"],
    );
    let window = pick(valid, &["1s", "10m", "1d", "1h30m"], &["0s", "bad"]);
    let wtype = pick(valid, &["sliding", "tumbling"], &["weird"]);
    let after = pick(valid, &["1h", "1s", "10m"], &["0s"]);
    let fs_value = pick(
        valid,
        &["v", "rshoney.attribution.vuln", "user.name"],
        &["a..b"],
    );
    let mode = pick(valid, &["new", "change"], &["odd"]);
    prop_oneof![
        Just(String::new()).boxed(),
        (window, wtype, by.clone(), u64::from(valid)..12, any::<bool>())
            .prop_map(|(w, t, b, n, d)| format!(
                ", threshold: {{window: {w}, type: {t}, by: {b}, gte: {n}{}}}",
                if d { ", distinct: user.name" } else { "" }
            ))
            .boxed(),
        (any::<bool>(), by.clone(), arb_condition(valid), arb_condition(valid))
            .prop_map(|(o, b, c1, c2)| format!(
                ", sequence: {{ordered: {o}, within: 1h, by: {b}, steps: [{{name: a, when: {c1}}}, {{name: b, when: {c2}}}]}}"
            ))
            .boxed(),
        (by.clone(), after)
            .prop_map(|(b, a)| format!(", absence: {{after: {a}, by: {b}}}"))
            .boxed(),
        (fs_value, mode, by)
            .prop_map(|(v, m, b)| format!(", first_seen: {{value: '{v}', by: {b}, mode: {m}}}"))
            .boxed(),
    ]
    .boxed()
}

fn arb_rule(valid: bool) -> BoxedStrategy<String> {
    (
        "[a-z][a-z0-9-]{0,6}",
        pick(valid, &["informational", "low", "medium", "high", "critical"], &["urgent"]),
        pick(
            valid,
            &["t", "'{{source.ip}} {{$count}}'", "'{{$values}} {{$entities.user}} {{$group}}'"],
            &["'{{unclosed'", "'{{$nope}}'"],
        ),
        arb_condition(valid),
        arb_kind(valid),
        pick(
            valid,
            &["", ", dedup: {by: [k]}", ", renotify: [1m]", ", auto_close: never", ", exclusive: g", ", auto_close: 1m"],
            &[", bogus: 1", ", renotify: soon"],
        ),
    )
        .prop_map(|(id, sev, title, when, kind, extra)| {
            format!("  - {{id: '{id}', version: 1, severity: {sev}, title: {title}, when: {when}{kind}{extra}}}\n")
        })
        .boxed()
}

fn arb_rule_file() -> impl Strategy<Value = String> {
    prop::bool::weighted(0.6).prop_flat_map(|valid| {
        // Indexing the id keeps ids unique in well-typed files.
        prop::collection::vec(arb_rule(valid), 1..5).prop_map(|rules| {
            let body: String = rules
                .iter()
                .enumerate()
                .map(|(i, r)| r.replacen("{id: '", &format!("{{id: 'r{i}"), 1))
                .collect();
            format!("format: 1\npack: p\nversion: 1\nrules:\n{body}")
        })
    })
}

/// The structured generator must exercise both the accepting and the rejecting loader paths.
#[test]
fn rule_file_generator_yields_valid_and_invalid_packs() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let strategy = arb_rule_file();
    let (mut ok, mut err) = (0, 0);
    for _ in 0..400 {
        let Ok(tree) = strategy.new_tree(&mut runner) else {
            continue;
        };
        match RulePack::from_yaml(&tree.current()) {
            Ok(_) => ok += 1,
            Err(e) => {
                err += 1;
                if std::env::var("SHOW_ERRS").is_ok() {
                    for i in e.issues() {
                        eprintln!("ERR {}: {}", i.location, i.message);
                    }
                    if e.issues().is_empty() {
                        eprintln!("ERR {e}");
                    }
                }
            }
        }
    }
    if std::env::var("SHOW_ERRS").is_ok() {
        eprintln!("COUNTS valid {ok}, invalid {err}");
    }
    assert!(ok >= 20 && err >= 20, "valid {ok}, invalid {err}");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn random_rule_files_load_or_fail_cleanly_and_run_bounded(
        src in arb_rule_file(),
        events in prop::collection::vec(arb_event(), 0..20),
    ) {
        let start = Instant::now();
        match RulePack::from_yaml(&src) {
            Ok(pack) => {
                let env = env();
                let mut e = engine_cfg(pack, env.clone(), small_limits());
                for ev in events {
                    let ev = match ev {
                        Value::Object(_) => common::ev(&env, ev),
                        other => other,
                    };
                    let _ = e.process(&ev);
                    advance(&env, 600);
                    let _ = e.tick(env.now());
                }
            }
            Err(err) => {
                // Every error says where and what.
                prop_assert!(!err.to_string().is_empty());
                for issue in err.issues() {
                    prop_assert!(!issue.location.is_empty() && !issue.message.is_empty());
                }
            }
        }
        prop_assert!(start.elapsed() < Duration::from_secs(20));
    }
}
