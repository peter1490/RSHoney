//! Property tests: no panic and no terminal control on any server answer; the sanitiser and the
//! JSON re-encoder hold for arbitrary input.

use std::sync::{Arc, Mutex};

use proptest::prelude::*;
use serde_json::{Value, json};

use rsh_cli::filter::{CatalogField, check, check_fields};
use rsh_cli::output::json::reencode;
use rsh_cli::output::sanitize::{is_unsafe_char, sanitize};
use rsh_cli::output::table::Table;
use rsh_cli::problem::Problem;

use crate::harness::{ALERT, rsh};
use crate::server::{Reply, Server};

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u64>().prop_map(|n| json!(n)),
        any::<f64>()
            .prop_filter("finite", |f| f.is_finite())
            .prop_map(|f| json!(f)),
        any::<String>().prop_map(Value::String),
        "[\\x00-\\x1f\\x7f-\\u{9f}\\u{202a}-\\u{202e}\\u{2066}-\\u{2069}a\\\\\"]{0,12}"
            .prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(any::<String>(), inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn no_unsafe(s: &str, allow_newline: bool) -> bool {
    s.chars()
        .all(|c| (allow_newline && c == '\n') || !is_unsafe_char(c))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn sanitize_never_lets_control_through(s in any::<String>()) {
        prop_assert!(no_unsafe(&sanitize(&s), false));
    }

    #[test]
    fn catalog_checks_never_panic_and_stay_safe(
        q in any::<String>(),
        fields in prop::collection::vec((any::<String>(), "[a-z]{0,9}", any::<Option<Vec<String>>>()), 0..6),
    ) {
        let catalog: Vec<CatalogField> = fields
            .into_iter()
            .map(|(name, ty, values)| CatalogField { name, ty, values })
            .collect();
        if let Ok(summary) = check(&q) {
            let problems = check_fields(&summary, &catalog);
            prop_assert!(problems.len() <= 10);
            prop_assert!(problems.iter().all(|p| no_unsafe(p, false)));
        }
    }

    #[test]
    fn tables_never_carry_control(cells in prop::collection::vec(any::<String>(), 1..12)) {
        let mut t = Table::new(cells.iter().take(3).cloned());
        for chunk in cells.chunks(3) {
            t.row(chunk.to_vec());
        }
        prop_assert!(no_unsafe(&t.render(Some(20)), true));
        prop_assert!(no_unsafe(&t.render(None), true));
    }

    #[test]
    fn reencoding_keeps_the_value_and_escapes_control(v in arb_json(), pretty in any::<bool>()) {
        let bytes = serde_json::to_vec(&v).unwrap_or_default();
        let out = reencode(&bytes, pretty).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(no_unsafe(&out, true));
        // Compared with what a parser reads from the input (floats are not round-tripped
        // bit-exactly by serde_json without `float_roundtrip`; the text is kept verbatim).
        let back: Value = serde_json::from_str(&out).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let want: Value = serde_json::from_slice(&bytes).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(back, want);
        if !pretty && !String::from_utf8_lossy(&bytes).chars().any(is_unsafe_char) {
            prop_assert_eq!(out.as_bytes(), &bytes[..], "safe input is passed through byte for byte");
        }
    }

    #[test]
    fn reencoding_arbitrary_bytes_never_panics(b in prop::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(out) = reencode(&b, false) {
            prop_assert!(no_unsafe(&out, true));
        }
    }

    #[test]
    fn problem_parsing_never_panics(
        status in any::<u16>(),
        ctype in prop::option::of(prop_oneof![
            Just("application/problem+json".to_owned()),
            Just("application/json; charset=utf-8".to_owned()),
            Just("text/html".to_owned()),
            any::<String>(),
        ]),
        body in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..512),
            arb_json().prop_map(|v| serde_json::to_vec(&v).unwrap_or_default()),
            (any::<String>(), any::<String>()).prop_map(|(c, d)| serde_json::to_vec(
                &json!({"code": c, "title": d, "detail": d, "errors": [{"field": c, "message": d}]})).unwrap_or_default()),
        ],
    ) {
        let _ = Problem::parse(status, ctype.as_deref(), &body);
        let _ = Problem::bare(status);
    }
}

/// One server for many cases: each case sets the next answer.
fn shared_server() -> (Server, Arc<Mutex<Option<Reply>>>) {
    let next: Arc<Mutex<Option<Reply>>> = Arc::new(Mutex::new(None));
    let n2 = next.clone();
    let s = Server::start(move |_| {
        let mut g = n2.lock().expect("next");
        match g.as_ref() {
            Some(Reply::Raw(b)) => Reply::Raw(b.clone()),
            Some(Reply::Bytes(s, t, b, h)) => Reply::Bytes(*s, t.clone(), b.clone(), h.clone()),
            _ => {
                *g = None;
                Reply::Close
            }
        }
    });
    (s, next)
}

fn check_run(url: &str, args: &[&str]) -> Result<(), TestCaseError> {
    let mut all = vec!["--timeout", "2"];
    all.extend_from_slice(args);
    let o = rsh(url).args(all).run();
    prop_assert!(
        [0, 1, 3, 4, 5, 6].contains(&o.code),
        "exit {}: {}",
        o.code,
        o.err
    );
    prop_assert!(no_unsafe(&o.out, true), "stdout: {:?}", o.out);
    prop_assert!(no_unsafe(&o.err, true), "stderr: {:?}", o.err);
    prop_assert!(!o.all().contains(crate::harness::KEY));
    Ok(())
}

const RUNS: [&[&str]; 4] = [
    &["whoami"],
    &["-o", "json", "alerts", "ls"],
    &["alerts", "ls"],
    &["-o", "jsonl", "alerts", "ls", "--all", "--max-items", "50"],
];

#[test]
fn arbitrary_raw_responses_never_panic() {
    let (s, next) = shared_server();
    let url = s.url();
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 48,
        ..ProptestConfig::default()
    });
    let strategy = (
        prop_oneof![
            prop::collection::vec(any::<u8>(), 0..512),
            (200u16..600, prop::collection::vec(any::<u8>(), 0..256)).prop_map(|(st, b)| {
                let mut v = format!("HTTP/1.1 {st} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", b.len()).into_bytes();
                v.extend_from_slice(&b);
                v
            }),
        ],
        0usize..RUNS.len(),
    );
    let result = runner.run(&strategy, |(bytes, which)| {
        *next.lock().expect("next") = Some(Reply::Raw(bytes));
        check_run(&url, RUNS[which])
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}

#[test]
fn arbitrary_status_headers_and_bodies_never_panic() {
    let (s, next) = shared_server();
    let url = s.url();
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 64,
        ..ProptestConfig::default()
    });
    let header = (
        "[a-z][a-z0-9-]{0,15}".prop_filter("framing headers", |n| {
            !matches!(
                n.as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "retry-after"
                    | "content-type"
            )
        }),
        "[ -~]{0,40}",
    );
    let strategy = (
        200u16..600,
        prop_oneof![
            Just("application/json".to_owned()),
            Just("application/problem+json".to_owned()),
            Just("text/html".to_owned()),
            Just("application/octet-stream".to_owned()),
            "[ -~]{0,30}",
        ],
        prop::collection::vec(header, 0..6),
        prop_oneof![
            prop::collection::vec(any::<u8>(), 0..512),
            arb_json().prop_map(|v| serde_json::to_vec(&v).unwrap_or_default()),
            arb_json().prop_map(|v| serde_json::to_vec(&json!({"items": [v], "next_cursor": null})).unwrap_or_default()),
            (any::<String>(), any::<String>(), arb_json()).prop_map(|(c, d, x)| serde_json::to_vec(&json!({
                "type": "about:blank", "title": d, "status": 403, "code": c, "detail": d, "approval_id": c,
                "errors": [{"field": c, "message": d, "x": x}], "request_id": d, "module": c})).unwrap_or_default()),
        ],
        0usize..RUNS.len(),
    );
    let result = runner.run(&strategy, |(status, ctype, headers, body, which)| {
        *next.lock().expect("next") = Some(Reply::Bytes(status, ctype, body, headers));
        check_run(&url, RUNS[which])?;
        check_run(&url, &["-o", "json", "alerts", "get", ALERT])
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}

#[test]
fn arbitrary_list_rows_print_safely_and_exactly() {
    let (s, next) = shared_server();
    let url = s.url();
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 48,
        ..ProptestConfig::default()
    });
    let row = prop::collection::btree_map(
        prop_oneof![
            Just("id".to_owned()),
            Just("title".to_owned()),
            Just("status".to_owned()),
            any::<String>()
        ],
        arb_json(),
        0..6,
    );
    let result = runner.run(&prop::collection::vec(row, 0..5), |rows| {
        let page = json!({"items": rows, "next_cursor": null});
        let body = serde_json::to_vec(&page).unwrap_or_default();
        *next.lock().expect("next") = Some(Reply::Bytes(
            200,
            "application/json".into(),
            body.clone(),
            vec![],
        ));
        for fmt in ["table", "json"] {
            let o = rsh(&url).args(["-o", fmt, "alerts", "ls"]).run();
            prop_assert_eq!(o.code, 0, "{}", o.err);
            prop_assert!(no_unsafe(&o.out, true), "{:?}", o.out);
            prop_assert!(no_unsafe(&o.err, true), "{:?}", o.err);
            if fmt == "json" {
                let back: Value =
                    serde_json::from_str(&o.out).map_err(|e| TestCaseError::fail(e.to_string()))?;
                let want: Value = serde_json::from_slice(&body)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert_eq!(&back, &want);
            }
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}
