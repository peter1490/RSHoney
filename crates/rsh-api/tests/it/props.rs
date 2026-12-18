//! Property tests: arbitrary methods, paths, queries, headers, credentials and bodies through
//! the whole router never panic, never answer 500, and never leak an internal detail; the
//! filter, sort and cursor parsers accept arbitrary text without panicking.

use super::common;

use axum::body::Body;
use common::{Harness, relaxed};
use http::{HeaderName, HeaderValue, Method, Request};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_api::list::filter::{self, FilterLimits};
use rsh_api::list::{CursorPos, SortSpec};
use rsh_api::modules::sessions::model::session_fields;

/// Text that must never reach a client.
const LEAKS: &[&str] = &[
    "panicked",
    "RUST_BACKTRACE",
    ".rs:",
    "src/",
    "/Users/",
    "thread '",
    "Error {",
    "Os {",
    "Some(",
    "stack backtrace",
];

fn templates(h: &Harness) -> Vec<String> {
    let doc = h.contract().doc;
    // Event streams never end; tests/sessions.rs covers them.
    let mut paths: Vec<String> = doc["paths"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, item)| {
            !item
                .as_object()
                .unwrap()
                .values()
                .any(|op| op["x-rsh-stream"] == true)
        })
        .map(|(p, _)| p.clone())
        .collect();
    paths.extend(
        [
            "/",
            "/api",
            "/api/v1",
            "/api/v1/",
            "//api//v1//decoys",
            "/api/v1/decoys/../admin/audit",
        ]
        .map(String::from),
    );
    paths
}

fn fill(template: &str, params: &[String]) -> String {
    let mut out = String::new();
    let mut i = 0;
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest[open..].find('}').map_or(rest.len(), |c| open + c + 1);
        out.push_str(params.get(i).map(String::as_str).unwrap_or("x"));
        i += 1;
        rest = &rest[close.min(rest.len())..];
    }
    out.push_str(rest);
    out
}

fn segment() -> impl Strategy<Value = String> {
    prop_oneof![
        "[A-Za-z0-9_.~-]{0,40}",
        "(dcy|ses|alr|grt|key|apr|ksw|cra)_[0-9a-z]{26}",
        "%[0-9A-F]{2}[a-z%0-9]{0,10}",
        "[0-9a-f]{64}",
        "203\\.0\\.113\\.[0-9]{1,3}",
        "\\.\\.",
        "[^/?#]{0,8}".prop_map(|s| s.bytes().map(|b| format!("%{b:02X}")).collect()),
    ]
}

fn query() -> impl Strategy<Value = Option<String>> {
    let pair = (
        prop_oneof![
            "q",
            "sort",
            "cursor",
            "limit",
            "format",
            "from",
            "to",
            "[a-z_]{1,8}"
        ],
        prop_oneof![
            "[ -~]{0,60}",
            "(vuln|source\\.ip|decoy_id|state|started_at):[*a-z0-9:<>=/.()\" -]{0,30}",
            "[0-9-]{1,22}",
            "(csv|jsonl|json|xml)",
        ],
    )
        .prop_map(|(k, v)| {
            let enc: String = v
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            format!("{k}={enc}")
        });
    proptest::option::of(proptest::collection::vec(pair, 0..5).prop_map(|v| v.join("&")))
}

#[derive(Clone, Debug)]
enum Cred {
    None,
    Role(&'static str),
    Raw(Vec<u8>),
}

fn cred() -> impl Strategy<Value = Cred> {
    prop_oneof![
        Just(Cred::None),
        prop::sample::select(vec![
            "viewer",
            "analyst",
            "intel",
            "detection",
            "deception",
            "admin",
            "auditor"
        ])
        .prop_map(Cred::Role),
        proptest::collection::vec(any::<u8>(), 0..80).prop_map(Cred::Raw),
        "(Bearer|Basic|bearer|Negotiate) [A-Za-z0-9._~+/=-]{0,120}"
            .prop_map(|s| Cred::Raw(s.into_bytes())),
        "Bearer rsh[kn]_[A-Za-z0-9_-]{0,60}".prop_map(|s| Cred::Raw(s.into_bytes())),
    ]
}

fn body() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..300),
        "\\{(\"[a-z_]{1,10}\": ?(\"[ -~]{0,20}\"|[0-9-]{1,20}|true|null|\\[\\]|\\{\\}), ?){0,6}\"x\": 1\\}".prop_map(String::into_bytes),
        Just(b"{\"name\":\"n\",\"operation_id\":\"searchSessions\",\"q\":\"vuln:*\"}".to_vec()),
        Just(br#"{"principal":"user:ivy","permission":"credentials.cleartext","reason":"INC-1 x"}"#.to_vec()),
        Just(b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[".to_vec()),
        Just(b"\"\\ud800\"".to_vec()),
        Just(b"{\"a\":1e999999}".to_vec()),
    ]
}

fn headers() -> impl Strategy<Value = Vec<(String, Vec<u8>)>> {
    let name = prop_oneof![
        Just("if-match".to_owned()),
        Just("if-none-match".to_owned()),
        Just("x-request-id".to_owned()),
        Just("accept".to_owned()),
        Just("origin".to_owned()),
        Just("content-length".to_owned()),
        Just("transfer-encoding".to_owned()),
        Just("x-forwarded-for".to_owned()),
        "[a-z-]{1,20}",
    ];
    proptest::collection::vec((name, proptest::collection::vec(any::<u8>(), 0..60)), 0..4)
}

#[derive(Clone, Debug)]
struct Case {
    method: Method,
    path: String,
    query: Option<String>,
    cred: Cred,
    content_type: Option<&'static str>,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

fn case(templates: Vec<String>) -> impl Strategy<Value = Case> {
    (
        prop::sample::select(vec![
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
        ]),
        prop::sample::select(templates),
        proptest::collection::vec(segment(), 3),
        query(),
        cred(),
        prop::sample::select(vec![
            None,
            Some("application/json"),
            Some("text/plain"),
            Some("application/json; charset=utf-8"),
            Some("multipart/form-data"),
        ]),
        headers(),
        body(),
    )
        .prop_map(
            |(method, t, params, query, cred, content_type, headers, body)| Case {
                method,
                path: fill(&t, &params),
                query,
                cred,
                content_type,
                headers,
                body,
            },
        )
}

fn request(h: &Harness, c: &Case) -> Option<Request<Body>> {
    let uri = match &c.query {
        Some(q) => format!("{}?{q}", c.path),
        None => c.path.clone(),
    };
    let mut b = Request::builder().method(c.method.clone()).uri(uri);
    match &c.cred {
        Cred::None => {}
        Cred::Role(r) => b = b.header("authorization", format!("Bearer {}", h.token("prop", &[r]))),
        Cred::Raw(raw) => {
            if let Ok(v) = HeaderValue::from_bytes(raw) {
                b = b.header("authorization", v);
            }
        }
    }
    if let Some(ct) = c.content_type {
        b = b.header("content-type", ct);
    }
    for (k, v) in &c.headers {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v),
        ) {
            b = b.header(k, v);
        }
    }
    // A request the HTTP layer would refuse never reaches the application.
    b.body(Body::from(c.body.clone())).ok()
}

#[test]
fn arbitrary_requests_never_fail_inside() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let h = rt.block_on(Harness::with_config(relaxed()));
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(768);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    let sent = std::sync::atomic::AtomicU32::new(0);
    let result = runner.run(&case(templates(&h)), |c| {
        let Some(req) = request(&h, &c) else {
            return Ok(());
        };
        sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let r = rt
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(10), h.send(req)).await
            })
            .map_err(|_| TestCaseError::fail(format!("no answer within 10 s for {c:?}")))?;
        let text = r.text();
        prop_assert!(r.status.as_u16() != 500, "500 for {c:?}: {text}");
        if r.status.as_u16() >= 400 {
            let ct = r
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            prop_assert!(
                c.method == Method::HEAD || ct == "application/problem+json",
                "{c:?}: {ct} {text}"
            );
            if c.method != Method::HEAD {
                prop_assert!(
                    r.json["code"].is_string() && r.json["request_id"].is_string(),
                    "{c:?}: {text}"
                );
            }
        }
        for leak in LEAKS {
            prop_assert!(
                !text.contains(leak) || r.status.is_success(),
                "{leak} leaked for {c:?}: {text}"
            );
        }
        prop_assert!(r.headers.contains_key("x-request-id"));
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    assert!(
        sent.into_inner() > cases / 2,
        "most generated requests reach the application"
    );
    // The audit chain stayed intact under the storm.
    assert_eq!(h.audit.verify_chain(), Ok(()));
}

proptest! {
    #![proptest_config(Config { cases: 2048, failure_persistence: None, ..Config::default() })]

    #[test]
    fn filter_parser_takes_any_text(s in "\\PC{0,300}") {
        let _ = filter::parse(&s, session_fields(), FilterLimits::default());
    }

    #[test]
    fn filter_parser_takes_grammar_shaped_text(
        parts in proptest::collection::vec(prop_oneof![
            Just("(".to_owned()), Just(")".to_owned()), Just("AND".to_owned()), Just("OR".to_owned()), Just("NOT".to_owned()),
            Just("-".to_owned()), Just("\"".to_owned()), Just("*".to_owned()), Just("\\".to_owned()),
            "(source\\.ip|vuln|started_at|destination\\.port|event\\.url\\.original|nosuch):(>=|<=|>|<)?[a-z0-9./:*\"-]{0,12}",
            "[a-z*]{1,6}",
        ], 0..60),
        sep in prop::sample::select(vec![" ", "", "  "]),
    ) {
        let s = parts.join(sep);
        match filter::parse(&s, session_fields(), FilterLimits::default()) {
            Ok(_) => {}
            Err(problems) => {
                prop_assert!(!problems.is_empty());
                let e = filter::problems_to_error(problems);
                prop_assert_eq!(e.status().as_u16(), 400);
            }
        }
    }

    #[test]
    fn sort_and_cursor_parsers_take_any_text(s in "\\PC{0,200}", keys in 0usize..5) {
        let _ = SortSpec::parse(&s, session_fields());
        let _ = CursorPos::decode(&s, "fp", keys);
        let _ = filter::parse_date(&s);
        let _ = filter::parse_cidr(&s);
    }

    #[test]
    fn cursor_decoder_takes_any_base64(bytes in proptest::collection::vec(any::<u8>(), 0..200), keys in 0usize..5) {
        use base64::Engine;
        let s = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
        prop_assert!(CursorPos::decode(&s, "fp", keys).is_err() || !bytes.is_empty());
    }
}

/// Deterministic regressions found while writing the properties.
#[tokio::test]
async fn known_hostile_requests() {
    let h = Harness::with_config(relaxed()).await;
    let ada = h.token("ada", &["admin"]);
    for (m, p) in [
        (Method::GET, "/api/v1/sessions/%00"),
        (
            Method::GET,
            "/api/v1/objects/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        ),
        (Method::GET, "/api/v1/decoys/..%2f..%2fadmin"),
        (
            Method::DELETE,
            "/api/v1/admin/grants/grt_00000000000000000000000000",
        ),
        (Method::GET, "/api/v1/fields/%F0%9F%92%A9"),
        (Method::GET, "/api/v1/sessions?q=%FF%FE"),
        (Method::GET, "/api/v1/sessions?q=a&q=b&sort=&sort="),
        (Method::GET, "/api/v1/sessions?limit=18446744073709551616"),
        (
            Method::GET,
            "/api/v1/sessions?from=9999-12-31T23:59:59Z&to=+275760-09-13T00:00:00Z",
        ),
    ] {
        let r = h.call(m.clone(), p, Some(&ada), None).await;
        assert!(
            r.status.is_client_error(),
            "{m} {p}: {} {}",
            r.status,
            r.text()
        );
        assert_eq!(r.headers["content-type"], "application/problem+json", "{p}");
        for leak in LEAKS {
            assert!(!r.text().contains(leak), "{p}: {}", r.text());
        }
    }
}
