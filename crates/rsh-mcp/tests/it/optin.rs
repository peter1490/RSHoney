//! The opt-in tools: off unless named, each asks for exactly its one operation, and captured
//! bytes appear only when asked for. The answers are the illustrative fixtures (not captured
//! from a reference system).

use std::sync::Arc;

use rsh_mcp::ToolName;
use rsh_mcp::config::DecoyIds;
use serde_json::{Value, json};

use crate::support::{
    FakeApi, Recorded, Reply, Session, assert_safe, call, is_error, server, structured,
};

const SESSION: &str = "ses_01kc2v4m5d8y7q3w9e6r2t1y0a";
const OPERATION: &str = "aop_01kc2v4m5d8y7q3w9e6r2t1y0c";
const MAX_MSG: usize = 256 * 1024;

fn answers() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/illustrative-evidence-responses.json"
    ))
    .expect("fixture parses")
}

fn full(r: &Recorded) -> Reply {
    match r.operation.as_deref() {
        Some(op) => Reply::json(200, &answers()["full"][op]),
        None => Reply::raw(500, None, Vec::new()),
    }
}

async fn api() -> FakeApi {
    FakeApi::with(Arc::new(full)).await
}

fn every_tool(c: &mut rsh_mcp::Config) {
    c.tools.enabled = ToolName::ALL
        .iter()
        .chain(ToolName::OPT_IN.iter())
        .copied()
        .collect();
}

fn query_of(r: &Recorded) -> Vec<(String, String)> {
    let q = r.query.clone().unwrap_or_default();
    reqwest::Url::parse(&format!("http://h/?{q}"))
        .expect("url")
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[tokio::test]
async fn they_are_not_offered_until_the_operator_names_them() {
    let api = api().await;
    let mut s = Session::start(server(&api, |_| {}), MAX_MSG);
    s.initialize().await;
    for tool in ToolName::OPT_IN {
        let r = s.call(tool.as_str(), json!({})).await;
        assert_eq!(r["error"]["code"], -32602, "{}: {r}", tool.as_str());
    }
    s.close().await;
    assert!(api.requests().is_empty());

    let mut s = Session::start(server(&api, every_tool), MAX_MSG);
    s.initialize().await;
    let list = s.request("tools/list", json!({})).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    let want: Vec<&str> = ToolName::ALL
        .iter()
        .chain(ToolName::OPT_IN.iter())
        .map(|t| t.as_str())
        .collect();
    assert_eq!(names, want);
    for t in list["result"]["tools"].as_array().expect("tools") {
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{t}");
        assert_eq!(t["annotations"]["destructiveHint"], false);
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
    }
    s.close().await;
}

#[tokio::test]
async fn each_tool_asks_for_its_one_operation() {
    let api = api().await;
    let srv = server(&api, every_tool);
    let hash = "a".repeat(64);
    let cases: Vec<(&str, Value, String)> = vec![
        (
            "session_custody",
            json!({"session_id": SESSION}),
            format!("/api/v1/sessions/{SESSION}/custody"),
        ),
        (
            "session_lab_evidence",
            json!({"session_id": SESSION}),
            format!("/api/v1/sessions/{SESSION}/lab"),
        ),
        (
            "hunt_query",
            json!({"artifact_sha256": hash}),
            "/api/v1/hunt-queries".to_owned(),
        ),
        (
            "share_destinations",
            json!({}),
            "/api/v1/share-destinations".to_owned(),
        ),
        (
            "cluster_operation",
            json!({"operation_id": OPERATION}),
            format!("/api/v1/cluster-operations/{OPERATION}"),
        ),
        ("misses", json!({}), "/api/v1/misses".to_owned()),
    ];
    assert_eq!(
        cases.len(),
        ToolName::OPT_IN.len(),
        "a case per opt-in tool"
    );
    for (name, args, path) in cases {
        let before = api.requests().len();
        let r = call(&srv, name, args).await;
        assert_eq!(r["isError"], false, "{name}: {r}");
        assert_safe(&r, 64 * 1024, None);
        let seen = api.requests();
        assert_eq!(seen.len(), before + 1, "{name}");
        assert_eq!(seen[before].path, path, "{name}");
    }
    api.assert_read_only();
}

#[tokio::test]
async fn invalid_arguments_of_the_opt_in_tools_never_reach_the_api() {
    let api = api().await;
    let srv = server(&api, every_tool);
    let cases: Vec<(&str, Value, &str)> = vec![
        ("session_custody", json!({}), "session_id"),
        (
            "session_custody",
            json!({"session_id": "ses_../../admin"}),
            "session_id",
        ),
        (
            "session_lab_evidence",
            json!({"session_id": SESSION, "include_bytes": 1_000_000}),
            "include_bytes",
        ),
        (
            "session_lab_evidence",
            json!({"session_id": SESSION, "include_bytes": -1}),
            "include_bytes",
        ),
        ("hunt_query", json!({}), "arguments"),
        (
            "hunt_query",
            json!({"session_id": SESSION, "artifact_sha256": "0".repeat(64)}),
            "arguments",
        ),
        (
            "hunt_query",
            json!({"artifact_sha256": "A".repeat(64)}),
            "artifact_sha256",
        ),
        (
            "hunt_query",
            json!({"directory_match": "a/b"}),
            "directory_match",
        ),
        ("share_destinations", json!({"a": 1}), "arguments"),
        (
            "cluster_operation",
            json!({"operation_id": "aop_nope"}),
            "operation_id",
        ),
        ("misses", json!({"sort": "count desc"}), "sort"),
        ("misses", json!({"cursor": "zz"}), "cursor"),
        ("misses", json!({"limit": 0}), "limit"),
        ("misses", json!({"query": "status:open\u{202e}"}), "query"),
        ("misses", json!({"status": "open"}), "arguments"),
    ];
    for (name, args, argument) in cases {
        let r = call(&srv, name, args.clone()).await;
        assert!(is_error(&r), "{name} {args}: {r}");
        assert_eq!(
            structured(&r)["error"]["argument"],
            argument,
            "{name} {args}"
        );
    }
    assert!(api.requests().is_empty(), "{:?}", api.requests());
}

#[tokio::test]
async fn captured_bytes_appear_only_when_asked_for_and_never_when_withheld() {
    let api = api().await;
    let srv = server(&api, every_tool);
    let without = call(&srv, "session_lab_evidence", json!({"session_id": SESSION})).await;
    for r in structured(&without)["data"]["references"]
        .as_array()
        .expect("references")
    {
        assert_eq!(r["captured_bytes"], Value::Null, "{r}");
    }

    let with = call(
        &srv,
        "session_lab_evidence",
        json!({"session_id": SESSION, "include_bytes": 8}),
    )
    .await;
    assert_safe(&with, 64 * 1024, None);
    let references = structured(&with)["data"]["references"].clone();
    let bytes = &references[0]["captured_bytes"];
    assert_eq!(bytes["captured_hostile_content"], true, "{bytes}");
    // The first 8 bytes of the fixture's response, `HTTP/1.1`, as hex and nothing else.
    assert_eq!(bytes["untrusted_hex"], "485454502f312e31");
    assert_eq!(bytes["shown_bytes"], 8);
    assert_eq!(bytes["truncated"], true);
    // The second reference is withheld (it may hold a credential): no bytes, and said so.
    assert_eq!(references[1]["withheld"], "credential");
    assert_eq!(references[1]["captured_bytes"], Value::Null);
    let summary = structured(&with)["summary"].as_str().unwrap_or_default();
    assert!(summary.contains("1 response(s) withheld"), "{summary}");
    assert!(!with.to_string().contains("HTTP/1.1"));
}

#[tokio::test]
async fn misses_are_counted_from_validated_values_and_paged() {
    let api = api().await;
    let srv = server(&api, every_tool);
    let r = call(
        &srv,
        "misses",
        json!({"query": "basis:twin \"a b\" & #", "sort": "-count", "limit": 3,
               "from": "2025-12-30T00:00:00Z"}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    assert_safe(&r, 64 * 1024, None);
    let sc = structured(&r);
    let summary = sc["summary"].as_str().unwrap_or_default();
    assert_eq!(
        summary,
        "1 miss(es) returned of 2 matching (0 open, 0 closed; answered instead by a twin: 1, \
         by a degraded answer: 0, not at all: 0); more are available with `cursor`."
    );
    let miss = &sc["data"]["misses"][0];
    assert_eq!(miss["id"], "mis_01kc2v4m5d8y7q3w9e6r2t1y0f");
    assert_eq!(miss["basis"], "twin");
    assert_eq!(miss["closure"]["resolution"], "duplicate");
    assert_eq!(miss["replays"][0]["comparison"], "different");
    // Everything a client chose is an untrusted object.
    for field in ["profile", "reason", "protocol", "method", "target"] {
        assert!(miss[field]["untrusted_text"].is_string(), "{field}: {miss}");
    }
    let asked = query_of(&api.requests()[0]);
    assert_eq!(
        asked,
        [
            ("q", "basis:twin \"a b\" & #"),
            ("sort", "-count"),
            ("limit", "3"),
            ("from", "2025-12-30T00:00:00Z"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
    // The next page asks with the API's own cursor.
    let cursor = sc["data"]["next_cursor"]
        .as_str()
        .expect("cursor")
        .to_owned();
    call(&srv, "misses", json!({"cursor": cursor})).await;
    let asked = query_of(&api.requests()[1]);
    assert!(
        asked.contains(&("cursor".to_owned(), "bWlzXzE".to_owned())),
        "{asked:?}"
    );
    api.assert_read_only();
}

#[tokio::test]
async fn decoy_identifiers_can_be_omitted() {
    let api = api().await;
    let srv = server(&api, |c| {
        every_tool(c);
        c.privacy.decoy_ids = DecoyIds::Omit;
    });
    for (name, args) in [
        ("misses", json!({})),
        ("session_custody", json!({"session_id": SESSION})),
    ] {
        let r = call(&srv, name, args).await;
        let text = r.to_string();
        assert!(!text.contains("dcy"), "{name}: {text}");
        assert_eq!(structured(&r)["limits"]["decoy_ids"], "omitted");
    }
}

#[tokio::test]
async fn an_exploit_question_about_one_product_sends_it() {
    let api = FakeApi::start().await;
    let srv = server(&api, |_| {});
    let r = call(
        &srv,
        "exploit_activity",
        json!({"vulnerability": "CVE-2024-3400", "product": "fortios"}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(structured(&r)["request"]["product"], "fortios");
    let summary = structured(&r)["summary"].as_str().unwrap_or_default();
    assert!(summary.contains("on product fortios"), "{summary}");
    let asked = query_of(&api.requests()[0]);
    assert!(
        asked.contains(&("product".to_owned(), "fortios".to_owned())),
        "{asked:?}"
    );
    api.assert_clean();
}
