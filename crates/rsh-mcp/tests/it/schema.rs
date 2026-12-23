//! The hand-written `outputSchema`s against the Rust output types.
//!
//! Every tool is called on a fake API that answers once with every member the contract knows and
//! once with only the required ones. Each result must validate against the schema its tool
//! declares (objects closed), and every property the schema declares must appear, with a value
//! that is not null, in one of the results. So a field added to, removed from, renamed or
//! retyped in an output type fails here, as does a new tool without answers of its own.

use std::collections::{BTreeMap, BTreeSet};

use rsh_mcp::ToolName;
use serde_json::{Value, json};

use crate::support::{Contract, FakeApi, Recorded, Reply, call, fixture, server, structured};

const SESSION: &str = "ses_01kc2v4m5d8y7q3w9e6r2t1y0a";
const ACTOR: &str = "act_01kc2v4m5d8y7q3w9e6r2t1y0b";
const OPERATION: &str = "aop_01kc2v4m5d8y7q3w9e6r2t1y0c";

fn evidence() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/illustrative-evidence-responses.json"
    ))
    .expect("fixture parses")
}

/// Which set of answers the fake API gives.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Set {
    Full,
    Minimal,
}

/// A value whose rendering takes the hexadecimal form.
fn unprintable() -> String {
    "\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}\u{7}\u{8}".repeat(4)
}

fn answer(op: &str, set: Set) -> Value {
    let doc = evidence();
    let group = if set == Set::Full { "full" } else { "minimal" };
    let assist = |name: &str| {
        let mut v = fixture(name);
        if set == Set::Minimal {
            if name == "session_page" {
                v = json!({"items": [{"id": SESSION, "started_at": "2026-01-01T00:00:00Z",
                                      "transaction_count": 0}]});
            } else {
                v["activity"] = json!({"sessions": 0, "truncated": false, "distinct_sources": 0,
                    "sources": [], "decoys": [], "protocols": [], "vulns": [], "actors": [],
                    "source_classes": [], "credential_attempts": 0, "recent": []});
            }
        }
        if set == Set::Full && name != "session_page" {
            // One report that fills every list serves all three report tools.
            v["activity"] = fixture("address_report")["activity"].clone();
        }
        v
    };
    match op {
        "assistSearchSessions" => assist("session_page"),
        "assistLookupAddress" => assist("address_report"),
        "assistExploitActivity" => assist("exploit_report"),
        "assistGetActor" => assist("actor_report"),
        "listMisses" => {
            let mut v = doc[group][op].clone();
            if set == Set::Full {
                v["items"][0]["reason"] = json!(unprintable());
            }
            v
        }
        _ => doc[group][op].clone(),
    }
}

fn reply(set: Set) -> impl Fn(&Recorded) -> Reply + Send + Sync + 'static {
    move |r: &Recorded| match r.operation.as_deref() {
        Some(op) => Reply::json(200, &answer(op, set)),
        None => Reply::raw(500, None, Vec::new()),
    }
}

/// The arguments of a call that answers with `set`.
fn arguments(tool: ToolName, set: Set) -> Value {
    let full = set == Set::Full;
    let cursor = hex::encode("c2VzXzAx");
    match tool {
        ToolName::SearchSessions if full => json!({"query": "protocol:https",
            "sort": "-started_at", "limit": 5, "cursor": cursor,
            "from": "2025-12-30T00:00:00Z", "to": "2026-01-01T00:00:00Z"}),
        ToolName::SearchSessions | ToolName::ShareDestinations => json!({}),
        ToolName::LookupAddress if full => json!({"ip": "198.51.100.23",
            "from": "2025-12-30T00:00:00Z", "to": "2026-01-01T00:00:00Z"}),
        ToolName::LookupAddress => json!({"ip": "198.51.100.23"}),
        ToolName::ExploitActivity if full => json!({"vulnerability": "CVE-2024-3400",
            "product": "fortios",
            "from": "2025-12-30T00:00:00Z", "to": "2026-01-01T00:00:00Z"}),
        ToolName::ExploitActivity => json!({"vulnerability": "CVE-2024-3400"}),
        ToolName::GetActor if full => json!({"actor_id": ACTOR,
            "from": "2025-12-30T00:00:00Z", "to": "2026-01-01T00:00:00Z"}),
        ToolName::GetActor => json!({"actor_id": ACTOR}),
        ToolName::SessionCustody => json!({"session_id": SESSION}),
        ToolName::SessionLabEvidence if full => {
            json!({"session_id": SESSION, "include_bytes": 32})
        }
        ToolName::SessionLabEvidence => json!({"session_id": SESSION}),
        ToolName::HuntQuery if full => json!({"session_id": SESSION,
            "from": "2025-12-30T00:00:00Z", "to": "2026-01-01T00:00:00Z"}),
        ToolName::HuntQuery => json!({"artifact_sha256": "0".repeat(64)}),
        ToolName::ClusterOperation => json!({"operation_id": OPERATION}),
        ToolName::Misses if full => json!({"query": "status:replayed", "sort": "-count",
            "cursor": cursor, "limit": 5,
            "from": "2025-12-30T00:00:00Z", "to": "2026-01-01T00:00:00Z"}),
        ToolName::Misses => json!({}),
    }
}

fn all_tools() -> Vec<ToolName> {
    ToolName::ALL
        .iter()
        .chain(ToolName::OPT_IN.iter())
        .copied()
        .collect()
}

/// Replaces `{"$ref": "#/$defs/X"}` with the definition, so that the contract validator (which
/// resolves only contract references) can walk the schema.
fn inline(schema: &Value, defs: &Value) -> Value {
    match schema {
        Value::Object(m) => {
            if let Some(name) = m
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix("#/$defs/"))
            {
                let d = &defs[name];
                assert!(d.is_object(), "no definition `{name}`");
                return inline(d, defs);
            }
            Value::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), inline(v, defs)))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(|v| inline(v, defs)).collect()),
        other => other.clone(),
    }
}

/// Every property path a schema declares.
fn declared(schema: &Value, at: &str, out: &mut BTreeSet<String>) {
    if let Some(props) = schema["properties"].as_object() {
        for (k, v) in props {
            let path = format!("{at}.{k}");
            out.insert(path.clone());
            declared(v, &path, out);
        }
    }
    if schema.get("items").is_some() {
        declared(&schema["items"], &format!("{at}[]"), out);
    }
    if let Some(any) = schema["anyOf"].as_array() {
        for branch in any {
            declared(branch, at, out);
        }
    }
}

/// Every property path a value holds with a value that is not null.
fn seen(v: &Value, at: &str, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                let path = format!("{at}.{k}");
                if !x.is_null() {
                    out.insert(path.clone());
                }
                seen(x, &path, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| seen(x, &format!("{at}[]"), out)),
        _ => {}
    }
}

/// Paths a tool can never fill: it has no console page of its own.
fn never_set(tool: ToolName) -> &'static [&'static str] {
    match tool {
        ToolName::SearchSessions | ToolName::ShareDestinations | ToolName::Misses => {
            &[".console_url"]
        }
        _ => &[],
    }
}

struct Checked {
    success: Value,
    error: Value,
}

async fn schema_of(tool: ToolName) -> Checked {
    let api = FakeApi::start().await;
    let srv = server(&api, |c| c.tools.enabled = all_tools());
    let def = srv
        .definitions()
        .iter()
        .find(|d| d.name == tool.as_str())
        .expect("definition")
        .clone();
    let schema = Value::Object(
        def.output_schema
            .expect("every tool declares an output schema")
            .as_ref()
            .clone(),
    );
    let defs = schema["$defs"].clone();
    let branches = schema["anyOf"].as_array().expect("success or error");
    assert_eq!(branches.len(), 2, "{}", tool.as_str());
    Checked {
        success: inline(&branches[0], &defs),
        error: inline(&branches[1], &defs),
    }
}

/// Runs `tool` against the answers of `set` and validates the structured result.
async fn run(tool: ToolName, set: Set, schema: &Value) -> Value {
    let api = FakeApi::with(std::sync::Arc::new(reply(set))).await;
    let srv = server(&api, |c| c.tools.enabled = all_tools());
    let result = call(&srv, tool.as_str(), arguments(tool, set)).await;
    let name = tool.as_str();
    assert_eq!(result["isError"], false, "{name} {set:?}: {result}");
    let sc = structured(&result).clone();
    Contract::get()
        .validate(schema, &sc, name, true)
        .unwrap_or_else(|e| panic!("{name} {set:?}: {e}\n{sc:#}"));
    api.assert_read_only();
    sc
}

#[tokio::test]
async fn every_result_matches_its_declared_schema() {
    let mut missing: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for tool in all_tools() {
        let checked = schema_of(tool).await;
        let mut got = BTreeSet::new();
        for set in [Set::Full, Set::Minimal] {
            seen(&run(tool, set, &checked.success).await, "", &mut got);
        }
        let mut want = BTreeSet::new();
        declared(&checked.success, "", &mut want);
        let left: Vec<String> = want
            .difference(&got)
            // The two renderings of an untrusted value are alternatives.
            .filter(|p| !p.ends_with(".untrusted_hex"))
            .filter(|p| !never_set(tool).contains(&p.as_str()))
            .cloned()
            .collect();
        if !left.is_empty() {
            missing.insert(tool.as_str(), left);
        }
    }
    assert!(
        missing.is_empty(),
        "declared but never produced: {missing:#?}"
    );
}

#[tokio::test]
async fn every_error_matches_its_declared_schema() {
    let problem = json!({
        "type": "about:blank", "title": "Bad request", "status": 400,
        "code": "invalid_filter", "request_id": format!("req_{}", "0".repeat(26)),
        "retry_after_seconds": 30,
        "errors": [{"field": "q", "message": "unknown field"}],
    });
    let mut got = BTreeSet::new();
    let mut want = BTreeSet::new();
    for tool in all_tools() {
        let checked = schema_of(tool).await;
        let p = problem.clone();
        let api = FakeApi::with(std::sync::Arc::new(move |_: &Recorded| {
            Reply::json(400, &p)
        }))
        .await;
        let srv = server(&api, |c| c.tools.enabled = all_tools());
        // An error of the API, then an error of an argument (no request).
        let from_api = call(&srv, tool.as_str(), arguments(tool, Set::Full)).await;
        let bad = call(&srv, tool.as_str(), json!({"nope": true})).await;
        for result in [from_api, bad] {
            assert_eq!(result["isError"], true, "{}: {result}", tool.as_str());
            let sc = structured(&result);
            Contract::get()
                .validate(&checked.error, sc, tool.as_str(), true)
                .unwrap_or_else(|e| panic!("{}: {e}\n{sc:#}", tool.as_str()));
            seen(sc, "", &mut got);
        }
        declared(&checked.error, "", &mut want);
    }
    let left: Vec<&String> = want
        .difference(&got)
        .filter(|p| !p.ends_with(".untrusted_hex"))
        .collect();
    assert!(left.is_empty(), "declared but never produced: {left:?}");
}

#[test]
fn the_fixtures_of_the_opt_in_tools_match_the_contract() {
    let c = Contract::get();
    let doc = evidence();
    for tool in ToolName::OPT_IN {
        let op = tool.operation_id();
        let schema = c.response_schema(op);
        for set in ["full", "minimal"] {
            let body = &doc[set][op];
            assert!(body.is_object(), "{set}.{op} missing");
            c.validate(&schema, body, &format!("{set}.{op}"), true)
                .unwrap_or_else(|e| panic!("{e}"));
        }
    }
}
