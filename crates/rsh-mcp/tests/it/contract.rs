//! The server against the contract: the four operations exist and are read-only, the fixtures
//! match the response schemas, and the tool input schemas stay within the contract's bounds.

use rsh_mcp::ToolName;
use serde_json::Value;

use crate::support::{Contract, fixture, settings_env};

#[test]
fn the_four_operations_are_get_and_data_read() {
    let c = Contract::get();
    let ops = c.assist_ops();
    for tool in ToolName::ALL {
        let found = ops
            .iter()
            .find(|(_, _, op)| op["operationId"] == tool.operation_id());
        let (path, method, op) = found.unwrap_or_else(|| panic!("{} missing", tool.operation_id()));
        assert_eq!(method, "get", "{path}");
        assert!(path.starts_with("/api/v1/assist/"), "{path}");
        assert_eq!(
            op["x-rsh-access"]["permissions"],
            serde_json::json!(["data.read"])
        );
        assert!(op["responses"]["200"]["content"]["application/json"].is_object());
    }
}

#[test]
fn fixtures_match_the_response_schemas() {
    let c = Contract::get();
    let cases = [
        ("session_page", "assistSearchSessions"),
        ("address_report", "assistLookupAddress"),
        ("exploit_report", "assistExploitActivity"),
        ("actor_report", "assistGetActor"),
    ];
    for (name, op_id) in cases {
        let (_, _, op) = c
            .assist_ops()
            .into_iter()
            .find(|(_, _, op)| op["operationId"] == op_id)
            .expect("operation");
        let schema = &op["responses"]["200"]["content"]["application/json"]["schema"];
        c.validate(schema, &fixture(name), name, true)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    for name in [
        "problem_forbidden",
        "problem_invalid_filter",
        "problem_rate_limited",
    ] {
        c.validate(c.schema("Problem"), &fixture(name), name, true)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

fn input_schema(tool: ToolName) -> Value {
    let (s, _) = settings_env("https://api.example/", |_| {});
    let def = rsh_mcp::tools::definition(tool, &s);
    Value::Object(def.input_schema.as_ref().clone())
}

#[test]
fn tool_schemas_stay_within_the_contract() {
    let c = Contract::get();
    let actor = input_schema(ToolName::GetActor);
    assert_eq!(
        actor["properties"]["actor_id"]["pattern"],
        c.schema("ActorId")["pattern"],
        "actor pattern follows ActorId"
    );
    let search = input_schema(ToolName::SearchSessions);
    let (_, _, op) = c
        .assist_ops()
        .into_iter()
        .find(|(_, _, op)| op["operationId"] == "assistSearchSessions")
        .expect("operation");
    let limit = op["parameters"]
        .as_array()
        .and_then(|ps| ps.iter().find(|p| p["name"] == "limit"))
        .expect("limit parameter");
    let api_max = limit["schema"]["maximum"].as_u64().expect("maximum");
    let ours = search["properties"]["limit"]["maximum"]
        .as_u64()
        .expect("our maximum");
    assert!(ours <= api_max);
    assert!(
        search["properties"]["query"]["maxLength"]
            .as_u64()
            .is_some_and(|m| m <= 4096)
    );
    for t in ToolName::ALL {
        let s = input_schema(t);
        assert_eq!(s["additionalProperties"], false, "{}", t.as_str());
        for (name, p) in s["properties"].as_object().expect("properties") {
            if p["type"] == "string" {
                assert!(
                    p["maxLength"].as_u64().is_some(),
                    "{}.{name} is bounded",
                    t.as_str()
                );
            }
        }
    }
}

#[test]
fn every_request_the_client_can_build_passes_the_contract() {
    use rsh_mcp::time_range::Window;
    use rsh_mcp::{AssistRequest, HuntParams, HuntSubject, MissParams, SearchParams};
    let base = reqwest::Url::parse("http://127.0.0.1:1/").expect("url");
    let w = Window {
        from: "2025-12-31T00:00:00Z".into(),
        to: Some("2026-01-01T00:00:00Z".into()),
    };
    let reqs = [
        AssistRequest::SearchSessions(SearchParams {
            q: Some("protocol:ssh credentials:>=1 \"a b\" & ; # ?".into()),
            sort: Some("-started_at,source.ip".into()),
            cursor: Some("abc~=_-.".into()),
            limit: 500,
            window: Some(w.clone()),
        }),
        AssistRequest::LookupAddress("2001:db8::1".parse().expect("ip"), w.clone()),
        AssistRequest::LookupAddress("192.0.2.1".parse().expect("ip"), w.clone()),
        AssistRequest::ExploitActivity("rsh:fortios.sslvpn.heap".into(), w.clone()),
        AssistRequest::GetActor("act_01kc2v4m5d8y7q3w9e6r2t1y0v".into(), w.clone()),
        AssistRequest::ExploitActivityForProduct(
            "CVE-2024-3400".into(),
            w.clone(),
            "fortios".into(),
        ),
        AssistRequest::SessionCustody("ses_01kc2v4m5d8y7q3w9e6r2t1y0v".into()),
        AssistRequest::SessionLabEvidence("ses_01kc2v4m5d8y7q3w9e6r2t1y0v".into()),
        AssistRequest::HuntQuery(HuntParams {
            subject: HuntSubject::Session("ses_01kc2v4m5d8y7q3w9e6r2t1y0v".into()),
            from: Some(w.from.clone()),
            to: w.to.clone(),
        }),
        AssistRequest::HuntQuery(HuntParams {
            subject: HuntSubject::Artifact("0".repeat(64)),
            from: None,
            to: None,
        }),
        AssistRequest::HuntQuery(HuntParams {
            subject: HuntSubject::DirectoryMatch("m:1a2b".into()),
            from: None,
            to: None,
        }),
        AssistRequest::ShareDestinations,
        AssistRequest::ClusterOperation("aop_01kc2v4m5d8y7q3w9e6r2t1y0v".into()),
        AssistRequest::Misses(MissParams {
            q: Some("status:open basis:twin \"a b\" & ; # ?".into()),
            sort: Some("-count".into()),
            cursor: Some("abc~=_-.".into()),
            limit: 50,
            from: Some(w.from.clone()),
            to: w.to.clone(),
        }),
    ];
    for r in reqs {
        let u = r.url(&base).expect("url builds");
        let op = Contract::get()
            .check_request("GET", u.path(), u.query())
            .unwrap_or_else(|e| panic!("{u}: {e}"));
        assert_eq!(op, r.operation_id());
    }
}
