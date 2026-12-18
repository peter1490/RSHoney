//! The contract: generated from code, fresh on disk, valid OpenAPI 3.1, and in one-to-one
//! correspondence with the router.
//!
//! Regenerate `schemas/openapi.json` with `RSH_UPDATE_SCHEMAS=1 cargo test --test it contract::`.

use super::common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{Contract, Harness, START, relaxed};
use http::{Method, StatusCode};
use rsh_api::contract::openapi::render;
use rsh_api::{ApiBuilder, ApiConfig, App};
use rsh_base::TestEnv;
use serde_json::Value;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/openapi.json");

fn app() -> App {
    ApiBuilder::new(Arc::new(TestEnv::new(START, 1)), ApiConfig::default())
        .build()
        .expect("the application assembles")
}

#[test]
fn contract_is_fresh() {
    let rendered = render(app().state().contract());
    if std::env::var("RSH_UPDATE_SCHEMAS").as_deref() == Ok("1") {
        std::fs::write(PATH, &rendered).expect("write schemas/openapi.json");
        return;
    }
    let on_disk = std::fs::read_to_string(PATH).unwrap_or_default();
    assert!(
        on_disk == rendered,
        "schemas/openapi.json is stale: run `RSH_UPDATE_SCHEMAS=1 cargo test --test it contract::` in crates/rsh-api"
    );
}

#[test]
fn contract_is_deterministic() {
    assert_eq!(
        render(app().state().contract()),
        render(app().state().contract())
    );
}

#[test]
fn document_parses_as_openapi_3_1() {
    let rendered = render(app().state().contract());
    let spec = oas3::from_json(&rendered).expect("oas3 parses the document");
    assert!(spec.openapi.starts_with("3.1"), "{}", spec.openapi);
    assert!(!spec.paths.as_ref().map(|p| p.is_empty()).unwrap_or(true));
}

fn walk<'a>(v: &'a Value, path: String, out: &mut Vec<(String, &'a Value)>) {
    match v {
        Value::Object(m) => {
            out.push((path.clone(), v));
            for (k, c) in m {
                walk(c, format!("{path}/{k}"), out);
            }
        }
        Value::Array(a) => {
            for (i, c) in a.iter().enumerate() {
                walk(c, format!("{path}/{i}"), out);
            }
        }
        _ => {}
    }
}

#[test]
fn schemas_are_valid_and_references_resolve() {
    let doc = app().state().contract().clone();
    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("components");
    assert!(schemas.len() > 50, "{}", schemas.len());
    for (name, s) in schemas {
        assert!(
            jsonschema::draft202012::meta::is_valid(s),
            "component {name} is not a 2020-12 schema"
        );
    }
    let mut nodes = Vec::new();
    walk(&doc, String::new(), &mut nodes);
    let mut refs = 0;
    for (at, node) in &nodes {
        if let Some(r) = node.get("$ref").and_then(Value::as_str) {
            refs += 1;
            let pointer = r
                .strip_prefix('#')
                .unwrap_or_else(|| panic!("external $ref {r} at {at}"));
            assert!(doc.pointer(pointer).is_some(), "dangling $ref {r} at {at}");
        }
        if at.ends_with("/schema") {
            assert!(
                jsonschema::draft202012::meta::is_valid(node),
                "invalid schema at {at}"
            );
        }
    }
    assert!(refs > 100);
}

#[test]
fn operations_are_complete() {
    let doc = app().state().contract().clone();
    let tags: BTreeSet<String> = doc["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let mut ids = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path}: no id"));
            assert!(ids.insert(id.to_owned()), "duplicate operation id {id}");
            assert!(
                id.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && id.chars().all(|c| c.is_ascii_alphanumeric()),
                "operation id {id} is not lowerCamelCase"
            );
            assert!(
                !op["summary"].as_str().unwrap_or("").is_empty(),
                "{id}: no summary"
            );
            let tag = op["tags"][0]
                .as_str()
                .unwrap_or_else(|| panic!("{id}: no tag"));
            assert!(tags.contains(tag), "{id}: unknown tag {tag}");
            let responses = op["responses"].as_object().unwrap();
            assert!(
                responses.keys().any(|s| s.starts_with('2') || s == "304"),
                "{id}: no success response"
            );
            assert!(op["x-rsh-access"].is_object(), "{id}");
            let codes = op["x-rsh-error-codes"].as_array().unwrap();
            for c in codes {
                let c = c.as_str().unwrap();
                let code: rsh_api::error::ErrorCode = c.parse().unwrap();
                assert!(
                    responses.contains_key(&code.status().as_u16().to_string()),
                    "{id}: {c} has no response"
                );
            }
            if path.contains('{') {
                for p in path.split('{').skip(1) {
                    let name = p.split('}').next().unwrap();
                    let declared = op["parameters"]
                        .as_array()
                        .map(|ps| ps.iter().any(|x| x["name"] == name && x["in"] == "path"))
                        .unwrap_or(false);
                    assert!(declared, "{id}: path parameter {name} undeclared");
                }
            }
        }
    }
    assert!(ids.len() > 150, "{}", ids.len());
}

#[test]
fn examples_match_their_schemas() {
    let a = app();
    let c = Contract::of(&a);
    let mut checked = 0;
    for (_, item) in c.doc["paths"].as_object().unwrap() {
        for (_, op) in item.as_object().unwrap() {
            for content in [&op["requestBody"]["content"]] {
                let Some(m) = content.as_object() else {
                    continue;
                };
                for (_, media) in m {
                    if let (Some(ex), Some(s)) = (media.get("example"), media.get("schema")) {
                        let errs: Vec<String> = c
                            .validator(s)
                            .iter_errors(ex)
                            .map(|e| e.to_string())
                            .collect();
                        assert!(
                            errs.is_empty(),
                            "{}: example invalid: {errs:?}",
                            op["operationId"]
                        );
                        checked += 1;
                    }
                }
            }
            for (_, r) in op["responses"].as_object().unwrap() {
                let Some(m) = r["content"].as_object() else {
                    continue;
                };
                for (_, media) in m {
                    if let (Some(ex), Some(s)) = (media.get("example"), media.get("schema")) {
                        let errs: Vec<String> = c
                            .validator(s)
                            .iter_errors(ex)
                            .map(|e| e.to_string())
                            .collect();
                        assert!(
                            errs.is_empty(),
                            "{}: example invalid: {errs:?}",
                            op["operationId"]
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    for (name, hook) in c.doc["webhooks"].as_object().unwrap() {
        let media = &hook["post"]["requestBody"]["content"]["application/json"];
        if let Some(ex) = media.get("example") {
            let errs: Vec<String> = c
                .validator(&media["schema"])
                .iter_errors(ex)
                .map(|e| e.to_string())
                .collect();
            assert!(errs.is_empty(), "webhook {name}: {errs:?}");
            checked += 1;
        }
    }
    assert!(checked >= 5, "{checked}");
}

/// The sixteen modules of docs/05 §2, plus the framework modules.
const MODULES: &[&str] = &[
    "overview",
    "live",
    "sessions",
    "actors",
    "exploits",
    "credentials",
    "artifacts",
    "honeytokens",
    "fleet",
    "world",
    "profiles",
    "detection",
    "cases",
    "sharing",
    "reports",
    "admin",
    "system",
    "approvals",
    "assist",
];

#[test]
fn every_module_is_described() {
    let a = app();
    let names: BTreeSet<&str> = a.state().modules().iter().map(|m| m.name).collect();
    for m in MODULES {
        assert!(names.contains(m), "module {m} missing");
        assert!(
            a.state().operations().iter().any(|o| o.module == *m),
            "module {m} has no operation"
        );
    }
}

fn concrete(path: &str) -> String {
    path.split('/')
        .map(|seg| if seg.starts_with('{') { "x1" } else { seg })
        .collect::<Vec<_>>()
        .join("/")
}

/// The router and the contract are the same registry; this proves it from the outside: every
/// documented operation is routed (anonymous calls reach the route's own middleware, not the
/// fallback), and every operation is documented.
#[tokio::test]
async fn router_and_contract_agree() {
    let h = Harness::with_config(relaxed()).await;
    let doc = h.app.state().contract().clone();
    let mut documented = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            documented.insert((method.to_uppercase(), path.clone()));
            let m: Method = method.to_uppercase().parse().unwrap();
            let r = h.call(m.clone(), &concrete(path), None, None).await;
            let public = op["x-rsh-access"]["kind"] == "public";
            if public {
                assert_ne!(r.status, StatusCode::NOT_FOUND, "{method} {path}");
            } else {
                assert_eq!(
                    r.status,
                    StatusCode::UNAUTHORIZED,
                    "{method} {path}: {}",
                    r.text()
                );
                assert!(r.headers.contains_key("www-authenticate"));
            }
        }
    }
    let routed: BTreeSet<(String, String)> = h
        .app
        .state()
        .operations()
        .iter()
        .map(|o| (o.method.to_string(), o.path.to_owned()))
        .collect();
    assert_eq!(routed, documented);
    let r = h
        .call(Method::GET, "/api/v1/undocumented", None, None)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = h.call(Method::PATCH, "/healthz", None, None).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}

/// Contract-only operations answer 501 naming their module, after authorisation.
#[tokio::test]
async fn stubs_answer_501_naming_the_module() {
    let h = Harness::with_config(relaxed()).await;
    let all = [
        "viewer",
        "analyst",
        "intel",
        "detection",
        "deception",
        "admin",
        "auditor",
    ];
    let t = h.token("root", &all);
    let c = h.contract();
    let mut n = 0;
    for op in h.app.state().operations().iter().filter(|o| !o.implemented) {
        let r = h
            .call(op.method.clone(), &concrete(op.path), Some(&t), None)
            .await;
        if r.code() == "grant_required" {
            continue;
        }
        assert_eq!(
            r.status,
            StatusCode::NOT_IMPLEMENTED,
            "{}: {}",
            op.id,
            r.text()
        );
        assert_eq!(r.code(), "not_implemented");
        assert!(r.text().contains(op.module), "{}: {}", op.id, r.text());
        c.check(op.id, &r);
        n += 1;
    }
    // Every module is implemented today, so there may be no stub left to exercise here. The
    // loop still guards any operation added later as contract-only.
    assert_eq!(
        n,
        h.app
            .state()
            .operations()
            .iter()
            .filter(|o| !o.implemented)
            .count(),
        "a stub required a grant instead of answering 501"
    );
}

#[tokio::test]
async fn contract_is_served() {
    let h = Harness::new().await;
    let r = h
        .call(Method::GET, "/api/v1/openapi.json", None, None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json, *h.app.state().contract());
    h.contract().check("getOpenApi", &r);
}

/// The contract changes of the assistant operations, the approvals, the live stream and the
/// alert view, as published.
#[test]
fn assistant_approvals_stream_and_alert_contract() {
    let doc = Contract::of(&app()).doc;
    let op = |path: &str| doc["paths"][path]["get"].clone();
    let codes = |o: &Value| -> BTreeSet<String> {
        o["x-rsh-error-codes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c.as_str().map(str::to_owned))
            .collect()
    };
    for path in [
        "/api/v1/assist/addresses/{ip}",
        "/api/v1/assist/exploits/{vuln}",
        "/api/v1/assist/actors/{id}",
        "/api/v1/assist/sessions",
    ] {
        let o = op(path);
        assert_eq!(o["x-rsh-audit"], "sensitive_read", "{path}");
        assert!(!codes(&o).contains("not_found"), "{path}");
        assert!(codes(&o).contains("audit_unavailable"), "{path}");
    }
    let search = op("/api/v1/assist/sessions");
    let params = search["parameters"].as_array().unwrap();
    assert!(
        params.iter().all(|p| p["name"] != "format"),
        "no export format"
    );
    let cursor = params.iter().find(|p| p["name"] == "cursor").unwrap();
    assert_eq!(cursor["schema"]["maxLength"], 2048);
    let media: Vec<&String> = search["responses"]["200"]["content"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(media, ["application/json"]);
    // Other lists keep their exports, and the cursor bound is published on all of them.
    let sessions = op("/api/v1/sessions");
    let sp = sessions["parameters"].as_array().unwrap();
    assert!(sp.iter().any(|p| p["name"] == "format"));
    let c = sp.iter().find(|p| p["name"] == "cursor").unwrap();
    assert_eq!(c["schema"]["maxLength"], 2048);
    // The vulnerability identifier's rule.
    let vuln = op("/api/v1/assist/exploits/{vuln}")["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "vuln")
        .cloned()
        .unwrap();
    let schema = &vuln["schema"];
    let schema = match schema.get("$ref").and_then(Value::as_str) {
        Some(r) => doc["components"]["schemas"][r.rsplit('/').next().unwrap()].clone(),
        None => schema.clone(),
    };
    assert_eq!(schema["pattern"], "^[A-Za-z0-9._:-]{1,64}$");
    assert_eq!(schema["maxLength"], 64);

    // Every approval kind's permission reaches createApproval.
    let create = doc["paths"]["/api/v1/approvals"]["post"].clone();
    let perms: BTreeSet<&str> = create["x-rsh-access"]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for p in [
        "decoys.expose",
        "policy.change",
        "credentials.cleartext",
        "evidence.download",
        "deception.manage",
        "feeds.publish",
        "intel.write",
        "admin.manage",
    ] {
        assert!(perms.contains(p), "{p}: {perms:?}");
    }

    // The live stream names each event's data.
    let stream = op("/api/v1/live/sessions");
    let events = stream["x-rsh-stream-events"].as_object().unwrap();
    let names: Vec<&String> = events.keys().collect();
    assert_eq!(names, ["expired", "lagged", "session"]);

    // The alert view's exposure fields (W1, W3) are optional.
    let alert = &doc["components"]["schemas"]["AlertView"];
    let props = alert["properties"].as_object().unwrap();
    assert!(props.contains_key("decoy_exposure"));
    assert!(props.contains_key("exposure_correlation"));
    let required: BTreeSet<&str> = alert["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    assert!(!required.contains("decoy_exposure"));
    assert!(!required.contains("exposure_correlation"));
    // TLP on feeds, feed entries and disclosures, optional everywhere.
    for name in [
        "FeedView",
        "PublishedEntry",
        "DisclosureView",
        "NewFeed",
        "NewDisclosure",
    ] {
        let s = &doc["components"]["schemas"][name];
        assert!(
            s["properties"].get("tlp").is_some(),
            "{name}: {}",
            serde_json::to_string(s).unwrap_or_default()
        );
    }
}
