//! Authorisation: the role matrix of docs/05 §4 is the data the API enforces, and every route
//! answers every role (and anonymous callers, and nodes) as that matrix says. Every answer is
//! also checked against the contract (status declared, error code declared, body valid).

use super::common;

use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::Body;
use common::{Harness, relaxed};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use rsh_api::authz::{Access, MATRIX, Mode, Role, mode_of};
use serde_json::{Value, json};
use tower::ServiceExt;

const ROLES: [Role; 7] = [
    Role::Viewer,
    Role::Analyst,
    Role::Intel,
    Role::Detection,
    Role::Deception,
    Role::Admin,
    Role::Auditor,
];

/// The table in docs/05 §4 is the specification; the code's matrix must be that table.
#[test]
fn matrix_is_the_documented_table() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/05-admin-backend.md"
    ))
    .expect("docs/05 is readable");
    let section = doc.split("## 4. Roles and permissions").nth(1).expect("§4");
    let rows: Vec<Vec<String>> = section
        .lines()
        .skip_while(|l| !l.starts_with("| Capability"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            l.trim_matches('|')
                .split('|')
                .map(|c| c.trim().to_owned())
                .collect()
        })
        .collect();
    assert_eq!(
        rows.len(),
        MATRIX.len(),
        "one permission per capability row"
    );
    for (row, (perm, _)) in rows.iter().zip(MATRIX) {
        assert_eq!(row.len(), 8, "{row:?}");
        for (i, role) in ROLES.iter().enumerate() {
            let want = match row[i + 1].as_str() {
                "●" => Some(Mode::Direct),
                "○" => Some(Mode::NamedGrant),
                "◐" => Some(Mode::TwoPerson),
                "" => None,
                other => panic!("unknown cell {other:?}"),
            };
            assert_eq!(
                mode_of(*role, *perm),
                want,
                "{} / {role}: docs say {:?}",
                row[0],
                row[i + 1]
            );
        }
    }
}

fn concrete(path: &str) -> String {
    path.split('/')
        .map(|seg| if seg.starts_with('{') { "x1" } else { seg })
        .collect::<Vec<_>>()
        .join("/")
}

struct Answer {
    status: StatusCode,
    resp: common::Resp,
}

async fn call(h: &Harness, method: &Method, path: &str, token: &str, stream: bool) -> Answer {
    let mut b = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    let body = if matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
        b = b
            .header("content-type", "application/json")
            .header("if-match", "*");
        Body::from("{}")
    } else {
        if *method == Method::DELETE {
            b = b.header("if-match", "*");
        }
        Body::empty()
    };
    let resp = h.app.router().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = if stream && status.is_success() {
        // A live stream does not end; the status is the answer.
        Vec::new()
    } else {
        tokio::time::timeout(Duration::from_secs(10), resp.into_body().collect())
            .await
            .expect("body completes")
            .unwrap()
            .to_bytes()
            .to_vec()
    };
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Answer {
        status,
        resp: common::Resp {
            status,
            headers,
            json,
            bytes,
        },
    }
}

#[derive(Debug, PartialEq)]
enum Expect {
    Allowed,
    Forbidden,
    GrantRequired,
}

fn expected(access: Access, role: Role) -> Expect {
    match access {
        Access::Public | Access::Authenticated => Expect::Allowed,
        Access::Node => Expect::Forbidden,
        // A person's token is not a feed key or a lab worker key, whatever their roles
        // (checked separately).
        Access::FeedKey | Access::Lab => Expect::Forbidden,
        Access::Permission(_) | Access::AnyOf(_) => {
            let modes: Vec<Mode> = access
                .permissions()
                .iter()
                .filter_map(|p| mode_of(role, *p))
                .collect();
            if modes.iter().any(|m| *m != Mode::NamedGrant) {
                Expect::Allowed
            } else if modes.contains(&Mode::NamedGrant) {
                Expect::GrantRequired
            } else {
                Expect::Forbidden
            }
        }
    }
}

#[tokio::test]
async fn every_route_answers_every_role_as_the_matrix_says() {
    let h = Harness::with_config(relaxed()).await;
    let contract = h.contract();
    let tokens: BTreeMap<Role, String> = ROLES
        .iter()
        .map(|r| (*r, h.token(&format!("u-{r}"), &[r.as_str()])))
        .collect();
    let ops: Vec<_> = h.app.state().operations().to_vec();
    let mut calls = 0;
    let mut denied_requests = Vec::new();
    for op in &ops {
        if op.access == Access::Public {
            continue;
        }
        let path = concrete(op.path);
        if matches!(op.access, Access::FeedKey | Access::Lab) {
            // The route knows its own keys only: an identity-provider token of any role is
            // no credential there at all.
            for role in ROLES {
                let a = call(&h, &op.method, &path, &tokens[&role], op.stream).await;
                assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{} as {role}", op.id);
                contract.check(op.id, &a.resp);
            }
            continue;
        }
        for role in ROLES {
            let a = call(&h, &op.method, &path, &tokens[&role], op.stream).await;
            calls += 1;
            let ctx = format!(
                "{} {} as {role}: {} {}",
                op.method,
                op.path,
                a.status,
                a.resp.text()
            );
            match expected(op.access, role) {
                Expect::Allowed => {
                    assert_ne!(a.status, StatusCode::UNAUTHORIZED, "{ctx}");
                    assert!(
                        !(a.status == StatusCode::FORBIDDEN
                            && matches!(a.resp.code(), "forbidden" | "grant_required")),
                        "{ctx}"
                    );
                    if !op.implemented {
                        assert_eq!(a.status, StatusCode::NOT_IMPLEMENTED, "{ctx}");
                    }
                }
                Expect::Forbidden => {
                    assert_eq!(a.status, StatusCode::FORBIDDEN, "{ctx}");
                    assert_eq!(a.resp.code(), "forbidden", "{ctx}");
                    denied_requests
                        .push(a.resp.headers["x-request-id"].to_str().unwrap().to_owned());
                }
                Expect::GrantRequired => {
                    assert_eq!(a.status, StatusCode::FORBIDDEN, "{ctx}");
                    assert_eq!(a.resp.code(), "grant_required", "{ctx}");
                    denied_requests
                        .push(a.resp.headers["x-request-id"].to_str().unwrap().to_owned());
                }
            }
            assert!(a.status != StatusCode::INTERNAL_SERVER_ERROR, "{ctx}");
            if !(op.stream && a.status.is_success()) {
                contract.check(op.id, &a.resp);
            }
        }
    }
    assert!(calls > 1000, "{calls}");
    // Every refusal is in the audit log, as a denial, under its request id.
    let records = h.audit.records();
    for id in &denied_requests {
        assert!(
            records
                .iter()
                .any(|r| &r.request_id == id
                    && format!("{:?}", r.outcome).to_lowercase() == "denied"),
            "refusal {id} not audited"
        );
    }
}

#[tokio::test]
async fn anonymous_and_node_callers() {
    let h = Harness::with_config(relaxed()).await;
    let eng = h.token("dee", &["deception"]);
    let r = h
        .post(
            "/api/v1/farm-nodes",
            &eng,
            json!({"name": "f1", "max_sessions": 1, "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let node = h
        .post("/api/v1/farm-nodes/f1/credentials", &eng, json!({}))
        .await
        .json["token"]
        .as_str()
        .unwrap()
        .to_owned();
    for op in h.app.state().operations().iter() {
        let path = concrete(op.path);
        let anon = h.call(op.method.clone(), &path, None, None).await;
        if op.access == Access::Public {
            assert_ne!(anon.status, StatusCode::UNAUTHORIZED, "{}", op.id);
            continue;
        }
        assert_eq!(anon.status, StatusCode::UNAUTHORIZED, "{}", op.id);
        assert_eq!(anon.code(), "unauthenticated");
        let a = call(&h, &op.method, &path, &node, op.stream).await;
        if matches!(op.access, Access::FeedKey | Access::Lab) {
            assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{} as node", op.id);
            continue;
        }
        if op.access == Access::Node {
            assert!(
                a.status != StatusCode::FORBIDDEN && a.status != StatusCode::UNAUTHORIZED,
                "{}",
                op.id
            );
        } else {
            assert_eq!(
                a.status,
                StatusCode::FORBIDDEN,
                "{} as node: {}",
                op.id,
                a.resp.text()
            );
        }
    }
}

#[tokio::test]
async fn role_matrix_is_published() {
    let h = Harness::new().await;
    let t = h.token("v", &["viewer"]);
    let r = h.get("/api/v1/auth/roles", &t).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getRoleMatrix", &r);
    assert_eq!(
        r.json["rows"]
            .as_array()
            .map(Vec::len)
            .or_else(|| r.json.as_array().map(Vec::len)),
        Some(MATRIX.len())
    );
    // A principal holding several roles gets the strongest mode of each permission.
    let t = h.token("multi", &["intel", "deception"]);
    let r = h.get("/api/v1/auth/whoami", &t).await;
    let perms: BTreeMap<String, String> = r.json["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["permission"].as_str().unwrap().into(),
                p["mode"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(perms["credentials.cleartext"], "named_grant");
    assert_eq!(perms["decoys.expose"], "two_person");
    assert_eq!(perms["intel.write"], "direct");
    assert!(!perms.contains_key("admin.manage"));
}
