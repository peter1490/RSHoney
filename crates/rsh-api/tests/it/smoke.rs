use super::common;

use common::Harness;
use http::{Method, StatusCode};

#[tokio::test]
async fn health_contract_and_whoami() {
    let h = Harness::new().await;
    let r = h.call(Method::GET, "/healthz", None, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .call(Method::GET, "/api/v1/openapi.json", None, None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["openapi"], "3.1.0");
    let r = h.call(Method::GET, "/api/v1/auth/whoami", None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    let t = h.token("alice", &["analyst"]);
    let r = h.get("/api/v1/auth/whoami", &t).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["roles"][0], "analyst");
    let r = h.get("/api/v1/decoys", &t).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get("/api/v1/nope", &t).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.code(), "not_found");
}
