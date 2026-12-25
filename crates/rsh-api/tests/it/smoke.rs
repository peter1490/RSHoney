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

/// With `api.neutral_public`, what anyone can call without a credential says nothing of the
/// product that answers.
#[tokio::test]
async fn neutral_public_routes_say_nothing_of_the_product() {
    let h = Harness::with_config(rsh_api::ApiConfig {
        neutral_public: true,
        ..common::relaxed()
    })
    .await;
    let r = h.call(Method::GET, "/healthz", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.bytes.is_empty(), "{}", r.text());
    let r = h.call(Method::GET, "/readyz", None, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.bytes.is_empty(), "{}", r.text());
    let r = h
        .call(Method::GET, "/api/v1/openapi.json", None, None)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    for (method, path) in [
        (Method::GET, "/api/v1/openapi.json"),
        (Method::GET, "/api/v1/nothing-here"),
        (Method::GET, "/api/v1/auth/whoami"),
        (Method::DELETE, "/healthz"),
    ] {
        let r = h.call(method.clone(), path, None, None).await;
        assert!(r.status.is_client_error(), "{method} {path}: {}", r.status);
        let text = r.text().to_lowercase();
        assert!(!text.contains("rshoney"), "{method} {path}: {text}");
        if !text.is_empty() {
            assert_eq!(r.json["type"], "about:blank", "{method} {path}: {text}");
        }
    }
}
