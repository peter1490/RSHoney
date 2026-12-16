//! Limits and edge behaviour: body, URI and header size, media type, rate limits with
//! `Retry-After`, load shedding, request timeout, slow clients and the connection cap on a real
//! listener, graceful shutdown, security headers, closed CORS and request identifiers.

use super::common;

use std::time::Duration;

use axum::Json;
use axum::body::Body;
use common::{Harness, relaxed};
use http::{Method, Request, StatusCode};
use rsh_api::authz::{Access, Permission};
use rsh_api::contract::{ModuleInfo, ModuleStatus, Op};
use rsh_api::{ApiConfig, Ctx};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn saved(q: &str) -> Value {
    json!({"name": "n", "operation_id": "searchSessions", "q": q})
}

#[tokio::test]
async fn size_limits() {
    let config = ApiConfig {
        max_body_bytes: 2048,
        ..relaxed()
    };
    let h = Harness::with_config(config).await;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    // Body: declared length, and a chunked body that grows past the limit.
    let r = h
        .post("/api/v1/saved-searches", &ann, saved(&"a".repeat(4000)))
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.text());
    c.check("createSavedSearch", &r);
    let chunks = futures::stream::iter(
        (0..64).map(|_| Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b' '; 100]))),
    );
    let req = Request::post("/api/v1/saved-searches")
        .header("authorization", format!("Bearer {ann}"))
        .header("content-type", "application/json")
        .body(Body::from_stream(chunks))
        .unwrap();
    let r = h.send(req).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.text());
    // Media type and malformed JSON.
    let req = Request::post("/api/v1/saved-searches")
        .header("authorization", format!("Bearer {ann}"))
        .header("content-type", "text/plain")
        .body(Body::from("{}"))
        .unwrap();
    let r = h.send(req).await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    c.check("createSavedSearch", &r);
    let req = Request::post("/api/v1/saved-searches")
        .header("authorization", format!("Bearer {ann}"))
        .header("content-type", "application/json")
        .body(Body::from("{\"name\": \"n\", \"q\": "))
        .unwrap();
    let r = h.send(req).await;
    assert_eq!(r.code(), "invalid_json", "{}", r.text());
    c.check("createSavedSearch", &r);
    let r = h
        .post(
            "/api/v1/saved-searches",
            &ann,
            json!({"name": "n", "operation_id": "searchSessions", "q": "a", "evil": 1}),
        )
        .await;
    assert_eq!(
        r.code(),
        "validation_failed",
        "unknown fields are refused: {}",
        r.text()
    );
    // URI.
    let r = h
        .get(&format!("/api/v1/decoys?q={}", "a".repeat(9000)), &ann)
        .await;
    assert_eq!(r.status, StatusCode::URI_TOO_LONG);
    c.check("listDecoys", &r);
    // Headers: too many, too large.
    let headers: Vec<(String, String)> =
        (0..120).map(|i| (format!("x-h{i}"), "v".into())).collect();
    let hv: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let r = h
        .call_with(Method::GET, "/api/v1/decoys", Some(&ann), None, &hv)
        .await;
    assert_eq!(r.status, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    c.check("listDecoys", &r);
    let big = "v".repeat(40 * 1024);
    let r = h
        .call_with(
            Method::GET,
            "/api/v1/decoys",
            Some(&ann),
            None,
            &[("x-big", &big)],
        )
        .await;
    assert_eq!(r.status, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    let r = h
        .call_with(Method::GET, "/api/v1/decoys", Some(&big), None, &[])
        .await;
    assert_eq!(
        r.status,
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        "oversized token"
    );
}

#[tokio::test]
async fn rate_limits_answer_429_with_retry_after() {
    let config = ApiConfig {
        principal_burst: 3,
        principal_rate: 1.0,
        anonymous_burst: 2,
        anonymous_rate: 1.0,
        ..ApiConfig::default()
    };
    let h = Harness::with_config(config).await;
    let c = h.contract();
    let vic = h.token("vic", &["viewer"]);
    for _ in 0..3 {
        assert_eq!(h.get("/api/v1/decoys", &vic).await.status, StatusCode::OK);
    }
    let r = h.get("/api/v1/decoys", &vic).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.code(), "rate_limited");
    c.check("listDecoys", &r);
    let wait: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&wait), "{wait}");
    // Per principal: someone else is not affected.
    let other = h.token("other", &["viewer"]);
    assert_eq!(h.get("/api/v1/decoys", &other).await.status, StatusCode::OK);
    // Time refills the bucket.
    h.env.advance(Duration::from_secs(wait));
    assert_eq!(h.get("/api/v1/decoys", &vic).await.status, StatusCode::OK);
    // Bad credentials from one address are limited before any verification work.
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(h.get("/api/v1/decoys", "garbage").await.status.as_u16());
    }
    assert_eq!(codes, [401, 401, 429, 429]);
}

async fn sleepy(_ctx: Ctx) -> Json<Value> {
    tokio::time::sleep(Duration::from_millis(600)).await;
    Json(json!({}))
}

fn probe(config: ApiConfig) -> impl std::future::Future<Output = Harness> {
    let info = ModuleInfo {
        name: "probe",
        title: "Probe",
        description: "Test-only.",
        status: ModuleStatus::Complete,
    };
    Harness::build(config, move |b| {
        b.with_module(info, |r| {
            r.add(
                Op::get(
                    "/api/v1/probe/sleepy",
                    "probeSleepy",
                    Access::Permission(Permission::Read),
                )
                .summary("Sleeps")
                .ok::<Value>(200, "ok"),
                sleepy,
            );
        })
    })
}

#[tokio::test]
async fn timeouts_and_load_shedding() {
    let config = ApiConfig {
        request_timeout: Duration::from_millis(150),
        max_concurrent_requests: 1,
        ..relaxed()
    };
    let h = probe(config).await;
    let vic = h.token("vic", &["viewer"]);
    let r = h.get("/api/v1/probe/sleepy", &vic).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.code(), "timeout");
    assert!(r.headers.contains_key("retry-after"));
    h.contract().check("probeSleepy", &r);
    // One slot: a second concurrent request is shed at once.
    let h2 = probe(ApiConfig {
        max_concurrent_requests: 1,
        ..relaxed()
    })
    .await;
    let vic2 = h2.token("vic", &["viewer"]);
    let (a, b) = tokio::join!(h2.get("/api/v1/probe/sleepy", &vic2), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        h2.get("/api/v1/decoys", &vic2).await
    });
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(b.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b.code(), "overloaded");
    h2.contract().check("listDecoys", &b);
}

async fn read_all(s: &mut TcpStream, within: Duration) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Err(_) => return None,
            Ok(Ok(0)) | Ok(Err(_)) => return Some(out),
            Ok(Ok(n)) => out.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
    }
}

#[tokio::test]
async fn slow_clients_connection_cap_and_graceful_shutdown() {
    // The listener and its limits involve no store: one run is enough, and a second copy
    // running at the same time could take over the freed port this test checks.
    if common::store_backend() {
        return;
    }
    let config = ApiConfig {
        header_read_timeout: Duration::from_millis(300),
        request_timeout: Duration::from_millis(400),
        max_connections: 2,
        ..relaxed()
    };
    let h = Harness::with_config(config.clone()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let router = h.app.router();
    let server = tokio::spawn(async move {
        rsh_api::server::serve(listener, router, &config, async {
            let _ = stopped.await;
        })
        .await
    });
    // A normal request.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let out = String::from_utf8(read_all(&mut s, Duration::from_secs(5)).await.unwrap()).unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(
        out.to_ascii_lowercase().contains("x-request-id: req_"),
        "{out}"
    );
    // A client that never finishes its headers is cut off.
    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost: t\r\n")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let out = read_all(&mut slow, Duration::from_secs(5)).await;
    assert!(out.is_some(), "the slow connection stays open");
    assert!(started.elapsed() < Duration::from_secs(3));
    // A client that never sends its announced body gets a timeout answer.
    let mut body = TcpStream::connect(addr).await.unwrap();
    let ann = h.token("ann", &["analyst"]);
    let head = format!(
        "POST /api/v1/saved-searches HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {ann}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{"
    );
    body.write_all(head.as_bytes()).await.unwrap();
    let out = String::from_utf8(
        read_all(&mut body, Duration::from_secs(5))
            .await
            .unwrap_or_default(),
    )
    .unwrap();
    assert!(out.starts_with("HTTP/1.1 503"), "{out}");
    assert!(out.contains("\"code\":\"timeout\""), "{out}");
    drop(body);
    // Connection cap: two held connections, the third is closed at once.
    let mut held1 = TcpStream::connect(addr).await.unwrap();
    let mut held2 = TcpStream::connect(addr).await.unwrap();
    held1
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    held2
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut one = [0u8; 64];
    let _ = tokio::time::timeout(Duration::from_secs(2), held1.read(&mut one)).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), held2.read(&mut one)).await;
    let mut third = TcpStream::connect(addr).await.unwrap();
    let _ = third
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: t\r\n\r\n")
        .await;
    let out = read_all(&mut third, Duration::from_secs(2)).await;
    assert_eq!(
        out.as_deref(),
        Some(&b""[..]),
        "the third connection is closed without an answer"
    );
    drop((held1, held2));
    // Graceful shutdown.
    stop.send(()).unwrap();
    let done = tokio::time::timeout(Duration::from_secs(5), server).await;
    assert!(matches!(done, Ok(Ok(Ok(())))), "{done:?}");
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "the listener is closed"
    );
}

#[tokio::test]
async fn security_headers_cors_and_request_ids() {
    let h = Harness::with_config(relaxed()).await;
    let vic = h.token("vic", &["viewer"]);
    for r in [
        h.get("/api/v1/decoys", &vic).await,
        h.get("/api/v1/nope", &vic).await,
        h.call(Method::GET, "/healthz", None, None).await,
        h.call(Method::GET, "/api/v1/decoys", None, None).await,
    ] {
        for (k, v) in [
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(
                r.headers.get(k).and_then(|v| v.to_str().ok()),
                Some(v),
                "{k}"
            );
        }
        assert!(
            r.headers["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("default-src 'none'")
        );
        assert!(r.headers.get("server").is_none());
        assert!(
            r.headers.get("strict-transport-security").is_none(),
            "HSTS is off unless configured"
        );
    }
    // CORS is closed by default: no preflight approval, no allow-origin on answers.
    let pre = Request::builder()
        .method(Method::OPTIONS)
        .uri("/api/v1/decoys")
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "GET")
        .body(Body::empty())
        .unwrap();
    let r = h.send(pre).await;
    assert!(r.headers.get("access-control-allow-origin").is_none());
    let r = h
        .call_with(
            Method::GET,
            "/api/v1/decoys",
            Some(&vic),
            None,
            &[("origin", "https://evil.example")],
        )
        .await;
    assert!(r.headers.get("access-control-allow-origin").is_none());
    // Configured origins only.
    let config = ApiConfig {
        cors_origins: vec!["https://console.example".into()],
        hsts: true,
        ..relaxed()
    };
    let h2 = Harness::with_config(config).await;
    let preflight = |origin: &str| {
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/v1/decoys")
            .header("origin", origin)
            .header("access-control-request-method", "GET")
            .header("access-control-request-headers", "authorization")
            .body(Body::empty())
            .unwrap()
    };
    let r = h2.send(preflight("https://console.example")).await;
    assert_eq!(
        r.headers["access-control-allow-origin"],
        "https://console.example"
    );
    let r = h2.send(preflight("https://evil.example")).await;
    assert!(r.headers.get("access-control-allow-origin").is_none());
    let r = h2.call(Method::GET, "/healthz", None, None).await;
    assert!(
        r.headers["strict-transport-security"]
            .to_str()
            .unwrap()
            .starts_with("max-age=")
    );
    // Request ids: a well-formed one is echoed, anything else is replaced.
    let r = h
        .call_with(
            Method::GET,
            "/healthz",
            None,
            None,
            &[("x-request-id", "trace-0123456789")],
        )
        .await;
    assert_eq!(r.headers["x-request-id"], "trace-0123456789");
    for bad in [
        "short",
        "has space in it ok",
        "<script>alert(1)</script>",
        &"a".repeat(65),
    ] {
        let r = h
            .call_with(
                Method::GET,
                "/healthz",
                None,
                None,
                &[("x-request-id", bad)],
            )
            .await;
        let got = r.headers["x-request-id"].to_str().unwrap();
        assert!(got.starts_with("req_") && got != bad, "{bad} → {got}");
    }
    // Problem bodies carry the request id and nothing internal.
    let r = h.get("/api/v1/sessions/xyz", &vic).await;
    assert_eq!(
        r.json["request_id"],
        r.headers["x-request-id"].to_str().unwrap()
    );
    assert_eq!(r.headers["content-type"], "application/problem+json");
}
