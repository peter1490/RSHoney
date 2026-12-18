//! Safety rules: the key never leaks, only assist GETs are requested, redirects are not
//! followed, and the limits hold (result count, body size, result size, concurrency, rate,
//! message size).

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use crate::support::{
    CANARY, FakeApi, Reply, Session, assert_safe, call, fixture, is_error, server, structured,
};

/// A `MakeWriter` collecting every log line.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The API echoes the Authorization header everywhere it can; the key must still appear in
/// no result, no error and no log line (TRACE level, every target).
#[test]
fn canary_key_never_leaks() {
    let logs = LogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    let mut outputs: Vec<String> = Vec::new();
    // While only one dispatcher exists, `tracing` decides a callsite's interest from the default
    // of whichever thread reaches it first. Other tests run in parallel with no subscriber, so a
    // callsite they reach first would be cached as disabled and this test would capture nothing.
    // A second live dispatcher makes `tracing` ask every dispatcher instead.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    tracing::subscriber::with_default(subscriber, || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let echo = |r: &crate::support::Recorded| -> Reply {
                let auth = r.authorization.clone().unwrap_or_default();
                let key = auth.trim_start_matches("Bearer ").to_owned();
                match r.operation.as_deref() {
                    Some("assistSearchSessions") => {
                        let mut page = fixture("session_page");
                        page["items"][0]["decoy_id"] = json!(auth);
                        page["items"][0]["protocol"] = json!(format!("x{key}y"));
                        page["items"][0]["vulns"] =
                            json!([key.clone(), format!("{}{}", "a".repeat(185), key)]);
                        page["next_cursor"] = json!(key);
                        Reply::json(200, &page)
                    }
                    Some("assistLookupAddress") => {
                        let mut rep = fixture("address_report");
                        rep["activity"]["decoys"][0]["value"] = json!(key);
                        rep["activity"]["recent"][0]["decoy_id"] = json!(auth);
                        Reply::json(200, &rep)
                    }
                    _ => Reply::json(
                        400,
                        &json!({
                            "type": "urn:rshoney:problem:invalid_parameter",
                            "title": key, "status": 400, "code": "invalid_parameter",
                            "detail": auth, "request_id": key,
                            "errors": [{"location": "query", "field": key, "message": auth}]
                        }),
                    ),
                }
            };
            let api = FakeApi::with(Arc::new(echo)).await;
            let srv = server(&api, |_| {});
            outputs.push(format!("{srv:?}"));
            let mut s = Session::start(srv.clone(), 256 * 1024);
            s.initialize().await;
            for (tool, args) in [
                ("search_sessions", json!({"query": "protocol:ssh"})),
                ("lookup_address", json!({"ip": "198.51.100.23"})),
                (
                    "exploit_activity",
                    json!({"vulnerability": "CVE-2024-3400"}),
                ),
                (
                    "get_actor",
                    json!({"actor_id": "act_01kc2v4m5d8y7q3w9e6r2t1y0b"}),
                ),
                ("lookup_address", json!({"ip": "not an ip"})),
            ] {
                let resp = s.call(tool, args).await;
                outputs.push(resp.to_string());
                assert_safe(&resp["result"], 64 * 1024, None);
            }
            let direct = call(&srv, "search_sessions", json!({})).await;
            outputs.push(direct.to_string());
            s.close().await;
            api.assert_clean();
        });
    });
    let log = String::from_utf8_lossy(&logs.0.lock().expect("lock")).into_owned();
    assert!(!log.is_empty(), "logs were captured");
    for o in &outputs {
        assert!(!o.contains(CANARY), "key in output: {o}");
        assert!(!o.contains("CANARYk3y"), "part of the key in output: {o}");
    }
    assert!(!log.contains(CANARY), "key in the logs");
    assert!(!log.contains("CANARYk3y"), "part of the key in the logs");
}

#[test]
fn key_errors_and_debug_never_show_the_key() {
    let k = rsh_mcp::ApiKey::parse(CANARY).expect("key");
    assert!(!format!("{k:?}").contains("CANARY"));
    let bad = format!("{CANARY} with spaces");
    let e = rsh_mcp::ApiKey::parse(&bad).expect_err("refused");
    assert!(!e.to_string().contains("CANARY"));
    assert!(!format!("{e:?}").contains("CANARY"));
}

#[tokio::test]
async fn redirects_are_not_followed() {
    for status in [301u16, 302, 303, 307, 308] {
        let api = FakeApi::start().await;
        let target = format!("{}api/v1/admin/users", api.url());
        api.respond(move |r| {
            if r.path.starts_with("/api/v1/assist/") {
                let mut reply = Reply::raw(status, None, Vec::new());
                reply.headers.push(("location".into(), target.clone()));
                reply
            } else {
                Reply::json(200, &json!({"items": []}))
            }
        });
        let srv = server(&api, |_| {});
        let r = call(&srv, "search_sessions", json!({})).await;
        assert!(is_error(&r));
        let e = &structured(&r)["error"];
        assert_eq!(e["code"], "unexpected_status");
        assert_eq!(e["status"], status);
        assert!(!r.to_string().contains("admin"));
        assert_eq!(api.requests().len(), 1, "the redirect was not followed");
        api.assert_clean();
    }
}

#[tokio::test]
async fn result_count_is_bounded() {
    let api = FakeApi::start().await;
    api.respond(|r| {
        if r.operation.as_deref() == Some("assistSearchSessions") {
            let mut page = fixture("session_page");
            let row = page["items"][0].clone();
            page["items"] = Value::Array(vec![row; 40]);
            Reply::json(200, &page)
        } else {
            let mut rep = fixture("address_report");
            let count = json!({"value": "dcy-x", "sessions": 1});
            let ip = json!({"value": "192.0.2.9", "sessions": 1});
            let row = rep["activity"]["recent"][0].clone();
            rep["activity"]["decoys"] = Value::Array(vec![count; 60]);
            rep["activity"]["sources"] = Value::Array(vec![ip; 60]);
            rep["activity"]["recent"] = Value::Array(vec![row.clone(); 60]);
            let mut many_vulns = row;
            many_vulns["vulns"] =
                Value::Array((0..100).map(|i| json!(format!("CVE-2024-{i}"))).collect());
            rep["activity"]["recent"][0] = many_vulns;
            Reply::json(200, &rep)
        }
    });
    let srv = server(&api, |c| {
        c.limits.max_results = 20;
        c.limits.default_results = 5;
        c.limits.max_top = 7;
        c.limits.max_recent = 4;
        c.limits.max_vulns_per_session = 3;
        c.limits.max_result_bytes = 1 << 20;
    });
    let r = call(&srv, "search_sessions", json!({"limit": 3})).await;
    let d = &structured(&r)["data"];
    assert_eq!(d["rows"].as_array().map(Vec::len), Some(3));
    assert_eq!(d["rows_omitted"], 37);
    let r = call(&srv, "search_sessions", json!({"limit": 21})).await;
    assert_eq!(structured(&r)["error"]["argument"], "limit");
    let r = call(&srv, "search_sessions", json!({})).await;
    assert_eq!(
        structured(&r)["data"]["rows"].as_array().map(Vec::len),
        Some(5)
    );
    let r = call(&srv, "lookup_address", json!({"ip": "192.0.2.9"})).await;
    let a = &structured(&r)["data"]["activity"];
    assert_eq!(a["decoys"].as_array().map(Vec::len), Some(7));
    assert_eq!(a["sources"].as_array().map(Vec::len), Some(7));
    assert_eq!(a["recent"].as_array().map(Vec::len), Some(4));
    assert_eq!(a["omitted"]["decoys"], 53);
    assert_eq!(a["omitted"]["recent"], 56);
    assert_eq!(a["recent"][0]["vulns"].as_array().map(Vec::len), Some(3));
    assert_eq!(a["recent"][0]["vulns_omitted"], 97);
    let queries: Vec<String> = api
        .requests()
        .iter()
        .filter_map(|r| r.query.clone())
        .collect();
    assert!(queries[0].contains("limit=3"));
    assert!(queries[1].contains("limit=5"), "{queries:?}");
    api.assert_clean();
}

#[tokio::test]
async fn response_body_is_capped() {
    for chunked in [false, true] {
        let api = FakeApi::start().await;
        api.respond(move |_| {
            let mut page = fixture("session_page");
            page["padding"] = json!("x".repeat(20_000));
            let mut r = Reply::json(200, &page);
            r.chunked = chunked;
            r
        });
        let srv = server(&api, |c| c.api.max_response_bytes = 8192);
        let r = call(&srv, "search_sessions", json!({})).await;
        assert!(is_error(&r));
        assert_eq!(
            structured(&r)["error"]["code"],
            "response_too_large",
            "chunked={chunked}"
        );
        api.assert_clean();
    }
}

#[tokio::test]
async fn result_size_is_capped() {
    let api = FakeApi::start().await;
    api.respond(|_| {
        let mut page = fixture("session_page");
        let mut row = page["items"][0].clone();
        row["decoy_id"] = json!("D".repeat(5000));
        row["protocol"] = json!("P".repeat(5000));
        row["vulns"] = Value::Array((0..16).map(|_| json!("V".repeat(5000))).collect());
        page["items"] = Value::Array(vec![row; 50]);
        Reply::json(200, &page)
    });
    let cap = 8 * 1024;
    let srv = server(&api, |c| {
        c.limits.max_result_bytes = cap;
        c.api.max_response_bytes = 16 << 20;
    });
    let r = call(&srv, "search_sessions", json!({"limit": 50})).await;
    assert!(!is_error(&r), "{r}");
    assert_safe(&r, cap, None);
    let sc = structured(&r);
    assert_eq!(sc["limits"]["result_truncated"], true);
    let kept = sc["data"]["rows"].as_array().map(Vec::len).unwrap_or(0);
    assert_eq!(sc["data"]["rows_omitted"].as_u64(), Some(50 - kept as u64));
    let t = &sc["data"]["rows"][0]["decoy"];
    assert_eq!(t["original_bytes"], 5000);
    assert_eq!(t["truncated"], true);
    api.assert_clean();
}

#[tokio::test]
async fn concurrency_is_bounded() {
    let api = FakeApi::start().await;
    api.respond(|r| {
        let mut reply = crate::support::fixture_reply(r);
        reply.delay = Duration::from_millis(400);
        reply
    });
    let srv = server(&api, |c| c.api.max_concurrent_requests = 2);
    let calls = (0..6).map(|i| {
        let srv = srv.clone();
        async move {
            call(
                &srv,
                "lookup_address",
                json!({"ip": format!("192.0.2.{i}")}),
            )
            .await
        }
    });
    let results = futures::future::join_all(calls).await;
    let busy = results
        .iter()
        .filter(|r| structured(r)["error"]["code"] == "local_busy")
        .count();
    let ok = results.iter().filter(|r| !is_error(r)).count();
    assert_eq!(ok, 2, "{results:?}");
    assert_eq!(busy, 4);
    assert!(
        api.state
            .max_in_flight
            .load(std::sync::atomic::Ordering::SeqCst)
            <= 2
    );
    api.assert_clean();
}

#[tokio::test]
async fn rate_is_bounded() {
    let api = FakeApi::start().await;
    let srv = server(&api, |c| {
        c.api.requests_per_minute = 1;
        c.api.burst = 2;
    });
    let mut codes = Vec::new();
    for _ in 0..4 {
        let r = call(
            &srv,
            "get_actor",
            json!({"actor_id": "act_01kc2v4m5d8y7q3w9e6r2t1y0b"}),
        )
        .await;
        codes.push(
            structured(&r)["error"]["code"]
                .as_str()
                .unwrap_or("ok")
                .to_owned(),
        );
        if is_error(&r) {
            assert_eq!(structured(&r)["error"]["retry_after_seconds"], 60);
        }
    }
    assert_eq!(
        codes,
        ["ok", "ok", "local_rate_limited", "local_rate_limited"]
    );
    assert_eq!(api.requests().len(), 2);
    api.assert_clean();
}

#[tokio::test]
async fn oversized_messages_are_dropped_and_the_session_survives() {
    let api = FakeApi::start().await;
    let mut s = Session::start(server(&api, |_| {}), 4096);
    s.initialize().await;
    let big = json!({"jsonrpc": "2.0", "id": 999, "method": "tools/call",
        "params": {"name": "search_sessions", "arguments": {"query": "x".repeat(10_000)}}});
    s.send(&big).await;
    let pong = s.request("ping", json!({})).await;
    assert!(pong["result"].is_object(), "{pong}");
    assert!(api.requests().is_empty());
}
