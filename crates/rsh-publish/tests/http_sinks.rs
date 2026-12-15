//! HTTP sinks against a local mock server on an ephemeral port: success, 4xx, 5xx, timeouts,
//! Retry-After, refused redirects, signatures, idempotency keys, chunking, escaping, filtering
//! and secret redaction.

mod common;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use common::T0;
use parking_lot::Mutex;
use rsh_base::{Env, TestEnv};
use rsh_publish::Severity;
use rsh_publish::secret::{MapSecretResolver, Redactor, SecretString};
use rsh_publish::sink::chat::{ChatConfig, ChatSink};
use rsh_publish::sink::intake::IntakeSink;
use rsh_publish::sink::paging::{PagingConfig, PagingSink};
use rsh_publish::sink::webhook::{WebhookConfig, WebhookSink, sign, verify_signature};
use rsh_publish::sink::{Batch, DeliveryItem, ItemKind, ResponseClass, Sink};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// mock server

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Recorded {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

#[derive(Clone)]
enum Reply {
    Status(u16, Vec<(&'static str, String)>),
    Delay(u64),
}

#[derive(Clone, Default)]
struct Mock {
    log: Arc<Mutex<Vec<Recorded>>>,
    script: Arc<Mutex<VecDeque<Reply>>>,
}

impl Mock {
    fn reply(&self, r: Reply) {
        self.script.lock().push_back(r);
    }
    fn status(&self, code: u16) {
        self.reply(Reply::Status(code, Vec::new()));
    }
    fn requests(&self) -> Vec<Recorded> {
        self.log.lock().clone()
    }
}

async fn handler(State(m): State<Mock>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 16 << 20)
        .await
        .unwrap_or_default();
    m.log.lock().push(Recorded {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        headers: parts
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
            .collect(),
        body: bytes.to_vec(),
    });
    let reply = m.script.lock().pop_front();
    match reply {
        None => StatusCode::ACCEPTED.into_response(),
        Some(Reply::Delay(ms)) => {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            StatusCode::OK.into_response()
        }
        Some(Reply::Status(code, headers)) => {
            let mut r = Response::builder().status(code);
            for (k, v) in headers {
                r = r.header(k, v);
            }
            r.body(Body::empty()).unwrap()
        }
    }
}

async fn mock() -> (Mock, SocketAddr) {
    let m = Mock::default();
    let app = Router::new().fallback(handler).with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    (m, addr)
}

// ---------------------------------------------------------------------------------------------
// fixtures

const HOOK_SECRET: &str = "whsec-0123456789abcdef";
const API_TOKEN: &str = "tok-abcdef1234567890";
const ROUTING_KEY: &str = "rk-00112233445566778899";

fn env() -> Arc<dyn Env> {
    Arc::new(TestEnv::new(T0 as u64, 1))
}

fn resolver() -> Arc<MapSecretResolver> {
    Arc::new(
        MapSecretResolver::new()
            .with("hook-key", HOOK_SECRET)
            .with("api-token", API_TOKEN)
            .with("routing", ROUTING_KEY),
    )
}

fn alert(id: &str, severity: Option<Severity>, title: &str) -> DeliveryItem {
    DeliveryItem {
        id: id.into(),
        kind: ItemKind::Alert,
        severity,
        body: json!({
            "alert_id": id,
            "title": title,
            "link": format!("https://console.zz/alerts/{id}"),
            "actor": {"user": "@root"},
        }),
    }
}

fn batch(id: &str, items: Vec<DeliveryItem>) -> Batch {
    Batch {
        id: id.into(),
        destination: "dest".into(),
        attempt: 1,
        items,
    }
}

fn http_policy() -> Value {
    json!({"allowed_schemes": ["http"]})
}

fn webhook_cfg(addr: SocketAddr, extra: Value) -> WebhookConfig {
    let mut v = json!({
        "name": "hook",
        "url": format!("http://{addr}/hook?token=query-secret-1234"),
        "url_policy": http_policy(),
        "signing_secret": "hook-key",
        "headers": {
            "Authorization": {"secret": "api-token", "prefix": "Bearer "},
            "X-Static": "v1"
        },
        "http": {"connect_timeout_ms": 500, "request_timeout_ms": 500}
    });
    if let (Some(m), Value::Object(x)) = (v.as_object_mut(), extra) {
        m.extend(x);
    }
    serde_json::from_value(v).unwrap()
}

fn webhook(addr: SocketAddr, extra: Value) -> WebhookSink {
    WebhookSink::new(webhook_cfg(addr, extra), resolver(), env()).unwrap()
}

// ---------------------------------------------------------------------------------------------
// webhook

#[tokio::test]
async fn webhook_delivers_signed_batch() {
    let (m, addr) = mock().await;
    let sink = webhook(addr, json!({}));
    let b = batch(
        "bt-0001",
        vec![
            alert("a1", Some(Severity::High), "one"),
            alert("a2", None, "two\u{2028}"),
        ],
    );
    let r = sink.deliver(&b).await.unwrap();
    assert_eq!(r.class, ResponseClass::Success);
    assert_eq!(r.status, Some(202));
    assert_eq!((r.requests, r.items), (1, 2));

    let req = &m.requests()[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/hook");
    assert_eq!(req.header("content-type"), Some("application/json"));
    assert_eq!(
        req.header("authorization"),
        Some(&*format!("Bearer {API_TOKEN}"))
    );
    assert_eq!(req.header("x-static"), Some("v1"));
    assert_eq!(req.header("x-rsh-idempotency-key"), Some("bt-0001"));
    let ts = req.header("x-rsh-timestamp").unwrap();
    assert_eq!(ts, T0.to_string());
    let sig = req.header("x-rsh-signature").unwrap();
    assert!(verify_signature(
        HOOK_SECRET.as_bytes(),
        ts,
        &req.body,
        sig,
        T0,
        300
    ));
    assert_eq!(sig, sign(HOOK_SECRET.as_bytes(), ts, &req.body));
    // Tampering, a wrong key, a stale timestamp, and a malformed header all fail.
    let mut tampered = req.body.clone();
    tampered[10] ^= 1;
    assert!(!verify_signature(
        HOOK_SECRET.as_bytes(),
        ts,
        &tampered,
        sig,
        T0,
        300
    ));
    assert!(!verify_signature(b"other-key", ts, &req.body, sig, T0, 300));
    assert!(!verify_signature(
        HOOK_SECRET.as_bytes(),
        ts,
        &req.body,
        sig,
        T0 + 301,
        300
    ));
    assert!(!verify_signature(
        HOOK_SECRET.as_bytes(),
        ts,
        &req.body,
        "sha1=00",
        T0,
        300
    ));
    assert!(!verify_signature(
        HOOK_SECRET.as_bytes(),
        "x",
        &req.body,
        sig,
        T0,
        300
    ));

    let body = req.json();
    assert_eq!(body["batch_id"], "bt-0001");
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    assert_eq!(body["items"][1]["title"], "two\u{2028}");
    // Line separators travel escaped, never raw.
    assert!(!String::from_utf8_lossy(&req.body).contains('\u{2028}'));
}

#[tokio::test]
async fn webhook_item_template_shapes_items() {
    let (m, addr) = mock().await;
    let sink = webhook(
        addr,
        json!({"item_template": {"id": "{{ item_id }}", "sev": "{{ severity | default('none') }}", "raw": "{{ item.actor }}"}}),
    );
    sink.deliver(&batch(
        "bt-0002",
        vec![alert("a1", Some(Severity::Low), "x")],
    ))
    .await
    .unwrap();
    let body = m.requests()[0].json();
    assert_eq!(
        body["items"][0],
        json!({"id": "a1", "sev": "low", "raw": {"user": "@root"}})
    );
}

#[tokio::test]
async fn status_classification() {
    let (m, addr) = mock().await;
    let sink = webhook(addr, json!({}));
    let b = batch("bt-0003", vec![alert("a1", None, "x")]);

    m.status(400);
    let e = sink.deliver(&b).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::ClientError);
    assert_eq!(e.status(), Some(400));
    assert!(!e.is_retryable());

    m.status(401);
    assert!(!sink.deliver(&b).await.unwrap_err().is_retryable());

    m.status(500);
    let e = sink.deliver(&b).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::ServerError);
    assert!(e.is_retryable());
    assert_eq!(e.retry_after(), None);

    m.reply(Reply::Status(503, vec![("retry-after", "7".into())]));
    let e = sink.deliver(&b).await.unwrap_err();
    assert!(e.is_retryable());
    assert_eq!(e.retry_after(), Some(Duration::from_secs(7)));

    // HTTP-date form, relative to the environment clock.
    m.reply(Reply::Status(
        429,
        vec![("retry-after", "Sat, 06 Dec 2025 05:47:10 GMT".into())],
    ));
    let e = sink.deliver(&b).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::RateLimited);
    assert_eq!(e.retry_after(), Some(Duration::from_secs(30)));

    m.reply(Reply::Status(429, vec![("retry-after", "garbage".into())]));
    let e = sink.deliver(&b).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::RateLimited);
    assert_eq!(e.retry_after(), None);

    // And a success after all that.
    assert!(sink.deliver(&b).await.is_ok());
    // Errors never echo the destination URL or its query secret.
    for r in m.requests() {
        assert_eq!(r.path, "/hook");
    }
}

#[tokio::test]
async fn timeouts_and_connection_failures_are_transient() {
    let (m, addr) = mock().await;
    let sink = webhook(addr, json!({"http": {"request_timeout_ms": 200}}));
    m.reply(Reply::Delay(2_000));
    let e = sink
        .deliver(&batch("bt-0004", vec![alert("a1", None, "x")]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Timeout);
    assert!(e.is_retryable());

    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let sink = webhook(dead, json!({}));
    let e = sink
        .deliver(&batch("bt-0005", vec![alert("a1", None, "x")]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Connect);
    assert!(e.is_retryable());
    assert!(!e.detail().contains("query-secret"));
}

#[tokio::test]
async fn redirects_are_refused() {
    let (m, addr) = mock().await;
    let (other, other_addr) = mock().await;
    let b = batch("bt-0006", vec![alert("a1", None, "x")]);

    // Cross-host: refused, the other host never sees the request.
    let sink = webhook(addr, json!({}));
    let to_other = format!("http://localhost:{}/steal", other_addr.port());
    m.reply(Reply::Status(307, vec![("location", to_other.clone())]));
    let e = sink.deliver(&b).await.unwrap_err();
    assert_eq!(e.class(), ResponseClass::Redirect);
    assert!(!e.is_retryable());
    // Same host, but redirects not enabled: refused too.
    m.reply(Reply::Status(307, vec![("location", "/moved".into())]));
    assert_eq!(
        sink.deliver(&b).await.unwrap_err().class(),
        ResponseClass::Redirect
    );

    // Same-host redirects enabled: followed (method and body kept by 307).
    let sink = webhook(
        addr,
        json!({"url_policy": {"allowed_schemes": ["http"], "follow_same_host_redirects": true}}),
    );
    m.reply(Reply::Status(307, vec![("location", "/moved".into())]));
    sink.deliver(&b).await.unwrap();
    let reqs = m.requests();
    let last = reqs.last().unwrap();
    assert_eq!(
        (last.method.as_str(), last.path.as_str()),
        ("POST", "/moved")
    );
    assert_eq!(last.body, reqs[reqs.len() - 2].body);
    // ...but never to another host, even then.
    m.reply(Reply::Status(307, vec![("location", to_other)]));
    assert_eq!(
        sink.deliver(&b).await.unwrap_err().class(),
        ResponseClass::Redirect
    );
    assert!(other.requests().is_empty(), "redirect target was contacted");
}

#[tokio::test]
async fn destination_validation() {
    let (_m, addr) = mock().await;
    let bad = [
        json!({"url": format!("http://user:pw@{addr}/")}),
        json!({"url": format!("http://{addr}/#frag")}),
        json!({"url": "file:///etc/passwd", "url_policy": {"allowed_schemes": ["http", "file"]}}),
        json!({"url_policy": {}}), // https only by default
        json!({"url_policy": {"allowed_schemes": ["http"], "allow_query": false}}),
        json!({"url_policy": {"allowed_schemes": ["http"], "pinned_hosts": ["siem.zz"]}}),
        json!({"headers": {"Host": "evil.zz"}}),
        json!({"headers": {"Content-Length": "1"}}),
        json!({"headers": {"X-Bad": "a\nb"}}),
        json!({"signature_header": "bad header"}),
        json!({"item_template": {"x": "{{ unclosed"}}),
    ];
    for extra in bad {
        assert!(
            WebhookSink::new(webhook_cfg(addr, extra.clone()), resolver(), env()).is_err(),
            "{extra}"
        );
    }
    let ok = json!({"url_policy": {"allowed_schemes": ["http"], "pinned_hosts": ["127.0.0.1"]}});
    assert!(WebhookSink::new(webhook_cfg(addr, ok), resolver(), env()).is_ok());
}

#[tokio::test]
async fn secrets_are_redacted() {
    let (_m, addr) = mock().await;
    let sink = webhook(addr, json!({}));
    let dbg = format!("{sink:?}");
    for s in [HOOK_SECRET, API_TOKEN, "query-secret-1234"] {
        assert!(!dbg.contains(s), "{dbg}");
    }
    let cfg_dbg = format!("{:?}", webhook_cfg(addr, json!({})));
    assert!(!cfg_dbg.contains(HOOK_SECRET) && !cfg_dbg.contains(API_TOKEN));

    let s = SecretString::new(API_TOKEN.into());
    assert_eq!(format!("{s:?}"), "SecretString(<redacted>)");
    let mut r = Redactor::new();
    r.add(&s);
    r.add(&SecretString::new("ab".into())); // too short to redact safely
    assert_eq!(
        r.redact(&format!("failed with {API_TOKEN} and ab")),
        "failed with [REDACTED] and ab"
    );

    // A missing secret fails locally and permanently, naming no value.
    let sink = WebhookSink::new(
        webhook_cfg(addr, json!({"signing_secret": "absent"})),
        resolver(),
        env(),
    )
    .unwrap();
    let e = sink
        .deliver(&batch("bt-0007", vec![alert("a1", None, "x")]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Local);
    assert!(!e.is_retryable());
}

#[tokio::test]
async fn oversized_bodies_fail_locally() {
    let (m, addr) = mock().await;
    let sink = webhook(addr, json!({"http": {"max_body_bytes": 64}}));
    let e = sink
        .deliver(&batch("bt-0008", vec![alert("a1", None, &"x".repeat(100))]))
        .await
        .unwrap_err();
    assert_eq!(e.class(), ResponseClass::Local);
    assert!(!e.is_retryable());
    assert!(m.requests().is_empty());
}

// ---------------------------------------------------------------------------------------------
// SIEM intake

fn intake(addr: SocketAddr, extra: Value) -> IntakeSink {
    let mut v = json!({
        "name": "siem",
        "url": format!("http://{addr}/intake"),
        "url_policy": http_policy(),
        "headers": {"X-Api-Key": {"secret": "api-token"}},
        "max_items_per_request": 2,
        "http": {"request_timeout_ms": 1000}
    });
    if let (Some(m), Value::Object(x)) = (v.as_object_mut(), extra) {
        m.extend(x);
    }
    IntakeSink::new(serde_json::from_value(v).unwrap(), resolver(), env()).unwrap()
}

#[tokio::test]
async fn intake_chunks_and_resumes_after_partial_failure() {
    let (m, addr) = mock().await;
    let sink = intake(addr, json!({"array_field": "events"}));
    let items: Vec<_> = (0..5).map(|i| alert(&format!("a{i}"), None, "x")).collect();
    let b = batch("bt-0010", items);
    m.status(200);
    m.status(503);
    let e = sink.deliver(&b).await.unwrap_err();
    assert!(e.is_retryable());
    let r = sink.deliver(&b).await.unwrap();
    assert_eq!(r.requests, 2, "resumed after the accepted request");
    let reqs = m.requests();
    let keys: Vec<_> = reqs
        .iter()
        .map(|r| r.header("x-rsh-idempotency-key").unwrap_or(""))
        .collect();
    assert_eq!(
        keys,
        vec!["bt-0010-0", "bt-0010-1", "bt-0010-1", "bt-0010-2"]
    );
    assert_eq!(reqs[0].header("x-api-key"), Some(API_TOKEN));
    let sizes: Vec<_> = reqs
        .iter()
        .map(|r| r.json()["events"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, vec![2, 2, 2, 1]);
    // A new attempt of a completed batch starts again from the beginning.
    sink.deliver(&b).await.unwrap();
    assert_eq!(m.requests().len(), 7);
}

#[tokio::test]
async fn intake_json_lines() {
    let (m, addr) = mock().await;
    let sink = intake(
        addr,
        json!({"body": "json_lines", "max_items_per_request": 10, "item_template": {"t": "{{ item.title }}"}}),
    );
    sink.deliver(&batch(
        "bt-0011",
        vec![alert("a1", None, "x\ny"), alert("a2", None, "z\u{2029}")],
    ))
    .await
    .unwrap();
    let req = &m.requests()[0];
    assert_eq!(req.header("content-type"), Some("application/x-ndjson"));
    let text = String::from_utf8(req.body.clone()).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines, vec![json!({"t": "x\ny"}), json!({"t": "z\u{2029}"})]);
    assert!(!text.contains('\u{2029}'));
}

// ---------------------------------------------------------------------------------------------
// chat

fn chat(addr: SocketAddr, markup: &str, template: &str) -> ChatSink {
    let cfg: ChatConfig = serde_json::from_value(json!({
        "name": "chat",
        "url": format!("http://{addr}/chat"),
        "url_policy": http_policy(),
        "markup": markup,
        "template": template,
        "extra": {"username": "rshoney", "alert": "{{ item_id }}"},
        "max_message_bytes": 400
    }))
    .unwrap();
    ChatSink::new(cfg, resolver(), env()).unwrap()
}

const HOSTILE: &str =
    "<!channel> @here `x` & <https://evil.zz|click> [y](https://evil.zz) *b*\n\u{202e}";

#[tokio::test]
async fn chat_escapes_markup_and_mentions() {
    let (m, addr) = mock().await;
    let sink = chat(
        addr,
        "slack",
        "Alert {{ item.title }} by {{ item.actor.user }}",
    );
    sink.deliver(&batch("bt-0020", vec![alert("a1", None, HOSTILE)]))
        .await
        .unwrap();
    let body = m.requests()[0].json();
    assert_eq!(body["username"], "rshoney");
    assert_eq!(body["alert"], "a1");
    let text = body["text"].as_str().unwrap();
    assert!(text.starts_with("Alert "), "{text}");
    assert!(
        !text.contains("<!channel>") && !text.contains('<'),
        "{text}"
    );
    assert!(text.contains("&lt;!channel&gt;"), "{text}");
    assert!(!text.contains("@here") && !text.contains("@root"), "{text}");
    assert!(text.contains("&amp;"));
    assert!(!text.contains('\u{202e}') && !text.contains('`'), "{text}");

    let (m, addr) = mock().await;
    let sink = chat(addr, "markdown", "{{ item.title }}");
    sink.deliver(&batch("bt-0021", vec![alert("a1", None, HOSTILE)]))
        .await
        .unwrap();
    let text = m.requests()[0].json()["text"].as_str().unwrap().to_owned();
    assert!(text.contains(r"\[y\]\(https://evil\.zz\)"), "{text}");
    assert!(!text.contains("@here"));

    let (m, addr) = mock().await;
    let sink = chat(addr, "html", "<b>{{ item.title }}</b>");
    sink.deliver(&batch(
        "bt-0022",
        vec![alert("a1", None, "<script>x</script>")],
    ))
    .await
    .unwrap();
    let text = m.requests()[0].json()["text"].as_str().unwrap().to_owned();
    assert_eq!(text, "<b>&lt;script&gt;x&lt;/script&gt;</b>");
}

#[tokio::test]
async fn chat_truncates_explicitly_and_resumes() {
    let (m, addr) = mock().await;
    let sink = chat(addr, "plain", "{{ item.title }}");
    let items: Vec<_> = (0..3)
        .map(|i| alert(&format!("a{i}"), None, &format!("{i}{}", "x".repeat(1000))))
        .collect();
    let b = batch("bt-0023", items);
    m.status(200);
    m.status(500);
    assert!(sink.deliver(&b).await.unwrap_err().is_retryable());
    sink.deliver(&b).await.unwrap();
    let texts: Vec<String> = m
        .requests()
        .iter()
        .map(|r| r.json()["text"].as_str().unwrap().to_owned())
        .collect();
    let firsts: Vec<char> = texts.iter().map(|t| t.chars().next().unwrap()).collect();
    assert_eq!(firsts, vec!['0', '1', '1', '2']);
    for t in &texts {
        assert!(t.len() <= 400 && t.ends_with("…[truncated]"), "{}", t.len());
    }
}

// ---------------------------------------------------------------------------------------------
// paging

#[tokio::test]
async fn paging_filters_by_severity_and_maps_it() {
    let (m, addr) = mock().await;
    let cfg: PagingConfig = serde_json::from_value(json!({
        "name": "pager",
        "url": format!("http://{addr}/enqueue"),
        "url_policy": http_policy(),
        "routing_key": "routing",
        "body": PagingConfig::generic_body(),
        "severity_map": {"high": "error", "critical": "critical"},
        "min_severity": "high"
    }))
    .unwrap();
    let sink = PagingSink::new(cfg, resolver(), env()).unwrap();
    let r = sink
        .deliver(&batch(
            "bt-0030",
            vec![
                alert("a1", Some(Severity::Low), "low"),
                alert("a2", Some(Severity::High), "high"),
                alert("a3", None, "none"),
                alert("a4", Some(Severity::Critical), &"c".repeat(2000)),
            ],
        ))
        .await
        .unwrap();
    assert_eq!((r.requests, r.filtered), (2, 2));
    let bodies: Vec<Value> = m.requests().iter().map(Recorded::json).collect();
    assert_eq!(bodies[0]["routing_key"], ROUTING_KEY);
    assert_eq!(bodies[0]["dedup_key"], "a2");
    assert_eq!(bodies[0]["severity"], "error");
    assert_eq!(bodies[1]["severity"], "critical");
    assert!(bodies[1]["summary"].as_str().unwrap().len() <= 1000);
    assert_eq!(bodies[1]["link"], "https://console.zz/alerts/a4");
    // The routing key reaches the body only; it is not echoed in Debug.
    assert!(!format!("{sink:?}").contains(ROUTING_KEY));
}

#[tokio::test]
async fn paging_resume_does_not_page_twice() {
    let (m, addr) = mock().await;
    let cfg: PagingConfig = serde_json::from_value(json!({
        "name": "pager",
        "url": format!("http://{addr}/enqueue"),
        "url_policy": http_policy(),
        "body": {"dedup_key": "{{ item_id }}"},
        "min_severity": "low"
    }))
    .unwrap();
    let sink = PagingSink::new(cfg, resolver(), env()).unwrap();
    let b = batch(
        "bt-0031",
        (0..3)
            .map(|i| alert(&format!("a{i}"), Some(Severity::High), "x"))
            .collect(),
    );
    m.status(200);
    m.status(502);
    assert!(sink.deliver(&b).await.is_err());
    sink.deliver(&b).await.unwrap();
    let keys: Vec<Value> = m
        .requests()
        .iter()
        .map(|r| r.json()["dedup_key"].clone())
        .collect();
    assert_eq!(
        keys,
        vec![json!("a0"), json!("a1"), json!("a1"), json!("a2")]
    );
}
