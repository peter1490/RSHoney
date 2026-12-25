//! Test harness: a fake API on 127.0.0.1:0 that validates every request against the contract,
//! an in-memory MCP client over a duplex stream, and the result invariants.

pub mod contract;

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use regex::Regex;
use rsh_base::TestEnv;
use rsh_mcp::config::ConsoleSettings;
use rsh_mcp::sanitize::is_clean;
use rsh_mcp::{ApiClient, ApiKey, Config, McpServer, Settings, Tools};
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf,
};

pub use contract::Contract;

/// The API key used everywhere: a canary that must never appear in output or logs.
pub const CANARY: &str = "rshk_CANARYk3y_7f3a9c1e5b_DO-NOT-LEAK";
/// Console base URL of the test configuration.
pub const CONSOLE: &str = "https://console.example/";

/// One request seen by the fake API.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub authorization: Option<String>,
    pub operation: Option<String>,
    pub body_len: usize,
}

/// A canned answer.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Send the body in chunks without a `content-length`.
    pub chunked: bool,
    pub delay: Duration,
}

impl Reply {
    pub fn json(status: u16, v: &Value) -> Self {
        let ct = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        Self::raw(status, Some(ct), v.to_string().into_bytes())
    }

    pub fn raw(status: u16, content_type: Option<&str>, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: content_type.map(str::to_owned),
            headers: Vec::new(),
            body,
            chunked: false,
            delay: Duration::ZERO,
        }
    }
}

type Responder = Arc<dyn Fn(&Recorded) -> Reply + Send + Sync>;

pub struct ApiState {
    pub requests: Mutex<Vec<Recorded>>,
    pub violations: Mutex<Vec<String>>,
    responder: Mutex<Responder>,
    in_flight: AtomicUsize,
    pub max_in_flight: AtomicUsize,
}

/// The fake API.
pub struct FakeApi {
    pub addr: SocketAddr,
    pub state: Arc<ApiState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeApi {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeApi {
    /// Starts on an ephemeral loopback port; answers with the fixture for each operation.
    pub async fn start() -> Self {
        Self::with(Arc::new(fixture_reply)).await
    }

    pub async fn with(responder: Responder) -> Self {
        let state = Arc::new(ApiState {
            requests: Mutex::new(Vec::new()),
            violations: Mutex::new(Vec::new()),
            responder: Mutex::new(responder),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        });
        let app = axum::Router::new()
            .fallback(handle)
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, state, task }
    }

    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    pub fn respond(&self, r: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) {
        *self.state.responder.lock().expect("lock") = Arc::new(r);
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.state.requests.lock().expect("lock").clone()
    }

    pub fn violations(&self) -> Vec<String> {
        self.state.violations.lock().expect("lock").clone()
    }

    /// Fails the test if any request broke the contract or the read-only rule, or left the
    /// `assist` module.
    pub fn assert_clean(&self) {
        for r in self.requests() {
            assert!(r.path.starts_with("/api/v1/assist/"), "{}", r.path);
        }
        self.assert_read_only();
    }

    /// As `assert_clean`, for tests of the opt-in tools: any operation the server may request.
    pub fn assert_read_only(&self) {
        let v = self.violations();
        assert!(v.is_empty(), "requests outside the allowed set: {v:?}");
        for r in self.requests() {
            assert_eq!(r.method, "GET");
            assert_eq!(
                r.authorization.as_deref(),
                Some(format!("Bearer {CANARY}").as_str())
            );
            assert_eq!(r.body_len, 0);
        }
    }
}

async fn handle(
    State(st): State<Arc<ApiState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut rec = Recorded {
        method: method.to_string(),
        path: uri.path().to_owned(),
        query: uri.query().map(str::to_owned),
        authorization: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        operation: None,
        body_len: body.len(),
    };
    match Contract::get().check_request(&rec.method, &rec.path, rec.query.as_deref()) {
        Ok(op) => rec.operation = Some(op),
        Err(e) => st.violations.lock().expect("lock").push(e),
    }
    st.requests.lock().expect("lock").push(rec.clone());
    if rec.operation.is_none() {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from("violation"))
            .expect("response");
    }
    let now = st.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    st.max_in_flight.fetch_max(now, Ordering::SeqCst);
    let responder = st.responder.lock().expect("lock").clone();
    let reply = responder(&rec);
    if !reply.delay.is_zero() {
        tokio::time::sleep(reply.delay).await;
    }
    st.in_flight.fetch_sub(1, Ordering::SeqCst);
    let mut b = Response::builder().status(reply.status);
    if let Some(ct) = &reply.content_type {
        b = b.header("content-type", ct);
    }
    for (k, v) in &reply.headers {
        b = b.header(k, v);
    }
    let body = if reply.chunked {
        let chunks: Vec<Result<Bytes, Infallible>> = reply
            .body
            .chunks(4096)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        Body::from_stream(futures::stream::iter(chunks))
    } else {
        Body::from(reply.body)
    };
    b.body(body).expect("response")
}

/// The fixture file.
pub fn fixtures() -> &'static Value {
    static F: OnceLock<Value> = OnceLock::new();
    F.get_or_init(|| {
        let text = include_str!("../../fixtures/illustrative-assist-responses.json");
        serde_json::from_str(text).expect("fixture parses")
    })
}

pub fn fixture(name: &str) -> Value {
    fixtures()["responses"][name].clone()
}

/// The fixture answer for each operation.
pub fn fixture_reply(r: &Recorded) -> Reply {
    let name = match r.operation.as_deref() {
        Some("assistSearchSessions") => "session_page",
        Some("assistLookupAddress") => "address_report",
        Some("assistExploitActivity") => "exploit_report",
        Some("assistGetActor") => "actor_report",
        _ => return Reply::raw(500, None, Vec::new()),
    };
    Reply::json(200, &fixture(name))
}

/// Builds a server against `api` with test defaults (fixed clock, generous rate) and `tweak`.
pub fn server(api: &FakeApi, tweak: impl FnOnce(&mut Config)) -> McpServer {
    let (s, env) = settings_env(&api.url(), tweak);
    server_with(s, env)
}

/// A server with the given settings and clock.
pub fn server_with(s: Settings, env: Arc<dyn rsh_base::Env>) -> McpServer {
    let key = ApiKey::parse(CANARY).expect("canary key");
    let client = ApiClient::new(&s, key, env.clone()).expect("client");
    McpServer::new(Tools::new(client, s, env))
}

pub fn settings_env(url: &str, tweak: impl FnOnce(&mut Config)) -> (Settings, Arc<TestEnv>) {
    let mut c = Config::with_api_url(url);
    c.console = Some(ConsoleSettings {
        base_url: CONSOLE.into(),
        session_path: "sessions/{id}".into(),
        actor_path: "actors/{id}".into(),
        vulnerability_path: "exploits/{id}".into(),
        address_path: "sessions?q=source.ip:{id}".into(),
    });
    c.api.requests_per_minute = 6000;
    c.api.burst = 1000;
    c.api.max_concurrent_requests = 16;
    c.api.timeout_secs = 10;
    tweak(&mut c);
    (
        c.validate().expect("valid test settings"),
        Arc::new(TestEnv::default()),
    )
}

/// Calls a tool directly (no transport) and returns the MCP result as JSON.
pub async fn call(server: &McpServer, tool: &str, args: Value) -> Value {
    let t = rsh_mcp::ToolName::parse(tool).expect("tool name");
    let args = args.as_object().cloned();
    let r = server.run(t, args.as_ref()).await;
    serde_json::to_value(&r).expect("result serialises")
}

/// The structured content of a result.
pub fn structured(result: &Value) -> &Value {
    &result["structuredContent"]
}

pub fn is_error(result: &Value) -> bool {
    result["isError"] == true
}

/// Every key the server may emit.
pub const KEYS: &[&str] = &[
    // envelope
    "format",
    "tool",
    "operation",
    "summary",
    "notice",
    "untrusted_fields",
    "request",
    "data",
    "console_url",
    "limits",
    "error",
    // limits
    "invalid_values_dropped",
    "result_truncated",
    "decoy_ids",
    // request echoes
    "query_given",
    "sort",
    "cursor_given",
    "limit",
    "from",
    "to",
    "ip",
    "vulnerability",
    "actor_id",
    // search data
    "rows",
    "rows_omitted",
    "total",
    "next_cursor",
    // rows
    "id",
    "started_at",
    "source_ip",
    "decoy",
    "protocol",
    "transaction_count",
    "max_stage",
    "severity",
    "source_class",
    "vulns",
    "vulns_omitted",
    // activity
    "activity",
    "sessions_read",
    "more_sessions_matched",
    "first_seen",
    "last_seen",
    "distinct_sources",
    "sources",
    "decoys",
    "protocols",
    "actors",
    "source_classes",
    "max_severity",
    "credential_attempts",
    "recent",
    "omitted",
    "value",
    "sessions",
    "address",
    // untrusted
    "untrusted_text",
    "untrusted_hex",
    "original_bytes",
    "original_chars",
    "truncated",
    "altered",
    // errors
    "code",
    "source",
    "message",
    "status",
    "retry_after_seconds",
    "request_id",
    "argument",
    "reason",
    "errors",
    "field",
    // opt-in tools
    "session_id",
    "include_bytes",
    "subject_kind",
    "subject_id",
    "operation_id",
    "session",
    "generated_at",
    "recording",
    "audit",
    "audit_omitted",
    "more_audit_records",
    "manifest_sha256",
    "held",
    "digest_verified",
    "size",
    "software",
    "manifest_session_id",
    "finished_at",
    "end_reason",
    "problem",
    "seal",
    "chain",
    "artifacts",
    "artifacts_omitted",
    "more_artifacts_in_manifest",
    "recording_truncated",
    "limits_hit",
    "storage_failures",
    "algorithm",
    "key_id",
    "public_key",
    "sequence",
    "prev_manifest_sha256",
    "previous_held",
    "previous_links",
    "name",
    "kind",
    "media_type",
    "sha256",
    "withheld",
    "seq",
    "at",
    "actor",
    "actor_kind",
    "action",
    "object_kind",
    "outcome",
    "record_hash",
    "prev_hash",
    "replays",
    "references",
    "references_omitted",
    "more_references",
    "replays_omitted",
    "transaction",
    "reference",
    "captured_at",
    "length",
    "served_bytes",
    "comparison",
    "decoy_response_sha256",
    "differences",
    "differences_omitted",
    "lab_replay",
    "patched",
    "captured_bytes",
    "captured_hostile_content",
    "shown_bytes",
    "response_length",
    "requested_at",
    "requested_by",
    "completed_at",
    "detail",
    "reference_misbehaved",
    "transactions",
    "transactions_omitted",
    "reference_response_sha256",
    "title",
    "subject",
    "indicators",
    "indicators_omitted",
    "kql",
    "lucene",
    "values",
    "count",
    "omitted_by_api",
    "accounts",
    "destination_addresses",
    "destination_domains",
    "urls",
    "hashes",
    "destinations",
    "destinations_omitted",
    "connector_configured",
    "max_tlp",
    "allows_samples",
    "approved_by",
    "approved_at",
    "cluster_actor",
    "engine_operation",
    "expected_revision",
    "current_revision",
    "new_actor_ids",
    "new_actors",
    "new_actors_omitted",
    "undo_names",
    "misses",
    "misses_omitted",
    "basis",
    "profile",
    "method",
    "target",
    "access",
    "excerpt",
    "request_sha256",
    "near_route",
    "proposed",
    "closure",
    "decoys_omitted",
    "sessions_omitted",
    "route_id",
    "tier",
    "approved",
    "resolution",
    "closed_at",
    "closed_by",
    "duplicate_of",
    "fixed_in",
    "note",
    "state",
    "queued_at",
    "product",
];

/// The keys of a [`rsh_mcp::evidence::CapturedBytes`] object: captured bytes, flagged.
const CAPTURED_KEYS: &[&str] = &[
    "captured_hostile_content",
    "untrusted_hex",
    "shown_bytes",
    "served_bytes",
    "response_length",
    "truncated",
];

const UNTRUSTED_KEYS: &[&str] = &[
    "untrusted_text",
    "untrusted_hex",
    "original_bytes",
    "original_chars",
    "truncated",
    "altered",
];

fn url_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9+.\-]://").expect("regex"))
}

/// Checks the invariants every tool result must meet; `marker` is a substring only hostile
/// values contain.
pub fn assert_safe(result: &Value, max_bytes: usize, marker: Option<&str>) {
    let text = result["content"][0]["text"].as_str().expect("text content");
    assert!(
        text.len() <= max_bytes,
        "result of {} bytes > cap {max_bytes}",
        text.len()
    );
    assert!(
        is_clean(text),
        "raw control/invisible character in the text content"
    );
    let parsed: Value = serde_json::from_str(text).expect("text content is JSON");
    let sc = structured(result);
    assert_eq!(&parsed, sc, "text content mirrors structured content");
    assert!(!text.contains(CANARY), "API key in a result");
    let mut path = Vec::new();
    walk(sc, &mut path, marker);
}

fn walk(v: &Value, path: &mut Vec<String>, marker: Option<&str>) {
    match v {
        Value::Object(o) => {
            let keys: BTreeSet<&str> = o.keys().map(String::as_str).collect();
            if keys.contains("captured_hostile_content") {
                assert!(
                    keys.iter().all(|k| CAPTURED_KEYS.contains(k)),
                    "captured bytes object with foreign keys at {path:?}: {keys:?}"
                );
                assert_eq!(o["captured_hostile_content"], true, "at {path:?}");
            } else if keys.contains("untrusted_text") || keys.contains("untrusted_hex") {
                assert!(
                    keys.iter().all(|k| UNTRUSTED_KEYS.contains(k)),
                    "untrusted object with foreign keys at {path:?}: {keys:?}"
                );
                assert!(
                    keys.contains("untrusted_text") ^ keys.contains("untrusted_hex"),
                    "exactly one rendering at {path:?}"
                );
            }
            for (k, x) in o {
                assert!(
                    KEYS.contains(&k.as_str()),
                    "unexpected key `{k}` at {path:?}"
                );
                assert!(is_clean(k));
                path.push(k.clone());
                walk(x, path, marker);
                path.pop();
            }
        }
        Value::Array(a) => {
            for x in a {
                path.push("[]".into());
                walk(x, path, marker);
                path.pop();
            }
        }
        Value::String(s) => {
            assert!(is_clean(s), "raw control/invisible character at {path:?}");
            let last = path.last().map(String::as_str).unwrap_or("");
            if let Some(m) = marker
                && s.contains(m)
            {
                assert_eq!(
                    last, "untrusted_text",
                    "hostile text outside untrusted_text at {path:?}"
                );
            }
            if url_re().is_match(s) {
                assert_eq!(
                    last, "console_url",
                    "link outside console_url at {path:?}: {s}"
                );
                assert!(s.starts_with(CONSOLE), "link off the console: {s}");
            }
        }
        _ => {}
    }
}

/// An MCP client over an in-memory duplex stream.
pub struct Session {
    tx: WriteHalf<DuplexStream>,
    rx: Lines<BufReader<ReadHalf<DuplexStream>>>,
    pub task: tokio::task::JoinHandle<Result<(), rsh_mcp::ServeError>>,
    next: i64,
}

impl Session {
    pub fn start(server: McpServer, max_message_bytes: usize) -> Self {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ar, aw) = tokio::io::split(a);
        let task = tokio::spawn(rsh_mcp::serve_io(server, ar, aw, max_message_bytes));
        let (br, bw) = tokio::io::split(b);
        Self {
            tx: bw,
            rx: BufReader::new(br).lines(),
            task,
            next: 1,
        }
    }

    pub async fn send(&mut self, v: &Value) {
        let mut line = v.to_string().into_bytes();
        line.push(b'\n');
        self.send_raw(&line).await;
    }

    pub async fn send_raw(&mut self, b: &[u8]) {
        let _ = self.tx.write_all(b).await;
        let _ = self.tx.flush().await;
    }

    pub async fn close(&mut self) {
        let _ = self.tx.shutdown().await;
    }

    pub async fn recv(&mut self) -> Option<Value> {
        let line = tokio::time::timeout(Duration::from_secs(20), self.rx.next_line())
            .await
            .ok()?
            .ok()??;
        let v: Value = serde_json::from_str(&line).ok()?;
        // The server echoes the client's own `id` (and, in protocol errors, its method name)
        // verbatim, as JSON-RPC requires; everything the server produces must be clean.
        assert!(
            is_clean(&v["result"].to_string()),
            "raw control character in a result"
        );
        Some(v)
    }

    /// Sends a request and waits for its response (other messages are skipped).
    pub async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        loop {
            let m = self.recv().await.expect("a response");
            if m["id"] == id {
                return m;
            }
        }
    }

    pub async fn initialize(&mut self) -> Value {
        let r = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "rsh-mcp-test", "version": "0"}
                }),
            )
            .await;
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        r
    }

    pub async fn call(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": args}))
            .await
    }
}
