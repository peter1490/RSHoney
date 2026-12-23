//! The streamable-HTTP transport (bearer token, `Host` and `Origin`, size and concurrency
//! bounds), the binary over both transports, the proxy path and the owner check of secret files.

use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use rsh_mcp::{HttpOptions, HttpToken, McpServer, serve_http_on};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

use crate::support::{CANARY, FakeApi, Reply, fixture_reply, server, server_with, settings_env};

/// The HTTP clients' token: not the API key.
const TOKEN: &str = "http-token-0123456789abcdef-0123456789";
/// Nothing may take longer than this.
const WAIT: Duration = Duration::from_secs(30);

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), rsh_mcp::ServeError>>,
}

impl Running {
    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("shuts down")
            .expect("join")
            .expect("serves");
    }
}

async fn start(srv: McpServer, tweak: impl FnOnce(&mut HttpOptions)) -> Running {
    let (settings, _) = settings_env("https://api.example/", |_| {});
    let mut opts = HttpOptions::from_settings(&settings, HttpToken::parse(TOKEN).expect("token"));
    tweak(&mut opts);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(serve_http_on(srv, listener, opts, async move {
        let _ = stopped.await;
    }));
    Running { addr, stop, task }
}

struct Response {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(end) = raw.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&raw[..end]).expect("chunk size");
        let size = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16)
            .expect("hex chunk size");
        if size == 0 {
            break;
        }
        out.extend_from_slice(&raw[end + 2..end + 2 + size]);
        raw = &raw[end + 2 + size + 2..];
    }
    out
}

/// One HTTP/1.1 request on its own connection, written byte for byte.
async fn exchange(addr: SocketAddr, head: &str, body: &[u8]) -> Response {
    let run = async {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let (mut read, mut write) = stream.into_split();
        let mut request = head.as_bytes().to_vec();
        request.extend_from_slice(body);
        // The server may answer and close before the whole body is written (413).
        let writer = tokio::spawn(async move {
            let _ = write.write_all(&request).await;
            write
        });
        let mut raw = Vec::new();
        let _ = read.read_to_end(&mut raw).await;
        drop(writer);
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or_else(|| panic!("no response: {}", String::from_utf8_lossy(&raw)));
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("status line");
        let mut body = raw[split + 4..].to_vec();
        if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            body = dechunk(&body);
        }
        Response { status, head, body }
    };
    tokio::time::timeout(WAIT, run).await.expect("answered")
}

/// A POST of a JSON-RPC message with the given extra header lines; `Host`, `Authorization` and
/// `Accept` are the ones a well-behaved client sends unless overridden.
struct Post<'a> {
    addr: SocketAddr,
    path: &'a str,
    host: Option<String>,
    authorization: Option<String>,
    extra: Vec<String>,
}

impl<'a> Post<'a> {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            path: "/mcp",
            host: None,
            authorization: Some(format!("Bearer {TOKEN}")),
            extra: Vec::new(),
        }
    }

    async fn send(&self, message: &[u8]) -> Response {
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\nConnection: close\r\n\
             Content-Length: {}\r\n",
            self.path,
            self.host.clone().unwrap_or_else(|| self.addr.to_string()),
            message.len()
        );
        if let Some(a) = &self.authorization {
            head.push_str(&format!("Authorization: {a}\r\n"));
        }
        for line in &self.extra {
            head.push_str(line);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        exchange(self.addr, &head, message).await
    }

    async fn rpc(&self, message: Value) -> Response {
        self.send(message.to_string().as_bytes()).await
    }
}

fn initialize() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    }})
}

fn tool_call(id: u32, name: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": name, "arguments": args}})
}

#[tokio::test]
async fn requests_without_the_token_never_reach_the_server() {
    let api = FakeApi::start().await;
    let running = start(server(&api, |_| {}), |_| {}).await;
    let attempts = [
        None,
        Some(String::new()),
        Some(TOKEN.to_owned()),
        Some(format!("Basic {TOKEN}")),
        Some(format!("Bearer {TOKEN}x")),
        Some(format!("Bearer {}", &TOKEN[..TOKEN.len() - 1])),
        Some(format!("Bearer {CANARY}")),
    ];
    for attempt in attempts {
        let mut post = Post::new(running.addr);
        post.authorization = attempt.clone();
        let r = post.rpc(initialize()).await;
        assert_eq!(r.status, 401, "{attempt:?}");
        assert_eq!(r.header("www-authenticate"), Some("Bearer"), "{attempt:?}");
        assert!(r.body.is_empty());
    }
    // The token in the address is not a credential.
    let mut post = Post::new(running.addr);
    let path = format!("/mcp?access_token={TOKEN}");
    post.path = &path;
    post.authorization = None;
    assert_eq!(post.rpc(initialize()).await.status, 401);
    // The scheme is case-insensitive.
    let mut post = Post::new(running.addr);
    post.authorization = Some(format!("bearer {TOKEN}"));
    assert_eq!(post.rpc(initialize()).await.status, 200);
    assert!(api.requests().is_empty());
    running.stop().await;
}

#[tokio::test]
async fn a_client_with_the_token_uses_the_tools_statelessly() {
    let api = FakeApi::start().await;
    let running = start(server(&api, |_| {}), |_| {}).await;
    let post = Post::new(running.addr);
    let init = post.rpc(initialize()).await;
    assert_eq!(init.status, 200, "{}", init.head);
    assert_eq!(init.header("content-type"), Some("application/json"));
    assert_eq!(init.header("mcp-session-id"), None, "stateless");
    assert_eq!(init.json()["result"]["serverInfo"]["name"], "rsh-mcp");

    let mut post = Post::new(running.addr);
    post.extra
        .push("MCP-Protocol-Version: 2025-11-25".to_owned());
    let listed = post
        .rpc(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .await;
    assert_eq!(listed.status, 200, "{}", listed.head);
    let tools = listed.json()["result"]["tools"].as_array().map(Vec::len);
    assert_eq!(tools, Some(4));

    let called = post
        .rpc(tool_call(
            3,
            "lookup_address",
            json!({"ip": "198.51.100.23"}),
        ))
        .await;
    assert_eq!(called.status, 200, "{}", called.head);
    let answer = called.json();
    assert_eq!(answer["result"]["isError"], false, "{answer}");
    assert_eq!(
        answer["result"]["structuredContent"]["tool"],
        "lookup_address"
    );
    let text = String::from_utf8_lossy(&called.body);
    assert!(!text.contains(TOKEN) && !text.contains(CANARY));
    // The API sees the server's own key, never the clients' token.
    let requests = api.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some(format!("Bearer {CANARY}").as_str())
    );
    api.assert_clean();
    running.stop().await;
}

#[tokio::test]
async fn host_origin_path_and_size_are_checked() {
    let api = FakeApi::start().await;
    let running = start(server(&api, |_| {}), |o| {
        o.allowed_origins = vec!["https://assistant.example".to_owned()];
        o.max_message_bytes = 4096;
    })
    .await;

    // A DNS-rebinding page sends the attacker's name as Host.
    let mut post = Post::new(running.addr);
    post.host = Some("attacker.example".to_owned());
    assert_eq!(post.rpc(initialize()).await.status, 403);

    let mut post = Post::new(running.addr);
    post.extra
        .push("Origin: https://attacker.example".to_owned());
    assert_eq!(post.rpc(initialize()).await.status, 403);

    let mut post = Post::new(running.addr);
    post.extra
        .push("Origin: https://assistant.example".to_owned());
    assert_eq!(post.rpc(initialize()).await.status, 200);

    let mut post = Post::new(running.addr);
    post.path = "/other";
    assert_eq!(post.rpc(initialize()).await.status, 404);

    let big = tool_call(4, "lookup_address", json!({"ip": "a".repeat(8192)}));
    let r = Post::new(running.addr).rpc(big).await;
    assert_eq!(r.status, 413, "{}", r.head);

    // Nothing but POST does anything without a session.
    let head = format!(
        "GET /mcp HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {TOKEN}\r\n\
         Accept: text/event-stream\r\nConnection: close\r\n\r\n",
        running.addr
    );
    assert_eq!(exchange(running.addr, &head, b"").await.status, 405);
    assert!(api.requests().is_empty());
    running.stop().await;
}

#[tokio::test]
async fn with_no_origin_configured_any_browser_origin_is_refused() {
    let api = FakeApi::start().await;
    let running = start(server(&api, |_| {}), |_| {}).await;
    let mut post = Post::new(running.addr);
    post.extra
        .push("Origin: https://console.example".to_owned());
    assert_eq!(post.rpc(initialize()).await.status, 403);
    assert_eq!(Post::new(running.addr).rpc(initialize()).await.status, 200);
    running.stop().await;
}

#[tokio::test]
async fn requests_beyond_the_in_flight_limit_get_503() {
    let api = FakeApi::with(Arc::new(|r: &crate::support::Recorded| Reply {
        delay: Duration::from_millis(1500),
        ..fixture_reply(r)
    }))
    .await;
    let running = start(server(&api, |_| {}), |o| o.max_in_flight = 1).await;
    let addr = running.addr;
    let slow = tokio::spawn(async move {
        Post::new(addr)
            .rpc(tool_call(5, "lookup_address", json!({"ip": "192.0.2.7"})))
            .await
    });
    // Wait until the first call is inside the API, so that it holds the only permit.
    let waited = tokio::time::timeout(WAIT, async {
        while api.requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok());
    let refused = Post::new(addr).rpc(initialize()).await;
    assert_eq!(refused.status, 503);
    assert_eq!(refused.header("retry-after"), Some("1"));
    let first = slow.await.expect("join");
    assert_eq!(first.status, 200);
    assert_eq!(Post::new(addr).rpc(initialize()).await.status, 200);
    running.stop().await;
}

/// The `rsh-mcp` binary with a clean environment plus `vars`.
fn binary(args: &[&str], vars: &[(&str, String)]) -> Child {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rsh-mcp"));
    c.args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in vars {
        c.env(k, v);
    }
    c.spawn().expect("rsh-mcp starts")
}

/// Sends `initialize` and one tool call over stdio; returns the answer to the call.
async fn stdio_call(child: &mut Child, name: &str, args: Value) -> Value {
    let mut input = child.stdin.take().expect("stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let messages = [
        initialize(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        tool_call(2, name, args),
    ];
    for m in messages {
        input
            .write_all(format!("{m}\n").as_bytes())
            .await
            .expect("write");
    }
    let answer = tokio::time::timeout(WAIT, async {
        loop {
            let line = lines.next_line().await.expect("read").expect("answer");
            let v: Value = serde_json::from_str(&line).expect("one JSON message per line");
            if v["id"] == 2 {
                return v;
            }
        }
    })
    .await
    .expect("answered");
    drop(input);
    answer
}

#[tokio::test]
async fn the_binary_serves_over_http() {
    let api = FakeApi::start().await;
    let mut child = binary(
        &["--transport", "http"],
        &[
            ("RSH_MCP_API_URL", api.url()),
            ("RSH_MCP_API_KEY", CANARY.to_owned()),
            ("RSH_MCP_HTTP_TOKEN", TOKEN.to_owned()),
            ("RSH_MCP_HTTP_LISTEN", "127.0.0.1:0".to_owned()),
        ],
    );
    let mut logs = BufReader::new(child.stderr.take().expect("stderr")).lines();
    let mut seen = String::new();
    let addr: SocketAddr = tokio::time::timeout(WAIT, async {
        loop {
            let line = logs.next_line().await.expect("read").unwrap_or_else(|| {
                panic!("rsh-mcp stopped: {seen}");
            });
            seen.push_str(&line);
            seen.push('\n');
            if let Some(rest) = line.split("listen=").nth(1) {
                return rest
                    .split_whitespace()
                    .next()
                    .and_then(|a| a.parse().ok())
                    .expect("a listen address");
            }
        }
    })
    .await
    .expect("announces its address");
    let r = Post::new(addr)
        .rpc(tool_call(
            1,
            "lookup_address",
            json!({"ip": "198.51.100.23"}),
        ))
        .await;
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(r.json()["result"]["isError"], false, "{}", r.json());
    assert!(!seen.contains(TOKEN) && !seen.contains(CANARY));
    api.assert_clean();
    child.kill().await.expect("stop");
}

/// One request a proxy saw: its head, and the first bytes sent through the tunnel.
type Tunnelled = (String, Vec<u8>);

/// A forward proxy that records each request head and the first bytes sent through the tunnel.
struct Proxy {
    url: String,
    seen: Arc<Mutex<Vec<Tunnelled>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Proxy {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let seen: Arc<Mutex<Vec<Tunnelled>>> = Arc::default();
        let log = seen.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let log = log.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
                        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                            break;
                        }
                        head.push(byte[0]);
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let mut tunnel = vec![0u8; 8192];
                    let n = tokio::time::timeout(WAIT, stream.read(&mut tunnel))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or(0);
                    tunnel.truncate(n);
                    log.lock()
                        .expect("lock")
                        .push((String::from_utf8_lossy(&head).into_owned(), tunnel));
                });
            }
        });
        Self { url, seen, task }
    }

    fn requests(&self) -> Vec<Tunnelled> {
        self.seen.lock().expect("lock").clone()
    }
}

#[tokio::test]
async fn the_environments_proxy_variables_are_ignored() {
    let proxy = Proxy::start().await;
    let mut child = binary(
        &[],
        &[
            ("RSH_MCP_API_URL", "https://api.invalid/".to_owned()),
            ("RSH_MCP_API_KEY", CANARY.to_owned()),
            ("HTTPS_PROXY", proxy.url.clone()),
            ("https_proxy", proxy.url.clone()),
            ("HTTP_PROXY", proxy.url.clone()),
            ("ALL_PROXY", proxy.url.clone()),
        ],
    );
    let answer = stdio_call(&mut child, "lookup_address", json!({"ip": "192.0.2.1"})).await;
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    assert_eq!(
        answer["result"]["structuredContent"]["error"]["code"],
        "api_unreachable"
    );
    assert!(proxy.requests().is_empty(), "{:?}", proxy.requests());
}

#[tokio::test]
async fn the_configured_proxy_gets_a_connect_and_never_the_key() {
    let proxy = Proxy::start().await;
    let dir = tempfile::tempdir().expect("directory");
    let credentials = dir.path().join("proxy-credentials");
    std::fs::write(&credentials, "relay:s3cret-pass\n").expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
    let mut child = binary(
        &[],
        &[
            ("RSH_MCP_API_URL", "https://api.invalid/".to_owned()),
            ("RSH_MCP_API_KEY", CANARY.to_owned()),
            ("RSH_MCP_PROXY", proxy.url.clone()),
            (
                "RSH_MCP_PROXY_CREDENTIALS_FILE",
                credentials.display().to_string(),
            ),
        ],
    );
    let answer = stdio_call(&mut child, "lookup_address", json!({"ip": "192.0.2.1"})).await;
    // The tunnel leads nowhere, so the call fails; what matters is what the proxy saw.
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    let text = answer.to_string();
    assert!(!text.contains("s3cret-pass") && !text.contains(CANARY));
    let seen = tokio::time::timeout(WAIT, async {
        loop {
            let seen = proxy.requests();
            if !seen.is_empty() {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the proxy was used");
    let (head, tunnel) = &seen[0];
    assert!(
        head.starts_with("CONNECT api.invalid:443 HTTP/1.1\r\n"),
        "{head}"
    );
    let basic = base64::engine::general_purpose::STANDARD.encode("relay:s3cret-pass");
    assert!(
        head.lines().any(|l| {
            l.split_once(": ").is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("proxy-authorization")
                    && value == format!("Basic {basic}")
            })
        }),
        "{head}"
    );
    assert!(!head.contains(CANARY), "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("\nauthorization:"),
        "{head}"
    );
    // Inside the tunnel: a TLS client hello for the API's name, so the key is never clear.
    assert_eq!(tunnel.first(), Some(&0x16), "not a TLS handshake");
    let hello = String::from_utf8_lossy(tunnel);
    assert!(hello.contains("api.invalid"), "no server name");
    assert!(!hello.contains(CANARY));
}

#[tokio::test]
async fn a_host_excluded_from_the_proxy_is_reached_directly() {
    let proxy = Proxy::start().await;
    let (mut settings, env) = settings_env("https://api.invalid/", |c| {
        c.api.proxy = Some(proxy.url.clone());
        c.api.no_proxy = vec![".invalid".to_owned()];
    });
    assert!(settings.proxy.is_some());
    settings.config.api.timeout_secs = 10;
    let srv = server_with(settings, env);
    let result = crate::support::call(&srv, "lookup_address", json!({"ip": "192.0.2.1"})).await;
    assert_eq!(result["isError"], true);
    assert!(proxy.requests().is_empty());
}

#[cfg(unix)]
#[test]
fn a_secret_file_of_another_user_is_refused() {
    use std::os::unix::fs::{PermissionsExt, chown};
    let dir = tempfile::tempdir().expect("directory");
    let path = dir.path().join("key");
    std::fs::write(&path, format!("{CANARY}\n")).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(rsh_mcp::ApiKey::from_file(&path).is_ok());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    assert!(matches!(
        rsh_mcp::ApiKey::from_file(&path),
        Err(rsh_mcp::KeyError::Permissions(0o640))
    ));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    // Only root can give the file to another user; the rule itself is unit-tested.
    if chown(&path, Some(65_534), None).is_err() {
        println!("SKIPPED: the owner check of a secret file needs root to create one");
        return;
    }
    match rsh_mcp::ApiKey::from_file(&path) {
        Err(rsh_mcp::KeyError::Owner { owner: 65_534, .. }) => {}
        other => panic!("{other:?}"),
    }
}
