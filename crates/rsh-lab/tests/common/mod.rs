//! Small local HTTP servers with controlled variability for the end-to-end tests.
//!
//! Every response carries: a `Date` header from a shiftable clock, a random 32-hex `SID`
//! cookie, the persona host name in `X-Served-By`, a per-server request counter in
//! `X-Request-Id`, and a 404 page that reflects the requested path and `Host` header. The
//! server closes the connection after one response (FIN, or RST when asked).
#![allow(dead_code)]

pub mod gate;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rsh_base::{Env, SystemEnv};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The system clock plus a shared offset (to simulate captures hours apart).
/// Whether the tests may measure response times. Off unless `RSH_LAB_TIMING` is set: nothing
/// that times a server runs in a default test run.
pub fn timing_enabled() -> bool {
    std::env::var_os("RSH_LAB_TIMING").is_some()
}

pub struct ShiftEnv {
    inner: SystemEnv,
    pub offset_ms: AtomicI64,
}

impl ShiftEnv {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: SystemEnv::new(),
            offset_ms: AtomicI64::new(0),
        })
    }
}

impl Env for ShiftEnv {
    fn now(&self) -> SystemTime {
        let off = self.offset_ms.load(Ordering::SeqCst);
        let base = self.inner.now();
        if off >= 0 {
            base + Duration::from_millis(off.unsigned_abs())
        } else {
            base - Duration::from_millis(off.unsigned_abs())
        }
    }
    fn monotonic(&self) -> Duration {
        self.inner.monotonic()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.inner.fill_random(buf);
    }
}

/// Deliberate deviations from the reference behaviour.
#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    pub lower_served_by: bool,
    pub upper_cookie: bool,
    pub rst: bool,
    pub extra_delay_ms: u64,
}

/// A test server.
pub struct Server {
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn http_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dt = time::OffsetDateTime::from_unix_timestamp(i64::try_from(secs).unwrap_or(0))
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let fmt = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    dt.format(&fmt).unwrap_or_default()
}

fn hex(bytes: &[u8], upper: bool) -> String {
    let s = hex::encode(bytes);
    if upper { s.to_ascii_uppercase() } else { s }
}

/// Starts a server on an ephemeral loopback port.
pub async fn start(
    hostname: &str,
    counter_start: u64,
    env: Arc<ShiftEnv>,
    faults: Faults,
) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hostname = hostname.to_owned();
    let counter = Arc::new(AtomicU64::new(counter_start));
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let hostname = hostname.clone();
            let counter = counter.clone();
            let env = env.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 2048];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 16 * 1024 {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                // Processing time: uniform 2–6 ms (+ fault delay).
                let mut r = [0u8; 2];
                env.fill_random(&mut r);
                let delay = 2_000 + u64::from(u16::from_le_bytes(r)) % 4_000;
                tokio::time::sleep(
                    Duration::from_micros(delay) + Duration::from_millis(faults.extra_delay_ms),
                )
                .await;
                let text = String::from_utf8_lossy(&req);
                let path = text.split(' ').nth(1).unwrap_or("/").to_owned();
                let host = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Host: "))
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                let date = http_date(env.now());
                let resp = if path == "/" {
                    let mut sid = [0u8; 16];
                    env.fill_random(&mut sid);
                    let body = "<html><body>It works</body></html>\n";
                    let served = if faults.lower_served_by {
                        "x-served-by"
                    } else {
                        "X-Served-By"
                    };
                    format!(
                        "HTTP/1.1 200 OK\r\nDate: {date}\r\nServer: lab-demo/2.4\r\nSet-Cookie: SID={}; Path=/; HttpOnly\r\n{served}: {hostname}\r\nX-Request-Id: {n}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        hex(&sid, faults.upper_cookie),
                        body.len()
                    )
                } else {
                    let body = format!(
                        "<html><body><h1>Not Found</h1><p>{path} was not found on {host}.</p></body></html>\n"
                    );
                    format!(
                        "HTTP/1.1 404 Not Found\r\nDate: {date}\r\nServer: lab-demo/2.4\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                if faults.rst {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let _ = sock.set_zero_linger();
                    drop(sock);
                } else {
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    Server { addr, task }
}

/// Writes the e2e probe set; returns its directory.
pub fn write_corpus(root: &Path) -> PathBuf {
    let dir = root.join("corpus").join("e2e-http");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("probes.yaml"),
        r#"set: e2e-http
version: 1
description: End-to-end test probes.
defaults: { transport: tcp, service: http }
probes:
  - id: get-root
    tags: [baseline, "class:static"]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: get-missing
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /{{rand.alnum:10#p}} HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#,
    )
    .unwrap();
    dir
}

/// Writes `refs/<name>/target.yaml` for a server; returns the directory.
pub fn write_target(
    root: &Path,
    name: &str,
    variant: &str,
    addr: SocketAddr,
    hostname: &str,
) -> PathBuf {
    let dir = root.join("refs").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("target.yaml"),
        format!(
            "ref: {name}\nvariant: {variant}\nhost: www.example.test\nservices:\n  http: \"{addr}\"\nfacts:\n  hostname: {hostname}\n"
        ),
    )
    .unwrap();
    dir
}

fn response(status: &str, date: &str, extra: &str, body: &str, close: bool) -> String {
    format!(
        "HTTP/1.1 {status}\r\nDate: {date}\r\nServer: lab-demo/2.4\r\n{extra}Content-Type: text/html\r\nContent-Length: {}\r\n{}\r\n{body}",
        body.len(),
        if close { "Connection: close\r\n" } else { "" }
    )
}

/// Reads one request (head plus `Content-Length` body); `None` at EOF.
async fn read_request(
    sock: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> Option<(String, String, String)> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len() < end + 4 + len {
                match sock.read(&mut tmp).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).into_owned();
            buf.drain(..end + 4 + len);
            let mut it = head.split(' ');
            let method = it.next().unwrap_or("").to_owned();
            let path = it.next().unwrap_or("/").to_owned();
            return Some((method, path, body));
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match sock.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

/// Deliberate changes of the family server, for drift.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FamilyMode {
    #[default]
    Normal,
    /// Documents say `Doc` instead of `Document` (consistently).
    ContentChange,
    /// The constant `ETag` becomes random per response.
    RandomEtag,
    /// `Server` moves after `Content-Type` (header order).
    HeaderOrder,
    /// The query is ignored: `/docs/x?a=1` is the document `x`, and a 404 reflects the path
    /// without its query.
    QueryIgnored,
    /// Every answer 30 ms later (same bytes).
    Slow,
}

/// A server with path families: `/docs/<name>` documents, everything else a 404 that reflects
/// the path, and optionally one path treated specially (403) inside the `/docs/` family.
/// One response per connection, then FIN.
pub async fn start_family(env: Arc<ShiftEnv>, special: Option<String>) -> Server {
    start_family_mode(env, special, FamilyMode::Normal).await
}

/// [`start_family`] with a drift mode.
pub async fn start_family_mode(
    env: Arc<ShiftEnv>,
    special: Option<String>,
    mode: FamilyMode,
) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            let special = special.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Some((_, mut path, _)) = read_request(&mut sock, &mut buf).await else {
                    return;
                };
                if mode == FamilyMode::QueryIgnored
                    && let Some(q) = path.find('?')
                {
                    path.truncate(q);
                }
                let slower = if mode == FamilyMode::Slow { 30_000 } else { 0 };
                tokio::time::sleep(Duration::from_micros(1_500 + slower)).await;
                let date = http_date(env.now());
                let etag = if mode == FamilyMode::RandomEtag {
                    let mut r = [0u8; 8];
                    env.fill_random(&mut r);
                    hex(&r, false)
                } else {
                    "5f3a9c0d1e2b4a67".to_owned()
                };
                let (status, body) = if special.as_deref() == Some(path.as_str()) {
                    ("403 Forbidden", "<h1>Forbidden</h1>\n".to_owned())
                } else if let Some(name) = path.strip_prefix("/docs/") {
                    let word = if mode == FamilyMode::ContentChange {
                        "Doc"
                    } else {
                        "Document"
                    };
                    ("200 OK", format!("<h1>{word} {name}</h1>\n"))
                } else {
                    (
                        "404 Not Found",
                        format!("<p>The requested URL {path} was not found on this server.</p>\n"),
                    )
                };
                let resp = if mode == FamilyMode::HeaderOrder {
                    format!(
                        "HTTP/1.1 {status}\r\nDate: {date}\r\nETag: \"{etag}\"\r\nContent-Type: text/html\r\nServer: lab-demo/2.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    response(status, &date, &format!("ETag: \"{etag}\"\r\n"), &body, true)
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

/// A keep-alive server with a login: `POST /login` issues a random session id in a cookie;
/// `GET /account` on the same connection answers 200 with that id, otherwise 401.
pub async fn start_login(env: Arc<ShiftEnv>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut session: Option<String> = None;
                while let Some((method, path, body)) = read_request(&mut sock, &mut buf).await {
                    tokio::time::sleep(Duration::from_micros(1_000)).await;
                    let date = http_date(env.now());
                    let resp = match (method.as_str(), path.as_str()) {
                        ("POST", "/login") if body == "user=alice&pass=secret" => {
                            let mut sid = [0u8; 16];
                            env.fill_random(&mut sid);
                            let sid = hex(&sid, false);
                            let r = response(
                                "200 OK",
                                &date,
                                &format!("Set-Cookie: sid={sid}; Path=/\r\n"),
                                "Logged in\n",
                                false,
                            );
                            session = Some(sid);
                            r
                        }
                        ("POST", "/login") => {
                            response("403 Forbidden", &date, "", "Bad credentials\n", false)
                        }
                        ("GET", "/account") => match &session {
                            Some(sid) => response(
                                "200 OK",
                                &date,
                                "",
                                &format!("Welcome alice, session {sid}\n"),
                                false,
                            ),
                            None => {
                                response("401 Unauthorized", &date, "", "Login required\n", false)
                            }
                        },
                        _ => response("404 Not Found", &date, "", "Not found\n", false),
                    };
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

/// Writes a probe set; returns its directory.
pub fn write_set(root: &Path, set: &str, body: &str) -> PathBuf {
    let dir = root.join("corpus").join(set);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("probes.yaml"),
        format!(
            "set: {set}\nversion: 1\ndefaults: {{ transport: tcp, service: http }}\nprobes:\n{body}"
        ),
    )
    .unwrap();
    dir
}

/// A server that names its configured canonical host in every response, whatever the request
/// says (`Link: <http://{canonical}/>`), and sets a persistence cookie carrying its node name in
/// base64 (as some load balancers do). One response per connection, then FIN.
pub async fn start_canonical(env: Arc<ShiftEnv>, canonical: &str, node: &str) -> Server {
    use base64::Engine as _;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let canonical = canonical.to_owned();
    let cookie = base64::engine::general_purpose::STANDARD.encode(node);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            let canonical = canonical.clone();
            let cookie = cookie.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if read_request(&mut sock, &mut buf).await.is_none() {
                    return;
                }
                let date = http_date(env.now());
                let extra = format!(
                    "Link: <http://{canonical}/>; rel=\"canonical\"\r\nSet-Cookie: node={cookie}; Path=/\r\n"
                );
                let resp = response("200 OK", &date, &extra, "ok\n", true);
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

/// A server that refuses `POST` on the head (`405`, `Connection: close`) without reading the
/// body, and answers `GET` after a complete request. With `drain`, it reads and discards the
/// declared body before closing; without, it closes at once.
pub async fn start_early(env: Arc<ShiftEnv>, drain: bool) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                let end = loop {
                    if let Some(e) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break e + 4;
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                tokio::time::sleep(Duration::from_millis(2)).await;
                let date = http_date(env.now());
                let resp = if head.starts_with("POST ") {
                    response("405 Not Allowed", &date, "", "<h1>405</h1>\n", true)
                } else {
                    response("200 OK", &date, "", "<h1>hello</h1>\n", true)
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                if drain {
                    let mut got = buf.len() - end;
                    while got < len {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got += n,
                        }
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

/// How long [`start_body_timeout`] waits for a body.
pub const BODY_TIMEOUT: Duration = Duration::from_millis(1200);

/// A server that answers a complete request with 200 and, when the declared body has not
/// arrived after [`BODY_TIMEOUT`], with 408. One response per connection, then FIN.
pub async fn start_body_timeout(env: Arc<ShiftEnv>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                let end = loop {
                    if let Some(e) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break e + 4;
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let len: usize = String::from_utf8_lossy(&buf[..end])
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                let deadline = tokio::time::Instant::now() + BODY_TIMEOUT;
                let mut status = "200 OK";
                while buf.len() - end < len {
                    match tokio::time::timeout_at(deadline, sock.read(&mut tmp)).await {
                        Ok(Ok(0) | Err(_)) => return,
                        Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => {
                            status = "408 Request Timeout";
                            break;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
                let body = format!("<h1>{status}</h1>\n");
                let resp = response(status, &http_date(env.now()), "", &body, true);
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

/// A server that gives the same answer to every request, after 30 ms when the request has an
/// `X-Slow` header and 2 ms otherwise. One response per connection, then FIN.
pub async fn start_timed(env: Arc<ShiftEnv>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16 * 1024 {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let slow = buf.windows(8).any(|w| w == b"X-Slow: ");
                tokio::time::sleep(Duration::from_millis(if slow { 30 } else { 2 })).await;
                let date = http_date(env.now());
                let resp = response("200 OK", &date, "", "<h1>same</h1>\n", true);
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

/// Header timeout of [`start_headed`].
pub const HEADER_TIMEOUT: Duration = Duration::from_millis(500);

/// A server strict about request heads: it skips up to two empty lines before a request line
/// and refuses more (400); a connection whose request line has not ended within
/// [`HEADER_TIMEOUT`] is closed without a byte, one whose head has not ended gets 408.
pub async fn start_headed(env: Arc<ShiftEnv>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let env = env.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                let deadline = tokio::time::Instant::now() + HEADER_TIMEOUT;
                let status = loop {
                    let lines = buf.chunks(2).take_while(|c| *c == b"\r\n").count();
                    if lines > 2 {
                        break Some("400 Bad Request");
                    }
                    let request = &buf[lines * 2..];
                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                        break Some("200 OK");
                    }
                    match tokio::time::timeout_at(deadline, sock.read(&mut tmp)).await {
                        Ok(Ok(0) | Err(_)) => return,
                        Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => {
                            break request.contains(&b'\n').then_some("408 Request Timeout");
                        }
                    }
                };
                if let Some(status) = status {
                    let body = format!("<h1>{status}</h1>\n");
                    let resp = response(status, &http_date(env.now()), "", &body, true);
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                let _ = sock.shutdown().await;
                // Take what is still coming, so that the close stays a FIN.
                let quiet = Duration::from_millis(100);
                while let Ok(Ok(1..)) = tokio::time::timeout(quiet, sock.read(&mut tmp)).await {}
            });
        }
    });
    Server { addr, task }
}
