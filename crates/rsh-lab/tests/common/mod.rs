//! Small local HTTP servers with controlled variability for the end-to-end tests.
//!
//! Every response carries: a `Date` header from a shiftable clock, a random 32-hex `SID`
//! cookie, the persona host name in `X-Served-By`, a per-server request counter in
//! `X-Request-Id`, and a 404 page that reflects the requested path and `Host` header. The
//! server closes the connection after one response (FIN, or RST when asked).
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rsh_base::{Env, SystemEnv};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The system clock plus a shared offset (to simulate captures hours apart).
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
