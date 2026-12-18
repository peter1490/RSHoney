//! Helpers of the `svc-redis` end-to-end tests: a farm serving one Redis surface, a small RESP
//! client over any stream, and the system or container `redis-cli` when one is available.

#![allow(dead_code)]

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_proto_redis::resp::{Limits, Value, parse_value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::common::*;

/// Surface port of the Redis decoy.
pub const REDIS_PORT: u16 = 6379;
/// The honey account of `illustrative-persona-db-01.yaml` that Redis accepts.
pub const HONEY: (&str, &str) = ("default", "Kv-Honey-2026");
/// The account that only TDS accepts.
pub const TDS_ONLY: (&str, &str) = ("sa", "Tds-Honey-2026!");
/// Service descriptor over the fact-bearing alpha copy, with the illustrative seed.
pub const ALPHA_SERVICE: &str = "illustrative-redis-service.yaml";
/// Service descriptor over the beta persona, without a seed.
pub const BETA_SERVICE: &str = "illustrative-redis-beta-service.yaml";

/// The svc-redis fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-redis")
}

/// The Redis surface.
pub fn redis_surface() -> Surface {
    Surface {
        port: REDIS_PORT,
        transport: Transport::Tcp,
        protocol: "redis".into(),
        tls: None,
    }
}

/// The in-memory endpoint of the Redis surface.
pub fn redis_ep() -> Endpoint {
    Endpoint::tcp(decoy_addr(DECOY_IP, REDIS_PORT))
}

/// Registers the db persona, the engine documents (in place in rsh-proto-redis) and, when
/// `service` is given, the service descriptor of the gateway profile.
pub fn configure_redis(c: &mut NodeConfig, service: Option<&str>) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-db-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    if let Some(s) = service {
        put("redis", "illustrative-gateway", fx.join(s));
    }
    let engine = crate_dir().join("../rsh-proto-redis/tests/fixtures");
    put(
        "redis-persona",
        "illustrative-redis-persona",
        fx.join("illustrative-redis-persona.yaml"),
    );
    put(
        "redis-persona",
        "illustrative-beta",
        engine.join("illustrative-beta.yaml"),
    );
    put(
        "redis-seed",
        "illustrative-seed",
        engine.join("illustrative-seed.yaml"),
    );
}

/// A farm serving one decoy with the Redis surface, with `service` as its descriptor.
pub async fn redis_farm(service: &'static str) -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_redis(c, Some(service))
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![redis_surface()])]
        })),
        ..FarmOpts::default()
    })
    .await
}

/// Limits for reading replies.
pub fn reply_limits() -> Limits {
    Limits {
        max_bulk_len: 8 << 20,
        max_multibulk_len: 1 << 16,
        max_inline_len: 1 << 16,
        max_depth: 32,
    }
}

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// A RESP client over any stream.
pub struct Resp<S> {
    pub io: S,
    buf: Vec<u8>,
}

/// One request as a RESP array of bulk strings.
pub fn encode(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

impl<S: AsyncRead + AsyncWrite + Unpin> Resp<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            buf: Vec::new(),
        }
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        tokio::time::timeout(IO_TIMEOUT, async {
            self.io.write_all(bytes).await?;
            self.io.flush().await
        })
        .await
        .unwrap_or_else(|_| panic!("write timed out"))
        .unwrap_or_else(|e| panic!("write: {e}"));
    }

    /// The next reply, with its exact bytes.
    pub async fn reply_raw(&mut self) -> (Value, Vec<u8>) {
        loop {
            match parse_value(&self.buf, &reply_limits()) {
                Ok(Some((v, n))) => {
                    let raw: Vec<u8> = self.buf.drain(..n).collect();
                    return (v, raw);
                }
                Ok(None) => {}
                Err(e) => panic!("reply does not parse: {e}: {:?}", self.buf),
            }
            let mut chunk = [0u8; 8192];
            let n = tokio::time::timeout(IO_TIMEOUT, self.io.read(&mut chunk))
                .await
                .unwrap_or_else(|_| panic!("read timed out; buffered {:?}", self.buf))
                .unwrap_or_else(|e| panic!("read: {e}"));
            if n == 0 {
                panic!("connection closed; buffered {:?}", self.buf);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    pub async fn reply(&mut self) -> Value {
        self.reply_raw().await.0
    }

    pub async fn cmd(&mut self, args: &[&str]) -> Value {
        let raw: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
        self.send_raw(&encode(&raw)).await;
        self.reply().await
    }

    pub async fn cmd_bytes(&mut self, args: &[&[u8]]) -> Value {
        self.send_raw(&encode(args)).await;
        self.reply().await
    }

    /// Whether the server closes within `wait` (any bytes read are dropped).
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        tokio::time::timeout(wait, async {
            let mut chunk = [0u8; 4096];
            loop {
                match self.io.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok()
    }
}

/// Text of a simple, bulk, verbatim or error reply.
pub fn text(v: &Value) -> String {
    match v {
        Value::Simple(b) | Value::Error(b) | Value::Bulk(b) | Value::BulkError(b) => {
            String::from_utf8_lossy(b).into_owned()
        }
        Value::Verbatim { text, .. } => String::from_utf8_lossy(text).into_owned(),
        Value::Integer(i) => i.to_string(),
        other => format!("{other:?}"),
    }
}

pub fn is_error(v: &Value) -> bool {
    matches!(v, Value::Error(_) | Value::BulkError(_))
}

/// Events of `dataset` whose `rshoney.db.command` is `command` (case-insensitive).
pub fn db_commands<'a>(v: &'a [serde_json::Value], command: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.db")
        .into_iter()
        .filter(|e| {
            e.pointer("/rshoney/db/command")
                .and_then(|c| c.as_str())
                .is_some_and(|c| c.eq_ignore_ascii_case(command))
        })
        .collect()
}

/// Anomaly events with `code`.
pub fn anomalies<'a>(v: &'a [serde_json::Value], code: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.anomaly")
        .into_iter()
        .filter(|e| e.pointer("/rshoney/anomaly/code").and_then(|c| c.as_str()) == Some(code))
        .collect()
}

pub fn str_at<'a>(e: &'a serde_json::Value, ptr: &str) -> Option<&'a str> {
    e.pointer(ptr).and_then(|v| v.as_str())
}

// ---------------------------------------------------------------------------------------------
// Real clients
// ---------------------------------------------------------------------------------------------

/// Image of the container fallback (`RSH_FARM_REDIS_IMAGE`), never pulled by a test.
pub fn redis_image() -> String {
    std::env::var("RSH_FARM_REDIS_IMAGE").unwrap_or_else(|_| "redis:8-alpine".into())
}

/// How to run `redis-cli`.
pub enum Cli {
    /// On the PATH.
    Local(PathBuf),
    /// In a local container image (host reached as `host.docker.internal`).
    Docker(String),
}

/// A `redis-cli`, if one is installed or in a local image.
pub async fn find_cli() -> Option<Cli> {
    if let Some(p) = find_tool("redis-cli") {
        return Some(Cli::Local(p));
    }
    let image = redis_image();
    let ok = tokio::process::Command::new("docker")
        .args(["image", "inspect", &image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    ok.then_some(Cli::Docker(image))
}

/// Removes a container even if the test fails.
pub struct Container(pub String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Runs `redis-cli <args>` against `port` with `stdin`; returns (success, output).
pub async fn run_cli(cli: &Cli, port: u16, args: &[&str], stdin: &[u8]) -> (bool, String) {
    let port_s = port.to_string();
    let mut _guard = None;
    let mut cmd = match cli {
        Cli::Local(p) => {
            let mut c = tokio::process::Command::new(p);
            c.args(["-h", "127.0.0.1", "-p", &port_s]);
            c
        }
        Cli::Docker(image) => {
            let name = format!("rsh-farm-dbb-redis-cli-{}", std::process::id());
            _guard = Some(Container(name.clone()));
            let mut c = tokio::process::Command::new("docker");
            c.args([
                "run",
                "-i",
                "--rm",
                "--name",
                &name,
                "--memory",
                "128m",
                "--add-host",
                "host.docker.internal:host-gateway",
                image,
                "redis-cli",
                "-h",
                "host.docker.internal",
                "-p",
                &port_s,
            ]);
            c
        }
    };
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("redis-cli: {e}"));
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(stdin).await;
        drop(si);
    }
    let out = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("redis-cli timed out"))
        .unwrap_or_else(|e| panic!("redis-cli: {e}"));
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}
