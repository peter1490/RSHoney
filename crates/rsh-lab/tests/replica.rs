//! The lab replica behaves towards a client as a decoy node does: `before: body` interim
//! responses leave before the body is read, the others before the answer, a `before_body`
//! route answers on the head, and `HEAD` is answered without a body.
//!
//! The bundle is written by hand: `UNVERIFIED — not captured from a reference system`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{Env, SystemEnv};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::load_set;
use rsh_lab::replica::{self, Replica};
use rsh_lab::target::load_target;
use rsh_profile::{Bundle, DecoyConfig, LoadOptions, MemoryStateStore, Runtime, RuntimeDeps};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PROFILE: &str = r#"# UNVERIFIED — not captured from a reference system
format: rsh-profile/1
id: illustrative-replica
product: { vendor: Illustrative, name: Replica, version: "0", build: "0" }
source: { reference: none, captured: "2026-01-01", corpus: [] }
head_as_get: true
fidelity_gate:
  tool_parity: 0
  byte_parity: 0
  detector_hits: 0
  consistency_contradictions: 0
"#;

const ROUTES: &str = r#"# UNVERIFIED — not captured from a reference system
routes:
  - id: upload
    match: { exact: { method: POST, target: /upload } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, "2"]]
      body: { text: ok }
  - id: locked
    match: { exact: { method: POST, target: /locked } }
    before_body: { body: drain }
    response:
      status: HTTP/1.1 401 Unauthorized
      headers: [[Content-Length, "0"]]
  - id: page
    match: { exact: { method: GET, target: / } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, "${body.length}"]]
      body: { text: hello }
  - id: count
    match: { exact: { method: GET, target: /count } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, "${body.length}"]]
      body: { text: "n=${request_count(scope=decoy)}" }
      connection: close
"#;

const INTERIM: &str = r#"# UNVERIFIED — not captured from a reference system
interim:
  - route: upload
    before: body
    status: HTTP/1.1 100 Illustrative Continue
  - route: upload
    status: HTTP/1.1 103 Illustrative Hints
    headers: [[Link, "</x>; rel=preload"]]
"#;

fn bundle() -> Arc<Bundle> {
    let files: BTreeMap<String, Bytes> = [
        ("profile.yaml", PROFILE),
        ("routes/r.yaml", ROUTES),
        ("interim/i.yaml", INTERIM),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), Bytes::from_static(v.as_bytes())))
    .collect();
    let options = LoadOptions {
        require_manifest: false,
        ..LoadOptions::default()
    };
    Arc::new(Bundle::from_files(files, &options).unwrap_or_else(|e| panic!("{e}")))
}

fn runtime(bundle: Arc<Bundle>) -> Result<Runtime, String> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let store = Arc::new(MemoryStateStore::new(env.clone(), 100));
    let config = DecoyConfig {
        decoy_id: "lab".into(),
        facts: Default::default(),
        enabled_packs: Vec::new(),
        state_ttls: Default::default(),
    };
    Runtime::new(bundle, config, RuntimeDeps::new(env, store)).map_err(|e| e.to_string())
}

async fn start() -> Replica {
    let bundle = bundle();
    let policy = replica::policy_of(&bundle).unwrap();
    let runtime = runtime(bundle).unwrap();
    replica::start(Arc::new(runtime), policy, "lab", Arc::new(SystemEnv::new()))
        .await
        .unwrap()
}

/// Reads until `end` has arrived, or five seconds pass.
async fn read_until(s: &mut TcpStream, end: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while !out.windows(end.len()).any(|w| w == end) {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("nothing more after {:?}", String::from_utf8_lossy(&out)))
            .unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

async fn connect(addr: SocketAddr) -> TcpStream {
    TcpStream::connect(addr).await.unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[tokio::test]
async fn interim_responses_bracket_the_body() {
    let replica = start().await;
    let mut s = connect(replica.addr()).await;
    s.write_all(
        b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n",
    )
    .await
    .unwrap();
    // The profile's own 100, once, in place of the engine's: the body is not sent yet.
    let first = read_until(&mut s, b"\r\n\r\n").await;
    assert_eq!(text(&first), "HTTP/1.1 100 Illustrative Continue\r\n\r\n");
    s.write_all(b"data").await.unwrap();
    let rest = read_until(&mut s, b"\r\n\r\nok").await;
    assert_eq!(
        text(&rest),
        "HTTP/1.1 103 Illustrative Hints\r\nLink: </x>; rel=preload\r\n\r\n\
         HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );
}

#[tokio::test]
async fn a_before_body_route_answers_on_the_head() {
    let replica = start().await;
    let mut s = connect(replica.addr()).await;
    s.write_all(b"POST /locked HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n")
        .await
        .unwrap();
    let answer = read_until(&mut s, b"\r\n\r\n").await;
    assert_eq!(
        text(&answer),
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
    );
    // The body is drained, and the connection serves the next request.
    s.write_all(b"dataGET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let next = read_until(&mut s, b"hello").await;
    assert_eq!(
        text(&next),
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    );
    assert_eq!(replica.counts(), (2, 0));
}

#[tokio::test]
async fn head_is_answered_without_a_body() {
    let replica = start().await;
    let mut s = connect(replica.addr()).await;
    s.write_all(
        b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let both = read_until(&mut s, b"hello").await;
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    assert_eq!(text(&both), format!("{head}{head}hello"));
}

/// The answer to one request on a connection of its own.
async fn exchange(addr: SocketAddr, request: &[u8], end: &[u8]) -> String {
    let mut s = connect(addr).await;
    s.write_all(request).await.unwrap();
    text(&read_until(&mut s, end).await)
}

const FRESH_PROBES: &str = r#"set: fresh
version: 1
format: 2
defaults: { transport: tcp, service: http }
probes:
  - id: count-fresh
    fresh_server: true
    steps:
      - send: 'GET /count HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: count-again
    steps:
      - send: 'GET /count HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#;

/// A probe that needs a fresh server restarts the replica, not the server the target's
/// command would restart.
#[tokio::test]
async fn a_fresh_server_probe_restarts_the_replica_only() {
    let replica = start().await;
    let dir = tempfile::tempdir().unwrap();
    let set = dir.path().join("fresh");
    std::fs::create_dir_all(&set).unwrap();
    std::fs::write(set.join("probes.yaml"), FRESH_PROBES).unwrap();
    // The restart command fails: running it would fail the capture.
    let target = dir.path().join("target.yaml");
    std::fs::write(
        &target,
        format!(
            "ref: r\nvariant: A\nservices:\n  http: \"{}\"\nproduct:\n  deployment:\n    restart: [\"false\"]\n",
            replica.addr()
        ),
    )
    .unwrap();
    let set = load_set(&set).unwrap();
    let target = load_target(&target).unwrap();
    let bundle = bundle();
    let mut options = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "replica".into(),
        note: None,
    });
    options.reps = 2;
    options.fresh = Some(replica.fresh_server(move || runtime(bundle.clone())));
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let out = capture(&set, &target, &options, env, &dir.path().join("captures"))
        .await
        .unwrap();
    let captured = Captures::load(&[out]).unwrap();
    let answers: Vec<String> = captured
        .runs
        .iter()
        .map(|r| {
            let body = text(&r.rx);
            format!("{} {}", r.run.probe, body.rsplit("\r\n").next().unwrap())
        })
        .collect();
    assert_eq!(
        answers,
        [
            "count-fresh n=1",
            "count-again n=2",
            "count-fresh n=1",
            "count-again n=2"
        ]
    );
    // Outside a capture the replica keeps counting.
    let next = exchange(
        replica.addr(),
        b"GET /count HTTP/1.1\r\nHost: a\r\n\r\n",
        b"n=3",
    )
    .await;
    assert!(next.ends_with("n=3"), "{next}");
}
