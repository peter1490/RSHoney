//! What the node says of a pull that fails: a control plane that cannot be reached is counted
//! as unreachable, a document or a token that is refused as refused, for the desired state and
//! for the kill list alike; and what the metrics say about the kill switches it holds.

use crate::common;
use crate::core_node_token::server_tls;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use parking_lot::Mutex;
use rsh_base::{Env, SystemEnv};
use rsh_core::Timestamp;
use rsh_core::fleet::kill::{KillEntry, KillList, KillScope};
use rsh_core::fleet::signing::generate_signing_key;
use rsh_farm::config::{KillListSection, NodeConfig};
use rsh_farm::kill_list::KillStatus;
use rsh_farm::node::{Node, NodeHandle, NodeOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "rsh-node-token-9d2c4b7a11";

/// What the control plane does with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Serve,
    /// Serves one kill list, then answers 503.
    ServeListOnce,
    Status(u16),
    /// Announces the whole document and closes the connection part of the way.
    Cut,
    /// Reads the request and says nothing.
    Silent,
    /// 200 with something that is no signed document.
    Garbage,
    /// 200 with documents signed by a key the node does not trust.
    Forged,
}

struct Served {
    mode: Mode,
    desired: Vec<u8>,
    list: Vec<u8>,
    forged: Vec<u8>,
}

struct ControlPlane {
    port: u16,
    ca_pem: String,
    served: Arc<Mutex<Served>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ControlPlane {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ControlPlane {
    async fn start() -> Self {
        let (acceptor, ca_pem) = server_tls();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let port = listener.local_addr().map(|a| a.port()).unwrap_or_default();
        let served = Arc::new(Mutex::new(Served {
            mode: Mode::Serve,
            desired: Vec::new(),
            list: Vec::new(),
            forged: Vec::new(),
        }));
        let state = served.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 16 * 1024 {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(buf.get(..n).unwrap_or_default()),
                        }
                    }
                    let list = String::from_utf8_lossy(&req).starts_with("GET /kill-switches ");
                    let (status, mode, body) = {
                        let mut served = state.lock();
                        let mode = served.mode;
                        let document = if list {
                            served.list.clone()
                        } else {
                            served.desired.clone()
                        };
                        match mode {
                            Mode::Status(n) => (n, mode, Vec::new()),
                            Mode::Garbage => (200, mode, b"{\"no\":1}".to_vec()),
                            Mode::Forged => (200, mode, served.forged.clone()),
                            Mode::ServeListOnce => {
                                if list {
                                    served.mode = Mode::Status(503);
                                }
                                (200, mode, document)
                            }
                            _ => (200, mode, document),
                        }
                    };
                    if mode == Mode::Silent {
                        let _ = s.read(&mut buf).await;
                        return;
                    }
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let sent = if mode == Mode::Cut {
                        body.get(..body.len() / 2).unwrap_or_default()
                    } else {
                        &body
                    };
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(sent).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        Self {
            port,
            ca_pem,
            served,
            task,
        }
    }

    fn mode(&self, mode: Mode) {
        self.served.lock().mode = mode;
    }

    /// Stops listening: connections to the port are refused from here on.
    async fn stop(&self) {
        self.task.abort();
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", self.port)).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the listener is still there");
    }
}

fn kill_list(fleet: &Fleet, generation: u64, ids: &[&str]) -> Vec<u8> {
    let list = KillList {
        generation,
        issued_at: Timestamp::now(&SystemEnv::new()),
        engaged: ids
            .iter()
            .map(|id| KillEntry {
                id: (*id).to_owned(),
                scope: KillScope::Decoy,
                target: Some(format!("no-such-{id}")),
            })
            .collect(),
    };
    let doc = list
        .sign(&fleet.key, &fleet.key_id)
        .unwrap_or_else(|e| panic!("sign: {e}"));
    serde_json::to_vec(&doc).unwrap_or_else(|e| panic!("{e}"))
}

fn env() -> Arc<dyn Env> {
    Arc::new(SystemEnv::new())
}

struct Under {
    cp: ControlPlane,
    fleet: Fleet,
    config: NodeConfig,
    _dir: tempfile::TempDir,
}

/// A control plane holding a desired state and a kill list, and the configuration of a node
/// that pulls both from it.
async fn under() -> Under {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let cp = ControlPlane::start().await;
    {
        let mut served = cp.served.lock();
        served.desired = fleet.signed(&fleet.state(1, vec![fleet.decoy()]));
        served.list = kill_list(&fleet, 1, &["first"]);
        let other = generate_signing_key(&SystemEnv::new());
        served.forged = serde_json::to_vec(
            &fleet
                .state(2, vec![fleet.decoy()])
                .sign(&other, &fleet.key_id)
                .unwrap_or_else(|e| panic!("sign: {e}")),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    }
    let ca_file = dir.path().join("control-plane-ca.pem");
    std::fs::write(&ca_file, &cp.ca_pem).unwrap_or_else(|e| panic!("{e}"));
    let token_file = dir.path().join("node-token");
    std::fs::write(&token_file, format!("{TOKEN}\n")).unwrap_or_else(|e| panic!("{e}"));
    let mut config = base_config(dir.path(), &fleet);
    config.desired_state.file = None;
    config.desired_state.url = Some(format!("https://127.0.0.1:{}/desired", cp.port));
    config.desired_state.ca_file = Some(ca_file);
    config.desired_state.token_file = Some(token_file);
    config.desired_state.timeout_ms = 2_000;
    // The test polls; the node's own loops stay out of the way.
    config.desired_state.poll_interval_ms = 3_600_000;
    config.safety.kill_list = Some(KillListSection {
        poll_interval_ms: Some(30_000),
        timeout_ms: Some(2_000),
        ..KillListSection::default()
    });
    Under {
        cp,
        fleet,
        config,
        _dir: dir,
    }
}

async fn start(config: &NodeConfig) -> NodeHandle {
    let mut options = NodeOptions::new(env());
    options.publisher = Some(Arc::new(TestPublisher::default()));
    Node::start(config.clone(), options)
        .await
        .unwrap_or_else(|e| panic!("node start: {e}"))
}

/// The value of the metric `rsh_farm_<name>`.
fn metric(node: &NodeHandle, name: &str) -> f64 {
    let text = node.metrics_text();
    let prefix = format!("rsh_farm_{name} ");
    text.lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no metric {name} in:\n{text}"))
        .parse()
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Desired state refused and unreachable, kill list refused and unreachable.
fn counts(node: &NodeHandle) -> [f64; 4] {
    [
        metric(node, "desired_state_refused"),
        metric(node, "desired_state_unreachable"),
        metric(node, "kill_list_refused"),
        metric(node, "kill_list_unreachable"),
    ]
}

/// Polls both once; returns what was counted and how the node then reports its list.
async fn poll_both(node: &NodeHandle) -> ([f64; 4], KillStatus) {
    let before = counts(node);
    let _ = node.poll_now().await;
    node.poll_kills_now().await;
    let after = counts(node);
    let mut delta = [0.0; 4];
    for ((d, a), b) in delta.iter_mut().zip(after).zip(before) {
        *d = a - b;
    }
    let status = node.kill_report().map(|r| r.status).unwrap_or_default();
    (delta, status)
}

const REFUSED: [f64; 4] = [1.0, 0.0, 1.0, 0.0];
const UNREACHABLE: [f64; 4] = [0.0, 1.0, 0.0, 1.0];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_control_plane_is_not_counted_as_a_refused_document() {
    let under = under().await;
    let node = start(&under.config).await;
    assert_eq!(node.generation(), Some(1));
    assert_eq!(counts(&node), [0.0; 4]);
    let pulled = [
        metric(&node, "desired_state_last_pull_timestamp_seconds"),
        metric(&node, "kill_list_last_pull_timestamp_seconds"),
    ];
    assert!(pulled.iter().all(|t| *t > 1_700_000_000.0), "{pulled:?}");

    for mode in [
        Mode::Status(503),
        Mode::Status(500),
        Mode::Status(404),
        Mode::Cut,
        Mode::Silent,
    ] {
        under.cp.mode(mode);
        let (delta, status) = poll_both(&node).await;
        assert_eq!(delta, UNREACHABLE, "{mode:?}");
        assert_eq!(status, KillStatus::Unreachable, "{mode:?}");
    }
    for mode in [
        Mode::Status(401),
        Mode::Status(403),
        Mode::Garbage,
        Mode::Forged,
    ] {
        under.cp.mode(mode);
        let (delta, status) = poll_both(&node).await;
        assert_eq!(delta, REFUSED, "{mode:?}");
        assert_eq!(status, KillStatus::Refused, "{mode:?}");
    }
    // Nothing delivered or nothing accepted: the time of the last pull does not move.
    assert_eq!(
        [
            metric(&node, "desired_state_last_pull_timestamp_seconds"),
            metric(&node, "kill_list_last_pull_timestamp_seconds"),
        ],
        pulled
    );

    under.cp.stop().await;
    let (delta, status) = poll_both(&node).await;
    assert_eq!(delta, UNREACHABLE, "connection refused");
    assert_eq!(status, KillStatus::Unreachable);
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_metrics_name_each_gauge_once_and_count_the_switches() {
    let under = under().await;
    let node = start(&under.config).await;
    for line in node.metrics_text().lines() {
        let name = line
            .strip_prefix("# HELP ")
            .or_else(|| line.strip_prefix("# TYPE "))
            .unwrap_or(line)
            .split([' ', '{'])
            .next()
            .unwrap_or_default();
        assert!(name.starts_with("rsh_farm_"), "{line}");
        assert_eq!(name.matches("rsh_farm_").count(), 1, "{line}");
    }
    let held = |node: &NodeHandle| {
        (
            metric(node, "kill_switches_engaged"),
            metric(node, "kill_switches_unacknowledged"),
            metric(node, "kill_list_stops_everything"),
        )
    };
    // The list was applied, and the next fetch told the control plane so.
    assert_eq!(held(&node), (1.0, 0.0, 0.0));
    assert!(metric(&node, "kill_list_age_seconds") < 60.0);

    // A second switch arrives, and the fetch that would report it fails.
    under.cp.served.lock().list = kill_list(&under.fleet, 2, &["first", "second"]);
    under.cp.mode(Mode::ServeListOnce);
    node.poll_kills_now().await;
    assert_eq!(held(&node), (2.0, 1.0, 0.0));
    under.cp.mode(Mode::Serve);
    node.poll_kills_now().await;
    assert_eq!(held(&node), (2.0, 0.0, 0.0));

    // An older list adds its switch; no generation the node reports covers it.
    under.cp.served.lock().list = kill_list(&under.fleet, 1, &["third"]);
    node.poll_kills_now().await;
    node.poll_kills_now().await;
    assert_eq!(held(&node), (3.0, 1.0, 0.0));
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_never_had_a_list_does_not_report_it_as_new() {
    let under = under().await;
    under.cp.mode(Mode::Status(503));
    let node = start(&under.config).await;
    assert_eq!(metric(&node, "kill_list_age_seconds"), f64::INFINITY);
    assert_eq!(metric(&node, "kill_list_last_pull_timestamp_seconds"), 0.0);
    assert_eq!(
        metric(&node, "desired_state_last_pull_timestamp_seconds"),
        0.0
    );
    assert_eq!(metric(&node, "kill_list_stops_everything"), 1.0);
    assert!(metric(&node, "kill_list_unreachable") >= 1.0);
    assert_eq!(metric(&node, "kill_list_refused"), 0.0);
    assert_eq!(metric(&node, "desired_state_refused"), 0.0);
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_is_not_hidden_by_a_fallback_file_that_is_not_there() {
    let mut under = under().await;
    under.config.desired_state.file = Some(under._dir.path().join("no-such-file.json"));
    let node = start(&under.config).await;
    under.cp.mode(Mode::Forged);
    let (delta, _) = poll_both(&node).await;
    assert_eq!(delta, REFUSED);
    under.cp.mode(Mode::Status(503));
    let (delta, _) = poll_both(&node).await;
    assert_eq!(delta, UNREACHABLE);
    node.shutdown().await;
}
