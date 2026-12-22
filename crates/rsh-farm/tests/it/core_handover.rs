//! Stream hand-over to a twin beyond HTTP (`twins.stream`): surfaces relayed byte for byte
//! from the first byte to the twin service of the session's lease (in-memory twin driver
//! pointing at a stand-in server), with both directions recorded, the twin marked as the
//! response source, the refusal fallback, the lease-only connection, the egress policy and
//! the kill switches.

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::*;
use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_core::fleet::{Decoy, Surface, TwinPoolSpec};
use rsh_farm::config::{NodeConfig, TwinsSection};
use rsh_farm::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const POOL: &str = "stream-twin";
const RELAY_PORT: u16 = 2222;
const RELAY_ONLY_PORT: u16 = 2223;
const MISSING_PORT: u16 = 2224;

/// The real software's stand-in: a banner, then `twin:<line>` for every line.
struct TwinServer {
    addr: SocketAddr,
    connections: Arc<AtomicU64>,
}

async fn twin_server() -> TwinServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let connections = Arc::new(AtomicU64::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                if w.write_all(b"TWIN-BANNER\n").await.is_err() {
                    return;
                }
                let mut lines = BufReader::new(r).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    if w.write_all(format!("twin:{l}\n").as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    TwinServer { addr, connections }
}

/// The engine of `relay-test`: says `ENGINE` and closes.
struct EngineService;
struct EngineInstance;

impl Service for EngineService {
    fn name(&self) -> &'static str {
        "relay-test"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["relay-test", "relay-missing"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(EngineInstance))
    }
}

impl ServiceInstance for EngineInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, mut io: BoxedIo, _ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async move {
            let _ = io.write_all(b"ENGINE\n").await;
            let _ = io.shutdown().await;
            SessionEnd::reason("engine")
        })
    }
}

fn surface(port: u16, protocol: &str) -> Surface {
    Surface {
        port,
        transport: Transport::Tcp,
        protocol: protocol.into(),
        tls: None,
    }
}

fn twins_section(target: SocketAddr, gateway: bool) -> TwinsSection {
    let network = if gateway {
        serde_json::json!({ "subnet": "10.77.0.0/24", "gateway": "10.77.0.1", "dns_servers": [] })
    } else {
        serde_json::to_value(rsh_twin::NetworkAttachment::default())
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let kind = serde_json::json!({
        "spec": {
            "kind": POOL,
            "services": [{ "name": "echo", "port": 7 }],
            "limits": serde_json::to_value(rsh_twin::ResourceLimits::conservative())
                .unwrap_or_else(|e| panic!("{e}")),
            "network": network,
            "backend": {
                "driver": "docker",
                "image": "illustrative/stream-twin:latest",
                "read_only_root": true,
                "tmpfs": [],
                "cap_add": [],
                "user": null,
                "hostname": null,
                "env": {},
            },
        },
        "warm": 1,
        "max_twins": 2,
        "session_time_limit_ms": 300_000,
        "session_idle_limit_ms": 60_000,
    });
    let pool = serde_json::json!({
        "kinds": [kind],
        "max_total_twins": 2,
        "probe_max_age_ms": 30_000,
        "probe_timeout_ms": 1_000,
        "allow_without_probes": false,
        "destroy_attempts": 2,
        "timeouts": { "ready_poll_ms": 10 },
    });
    serde_json::from_value(serde_json::json!({
        "driver": { "kind": "memory", "targets": { "echo": target.to_string() } },
        "pool": pool,
        "node_rules": [{
            "name": "lab-grant",
            "effect": "grant",
            "when": { "exposure_class_in": ["lab"] },
        }],
        "maintain_interval_ms": 50,
        "stream": {
            "protocols": {
                "relay-test": { "service": "echo" },
                "relay-only": { "service": "echo", "on_refusal": "close" },
                "relay-missing": { "service": "nosuch" },
            },
            "relay": {
                "max_duration_ms": 60_000,
                "idle_timeout_ms": 30_000,
                "max_bytes_to_twin": 1_048_576,
                "max_bytes_from_twin": 1_048_576,
                "chunk_size": 4096,
                "connect_timeout_ms": 2_000,
                "shutdown_timeout_ms": 500,
            },
        },
    }))
    .unwrap_or_else(|e| panic!("twins section: {e}"))
}

fn pool_spec() -> TwinPoolSpec {
    serde_json::from_value(serde_json::json!({
        "name": POOL,
        "hypervisor": "firecracker",
        "image": "illustrative/stream-twin",
        "image_sha256": "0".repeat(64),
        "min_warm": 1,
        "max_size": 2,
        "idle_timeout_seconds": 60,
        "max_session_seconds": 600,
        "limits": { "vcpus": 1, "memory_mib": 256, "disk_mib": 512, "bandwidth_kbps": 1000 },
    }))
    .unwrap_or_else(|e| panic!("pool spec: {e}"))
}

fn decoy(fleet: &Fleet) -> Decoy {
    let mut d = fleet.decoy_with(
        &fleet.decoy,
        DECOY_IP,
        vec![
            Fleet::surface_http(),
            surface(RELAY_PORT, "relay-test"),
            surface(RELAY_ONLY_PORT, "relay-only"),
            surface(MISSING_PORT, "relay-missing"),
        ],
    );
    d.twin_policy.enabled = true;
    d.twin_policy.pool = Some(POOL.into());
    d.twin_policy.max_concurrent = 1;
    d
}

async fn farm(target: SocketAddr, gateway: bool) -> Farm {
    let section = twins_section(target, gateway);
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            c.twins = Some(section)
        })),
        twin_pools: vec![pool_spec()],
        services: vec![Arc::new(EngineService)],
        decoys_from: Some(Box::new(|f: &Fleet| vec![decoy(f)])),
        ..FarmOpts::default()
    })
    .await
}

async fn wait_pool_warm(farm: &Farm) {
    let manager = farm
        .node()
        .twins()
        .unwrap_or_else(|| panic!("no twin manager"))
        .clone();
    for _ in 0..200 {
        if manager.metrics().kinds.values().any(|k| k.warm >= 1) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("pool never warmed: {:?}", manager.metrics());
}

async fn line(r: &mut BufReader<TcpStream>) -> String {
    let mut l = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut l)).await;
    l
}

async fn closed(s: &mut BufReader<TcpStream>, within: Duration) -> bool {
    let mut buf = [0u8; 256];
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => continue,
            Err(_) => return false,
        }
    }
}

fn str_at<'a>(e: &'a serde_json::Value, p: &str) -> Option<&'a str> {
    e.pointer(p).and_then(|v| v.as_str())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twin_first_relays_the_stream_with_both_sides_recorded() {
    let twin = twin_server().await;
    let mut farm = farm(twin.addr, false).await;
    wait_pool_warm(&farm).await;

    let s = TcpStream::connect(farm.addr(DECOY_IP, RELAY_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = BufReader::new(s);
    assert_eq!(
        line(&mut r).await,
        "TWIN-BANNER\n",
        "the twin answers from the first byte"
    );
    r.get_mut()
        .write_all(b"hello\n")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(line(&mut r).await, "twin:hello\n");
    drop(r);
    assert_eq!(twin.connections.load(Ordering::SeqCst), 1);

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let twin_events = of_dataset(&events, "rshoney.twin");
    let attached = twin_events
        .iter()
        .find(|e| str_at(e, "/rshoney/twin/state") == Some("attached"))
        .unwrap_or_else(|| panic!("{twin_events:?}"));
    assert_eq!(str_at(attached, "/rshoney/response/basis"), Some("twin"));
    assert_eq!(str_at(attached, "/rshoney/response/source"), Some("twin"));
    assert!(
        twin_events
            .iter()
            .any(|e| str_at(e, "/rshoney/twin/state") == Some("detached")),
        "{twin_events:?}"
    );

    // Both directions of the twin stream are in the session's recording.
    let summary = summaries(&events)[0];
    let digest =
        str_at(summary, "/rshoney/capture/manifest_sha256").unwrap_or_else(|| panic!("{summary}"));
    let bytes = farm
        .object(digest)
        .unwrap_or_else(|| panic!("manifest not stored"));
    let key = farm.node().manifest_key();
    let m = rsh_recorder::verify_manifest_json(&bytes, std::slice::from_ref(&key))
        .unwrap_or_else(|e| panic!("manifest: {e}"));
    let twin_stream = m
        .streams
        .iter()
        .find(|s| s.label.as_deref() == Some("twin"))
        .unwrap_or_else(|| panic!("no twin stream in {:?}", m.streams));
    assert_eq!(
        twin_stream.peer, twin.addr,
        "connected to the lease endpoint"
    );
    let seen = serde_json::to_value(twin_stream.bytes_seen).unwrap_or_default();
    let nonzero = seen
        .as_object()
        .map(|o| o.values().filter(|v| v.as_u64().unwrap_or(0) > 0).count())
        .unwrap_or(0);
    assert_eq!(nonzero, 2, "both directions recorded: {seen}");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_sessions_fall_back_to_the_engine_or_are_closed() {
    let twin = twin_server().await;
    let mut farm = farm(twin.addr, false).await;
    wait_pool_warm(&farm).await;

    // The decoy allows one twin session at a time: hold it.
    let first = TcpStream::connect(farm.addr(DECOY_IP, RELAY_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut first = BufReader::new(first);
    assert_eq!(line(&mut first).await, "TWIN-BANNER\n");

    // A second session on the engine-backed surface is served by the engine.
    let s = TcpStream::connect(farm.addr(DECOY_IP, RELAY_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = BufReader::new(s);
    assert_eq!(line(&mut r).await, "ENGINE\n");
    // On the relay-only surface (no engine, `on_refusal: close`) it is closed silently.
    let s = TcpStream::connect(farm.addr(DECOY_IP, RELAY_ONLY_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = BufReader::new(s);
    assert_eq!(line(&mut r).await, "");
    assert!(closed(&mut r, Duration::from_secs(5)).await);
    drop(first);
    assert_eq!(twin.connections.load(Ordering::SeqCst), 1);
    let events = farm
        .wait_for("refusals", |v| {
            of_dataset(v, "rshoney.twin")
                .iter()
                .filter(|e| str_at(e, "/rshoney/twin/state") == Some("unavailable"))
                .count()
                >= 2
        })
        .await;
    assert!(
        of_dataset(&events, "rshoney.twin")
            .iter()
            .any(|e| str_at(e, "/rshoney/twin/reason") == Some("decoy twin cap reached"))
    );
    assert!(metric_value(&farm.node().metrics_text(), "twin_refused") >= 2);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_only_connects_to_a_lease_endpoint() {
    let twin = twin_server().await;
    let mut farm = farm(twin.addr, false).await;
    wait_pool_warm(&farm).await;
    // `relay-missing` names a service the twin kind does not have: no address to connect to,
    // nothing is contacted, and the engine answers.
    let s = TcpStream::connect(farm.addr(DECOY_IP, MISSING_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = BufReader::new(s);
    assert_eq!(line(&mut r).await, "ENGINE\n");
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);
    let events = farm
        .wait_for("unavailable", |v| {
            of_dataset(v, "rshoney.twin")
                .iter()
                .any(|e| str_at(e, "/rshoney/twin/state") == Some("unavailable"))
        })
        .await;
    let reason = of_dataset(&events, "rshoney.twin")
        .iter()
        .find_map(|e| str_at(e, "/rshoney/twin/reason").map(str::to_owned))
        .unwrap_or_default();
    assert!(reason.contains("nosuch"), "{reason}");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_switches_end_relays_promptly() {
    let twin = twin_server().await;
    let mut farm = farm(twin.addr, false).await;
    wait_pool_warm(&farm).await;
    let decoy_id = farm.fleet.decoy.to_string();

    // The decoy kill switch cancels the relayed session.
    let s = TcpStream::connect(farm.addr(DECOY_IP, RELAY_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = BufReader::new(s);
    assert_eq!(line(&mut r).await, "TWIN-BANNER\n");
    let t0 = Instant::now();
    farm.node().safety().kill_decoy(&decoy_id, "test");
    farm.node().sync_safety();
    assert!(
        closed(&mut r, Duration::from_secs(2)).await,
        "relay survived the decoy kill switch"
    );
    assert!(t0.elapsed() < Duration::from_secs(2));
    farm.node().safety().release_decoy(&decoy_id);
    farm.node().sync_safety();

    // The twin gate tripping (containment failure) ends the next relay too. The killed
    // session gives its place back (the decoy has room for one twin) in its own task, after
    // its connection is closed: until then a new session is served by the engine.
    wait_pool_warm(&farm).await;
    let mut tries = 0;
    let mut r = loop {
        let s = TcpStream::connect(farm.addr(DECOY_IP, RELAY_PORT))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut r = BufReader::new(s);
        let first = line(&mut r).await;
        if first == "TWIN-BANNER\n" {
            break r;
        }
        tries += 1;
        assert!(tries < 200, "no twin after the release: {first:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let t0 = Instant::now();
    farm.node()
        .twins()
        .unwrap_or_else(|| panic!("no twins"))
        .gate()
        .trip("test containment failure");
    assert!(
        closed(&mut r, Duration::from_secs(2)).await,
        "relay survived the gate"
    );
    assert!(t0.elapsed() < Duration::from_secs(2));
    // While closed, new sessions go to the engine.
    let s = TcpStream::connect(farm.addr(DECOY_IP, RELAY_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = BufReader::new(s);
    assert_eq!(line(&mut r).await, "ENGINE\n");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_twin_with_egress_is_refused_for_a_deny_all_decoy() {
    let twin = twin_server().await;
    let mut farm = farm(twin.addr, true).await;
    let report = farm.node().report().unwrap_or_else(|| panic!("no report"));
    assert!(report.failed.is_empty(), "{report:?}");
    let s = TcpStream::connect(farm.addr(DECOY_IP, RELAY_PORT))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut r = BufReader::new(s);
    assert_eq!(line(&mut r).await, "ENGINE\n");
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);
    let events = farm
        .wait_for("unavailable", |v| {
            of_dataset(v, "rshoney.twin")
                .iter()
                .any(|e| str_at(e, "/rshoney/twin/state") == Some("unavailable"))
        })
        .await;
    assert!(
        of_dataset(&events, "rshoney.twin")
            .iter()
            .any(|e| { str_at(e, "/rshoney/twin/reason").is_some_and(|r| r.contains("deny_all")) }),
        "{events:?}"
    );
    farm.stop().await;
}
