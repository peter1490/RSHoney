//! `twins.driver: { kind: agent }`: the farm starts without its agent, serves its decoys, says
//! why a miss got no twin, and uses twins once the agent answers. The agent here runs the
//! in-memory driver in this process; `rsh-twin`'s tests cover the agent itself.
#![cfg(unix)]

use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::common;
use crate::twin::{POOL, pool_spec, twin_decoy, twin_server, twins_section};

use common::*;
use rsh_farm::config::{FakeNetSection, KindIdentity, NodeConfig, TwinDriverConfig, TwinsSection};
use rsh_twin::MemoryDriver;
use rsh_twin::agent::{Server, ServerOptions, SocketConfig};
use rsh_twin::driver::agent::{AgentBackend, AgentDriverConfig};
use tokio_util::sync::CancellationToken;

/// `twins_section` with the agent at `socket` for its driver.
fn section(target: SocketAddr, socket: &Path) -> TwinsSection {
    let mut section = twins_section(target);
    let mut config = AgentDriverConfig::new(socket);
    config.driver = AgentBackend::Memory;
    config.retry_ms = 200;
    section.driver = TwinDriverConfig::Agent { config };
    // Behind an agent the desired pool is checked against the kind (the memory driver alone
    // is exempt): this container kind stands in for the pool's virtual machine.
    section.identities.insert(
        POOL.into(),
        KindIdentity {
            stands_in_for: Some(rsh_core::fleet::Hypervisor::Firecracker),
            ..KindIdentity::default()
        },
    );
    section
}

/// An agent for the kinds of `section`, as the desired pool sizes them: what the farm asks
/// for must equal what the agent has.
fn agent(
    section: &TwinsSection,
    socket: &Path,
    target: SocketAddr,
) -> (
    Server,
    CancellationToken,
    tokio::task::JoinHandle<Result<(), rsh_twin::TwinError>>,
) {
    let mut effective = section.clone();
    rsh_farm::twin::apply_pool_sizing(&mut effective, &[pool_spec()]);
    let driver = Arc::new(MemoryDriver::new());
    driver.set_service_target("http", target);
    let uid = std::fs::metadata(socket.parent().expect("parent"))
        .expect("metadata")
        .uid();
    let options = ServerOptions::new(
        SocketConfig {
            path: socket.to_path_buf(),
            group: None,
            mode: 0o660,
            allow_uids: vec![uid],
        },
        Duration::from_secs(120),
        4,
    );
    let kinds = effective.pool.kinds.into_iter().map(|k| k.spec).collect();
    let server = Server::new(options, driver, kinds, Vec::new()).expect("server");
    let listener = server.bind().expect("bind");
    let stop = CancellationToken::new();
    let task = tokio::spawn({
        let (server, stop) = (server.clone(), stop.clone());
        async move { server.serve(listener, stop).await }
    });
    (server, stop, task)
}

/// The value of a gauge in the node's metrics, `None` when it is not exported.
fn gauge(farm: &Farm, name: &str) -> Option<String> {
    let name = format!("rsh_farm_{name} ");
    farm.node()
        .metrics_text()
        .lines()
        .find_map(|l| l.strip_prefix(&name).map(str::to_owned))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_farm_without_its_agent_serves_and_uses_twins_once_it_answers() {
    let twin = twin_server().await;
    let dir = tempfile::tempdir().expect("temporary directory");
    let socket = dir.path().join("agent.sock");
    let section = section(twin.addr, &socket);
    let configured = section.clone();
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            c.twins = Some(configured)
        })),
        twin_pools: vec![pool_spec()],
        decoys_from: Some(Box::new(|f: &Fleet| vec![twin_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let pool = farm.node().twins().cloned().expect("twins").pool().clone();
    let addr = farm.http_addr();

    // No agent: the replica answers, a miss degrades, and nothing is frozen.
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    assert_eq!(
        http_once(addr, &get_request("/api/nope")).await,
        golden("miss-api.http")
    );
    assert_eq!(pool.metrics().total_twins, 0);
    assert!(!matches!(
        pool.metrics().mode,
        rsh_twin::PoolMode::Frozen { .. }
    ));
    // Both are said without reading a log: the agent is away, the pool is not frozen.
    assert_eq!(gauge(&farm, "twin_agent_answers").as_deref(), Some("0"));
    assert_eq!(gauge(&farm, "twin_pool_frozen").as_deref(), Some("0"));
    let events = farm.wait_summaries(2).await;
    assert!(
        of_dataset(&events, "rshoney.http")
            .iter()
            .any(|e| e.pointer("/rshoney/response/twin_refused").is_some()),
        "the refusal is said: {events:?}"
    );
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);

    // The agent comes: the pool fills by itself, and a miss goes to a twin.
    let (server, stop, task) = agent(&section, &socket, twin.addr);
    eventually("a warm twin", || {
        pool.metrics().total_twins == 1 && !server.twins().is_empty()
    })
    .await;
    let reply = http_once(addr, &get_request("/api/nope")).await;
    assert!(
        reply.ends_with(b"twin:/api/nope"),
        "{}",
        String::from_utf8_lossy(&reply)
    );
    eventually("the agent is said to answer", || {
        gauge(&farm, "twin_agent_answers").as_deref() == Some("1")
    })
    .await;

    pool.freeze("test").await;
    assert_eq!(gauge(&farm, "twin_pool_frozen").as_deref(), Some("1"));

    // The agent goes while the farm runs.
    stop.cancel();
    task.await.expect("agent").expect("no twin is left");
    assert!(server.twins().is_empty());
    eventually("the agent is said to be away", || {
        gauge(&farm, "twin_agent_answers").as_deref() == Some("0")
    })
    .await;
    farm.stop().await;
}

#[test]
fn an_agent_of_firecracker_slots_needs_the_listeners_their_traffic_is_sent_to() {
    let mut cfg = twins_section("127.0.0.1:1".parse().expect("address"));
    cfg.driver = serde_json::from_value(serde_json::json!({
        "kind": "agent",
        "config": { "socket": "/run/rsh-twin-agent/agent.sock" },
    }))
    .expect("driver");
    let fakenet = |listen: serde_json::Value| FakeNetSection {
        config: serde_json::from_value(serde_json::json!({ "listen": listen })).expect("fakenet"),
        probe_timeout_ms: 1,
    };
    let netfilter = serde_json::json!([
        {"address": "0.0.0.0", "ports": [19000], "original_destination": "netfilter"}
    ]);
    let good = fakenet(serde_json::json!({"dns_udp": ["0.0.0.0:19053"], "tcp": netfilter}));
    assert_eq!(
        rsh_farm::twin::gateway_wiring(&cfg, Some(&good)),
        Ok(Vec::new())
    );
    let bad = fakenet(serde_json::json!({"tcp": netfilter}));
    let e = rsh_farm::twin::gateway_wiring(&cfg, Some(&bad)).expect_err("no resolver");
    assert!(e.contains("dns_udp"), "{e}");
    // Without a fake internet, what twins send ends nowhere: said, not refused.
    let warnings = rsh_farm::twin::gateway_wiring(&cfg, None).expect("warned");
    assert_eq!(warnings.len(), 1);
}
