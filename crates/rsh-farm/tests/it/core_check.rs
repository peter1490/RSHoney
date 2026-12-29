//! `--check` fails on what would make the start fail and can be known from the configuration
//! and the files it names, and leaves nothing behind.

use crate::common;
use crate::twin::twins_section;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::*;
use rsh_base::{Env, SystemEnv};
use rsh_farm::config::{BusKind, KillListSection, NodeConfig, RecorderSink, TwinDriverConfig};
use rsh_farm::node::{Node, NodeOptions};

fn env() -> Arc<dyn Env> {
    Arc::new(SystemEnv::new())
}

fn file(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap_or_else(|e| panic!("{e}"));
    path
}

fn entries(dir: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                todo.push(e.path());
            }
            out.insert(e.path());
        }
    }
    out
}

fn node() -> (tempfile::TempDir, NodeConfig) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![fleet.decoy()]),
    );
    let config = base_config(dir.path(), &fleet);
    (dir, config)
}

/// The errors of `--check`, which is asserted to make nothing but the certificates it builds
/// the decoys with (kept for the start, as before).
async fn errors(config: &NodeConfig, dir: &Path) -> Vec<String> {
    let certs = dir.join("state").join("certs");
    let kept = |all: BTreeSet<PathBuf>| -> BTreeSet<PathBuf> {
        all.into_iter()
            .filter(|p| !p.starts_with(&certs) && *p != dir.join("state"))
            .collect()
    };
    let before = kept(entries(dir));
    let report = rsh_farm::check::check(config, env()).await;
    assert_eq!(kept(entries(dir)), before, "--check left something behind");
    assert_eq!(report.ok, report.errors.is_empty(), "{report:?}");
    report.errors
}

async fn starts(config: &NodeConfig) -> Result<(), String> {
    let mut options = NodeOptions::new(env());
    options.publisher = Some(Arc::new(TestPublisher::default()));
    match Node::start(config.clone(), options).await {
        Ok(node) => {
            node.shutdown().await;
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_accepts_a_node_that_starts() {
    let (dir, mut config) = node();
    let key = file(dir.path(), "recorder.key", &"5a".repeat(32));
    config.recorder.signing_key_file = Some(key);
    config.recorder.sink = RecorderSink::Dir {
        path: dir.path().join("recordings"),
        fsync: false,
    };
    assert_eq!(errors(&config, dir.path()).await, Vec::<String>::new());
    starts(&config).await.unwrap_or_else(|e| panic!("{e}"));
    // And with what the first run left on disk.
    assert_eq!(errors(&config, dir.path()).await, Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_fails_on_what_would_stop_the_start() {
    type Break = Box<dyn Fn(&mut NodeConfig, &Path)>;
    let cases: Vec<(&str, &str, Break)> = vec![
        (
            "an empty recorder key",
            "recorder signing key",
            Box::new(|c, d| c.recorder.signing_key_file = Some(file(d, "k", ""))),
        ),
        (
            "a recorder key of the wrong length",
            "recorder signing key",
            Box::new(|c, d| c.recorder.signing_key_file = Some(file(d, "k", "abcd\n"))),
        ),
        (
            "a recorder key that is not there",
            "recorder signing key",
            Box::new(|c, d| c.recorder.signing_key_file = Some(d.join("none"))),
        ),
        (
            "a state directory that is a file",
            "node.state_dir",
            Box::new(|c, d| c.node.state_dir = Some(file(d, "not-a-dir", "x"))),
        ),
        (
            "recordings under a file",
            "recorder.sink.path",
            Box::new(|c, d| {
                c.recorder.sink = RecorderSink::Dir {
                    path: file(d, "not-a-dir", "x").join("recordings"),
                    fsync: false,
                }
            }),
        ),
        (
            "a corrupt manifest chain checkpoint",
            "chain checkpoint",
            Box::new(|c, d| {
                c.recorder.sink = RecorderSink::Dir {
                    path: d.join("recordings"),
                    fsync: false,
                };
                c.recorder.checkpoint_file = Some(file(d, "chain.json", "not json"));
            }),
        ),
        (
            "an unusable honeytoken key",
            "honeytoken key",
            Box::new(|c, d| c.honeytokens.key_file = Some(file(d, "h", "short"))),
        ),
        (
            "a kill list whose CA file is not there",
            "safety.kill_list",
            Box::new(|c, d| {
                c.desired_state.ca_file = Some(d.join("no-ca.pem"));
                c.desired_state.token_file = Some(file(d, "token", "rshn_x\n"));
                c.safety.kill_list = Some(KillListSection {
                    url: Some("https://127.0.0.1:1/kill-switches".into()),
                    ..KillListSection::default()
                });
            }),
        ),
        (
            "a spool that holds nothing",
            "bus.spooling",
            Box::new(|c, _| {
                let mut spooling = c.spooling().unwrap_or_else(|| panic!("no spool"));
                spooling.queue_max_messages = 0;
                c.bus.spooling = Some(spooling);
            }),
        ),
        (
            "a twin driver with a name Docker would refuse",
            "twins.driver",
            Box::new(|c, _| {
                let mut twins = twins_section(SocketAddr::from(([127, 0, 0, 1], 9)));
                let mut docker = rsh_twin::driver::docker::DockerDriverConfig::new("node");
                docker.name_prefix = "Not A Name".into();
                twins.driver = TwinDriverConfig::Docker { config: docker };
                c.twins = Some(twins);
            }),
        ),
    ];
    for (what, expected, broken) in cases {
        let (dir, mut config) = node();
        broken(&mut config, dir.path());
        let found = errors(&config, dir.path()).await;
        assert!(
            found.iter().any(|e| e.contains(expected)),
            "{what}: {found:?}"
        );
        assert!(starts(&config).await.is_err(), "{what}: the node starts");
    }
}

/// The NATS connection is made when there is something to publish, so the start does not fail
/// on these; the node would never publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_reads_the_files_of_the_bus_connection() {
    let (dir, mut config) = node();
    config.bus.kind = BusKind::Nats;
    for (nats, expected) in [
        (
            serde_json::json!({ "servers": ["nats://127.0.0.1:4222"],
                "auth": { "kind": "credentials_file", "path": dir.path().join("none.creds") } }),
            "bus.nats.auth",
        ),
        (
            serde_json::json!({ "servers": ["tls://127.0.0.1:4222"],
                "tls": { "ca_file": file(dir.path(), "ca.pem", "no certificate here") } }),
            "bus.nats.tls.ca_file",
        ),
        (
            serde_json::json!({ "servers": ["nats://127.0.0.1:4222"],
                "jetstream_domain": "a", "jetstream_api_prefix": "b" }),
            "bus.nats.jetstream",
        ),
    ] {
        config.bus.nats =
            Some(serde_json::from_value(nats).unwrap_or_else(|e| panic!("{e}: {expected}")));
        let found = errors(&config, dir.path()).await;
        assert!(found.iter().any(|e| e.contains(expected)), "{found:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_refuses_twin_pools_and_gateway_wiring_the_node_cannot_honour() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let mut fleet = Fleet::new();
    fleet.twin_pools = vec![crate::twin::pool_spec()];
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![fleet.decoy()]),
    );
    let mut config = base_config(dir.path(), &fleet);
    let target: SocketAddr = "127.0.0.1:1".parse().unwrap_or_else(|e| panic!("{e}"));
    let docker = |gateway: bool| {
        let mut driver = rsh_twin::driver::docker::DockerDriverConfig::new("node");
        if gateway {
            driver.gateway = Some(
                serde_json::from_value(serde_json::json!({
                    "upstream": "172.30.0.1:8443", "dns_upstream": "172.30.0.1:53",
                }))
                .unwrap_or_else(|e| panic!("{e}")),
            );
        }
        TwinDriverConfig::Docker { config: driver }
    };

    // A container kind does not serve a pool of virtual machines unless it says it stands in.
    let mut twins = twins_section(target);
    twins.driver = docker(false);
    config.twins = Some(twins.clone());
    let found = errors(&config, dir.path()).await.join("; ");
    assert!(
        found.contains("hypervisor") && found.contains("stands_in_for"),
        "{found}"
    );
    twins.identities.insert(
        crate::twin::POOL.into(),
        serde_json::from_value(serde_json::json!({ "stands_in_for": "firecracker" }))
            .unwrap_or_else(|e| panic!("{e}")),
    );
    config.twins = Some(twins.clone());
    let found = errors(&config, dir.path()).await;
    assert!(found.is_empty(), "{found:?}");

    // A gateway needs a fake internet, listeners and peers that can be trusted.
    twins.driver = docker(true);
    config.twins = Some(twins.clone());
    let found = errors(&config, dir.path()).await.join("; ");
    assert!(found.contains("needs a fake internet"), "{found}");
    let mut fakenet = rsh_fakenet::FakeNetConfig::default();
    fakenet.listen.gateway = vec![
        serde_json::from_value(serde_json::json!({
            "address": "0.0.0.0:8443", "trusted_peers": ["0.0.0.0/0"],
        }))
        .unwrap_or_else(|e| panic!("{e}")),
    ];
    config.fakenet = Some(rsh_farm::config::FakeNetSection {
        config: fakenet,
        probe_timeout_ms: 100,
    });
    let found = errors(&config, dir.path()).await.join("; ");
    assert!(found.contains("trusted_peers"), "{found}");
    assert!(found.contains("dns_upstream"), "{found}");
}

/// Twins without a quota: one address may take them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_warns_when_one_address_can_hold_every_twin() {
    let (_dir, mut config) = node();
    for (most, quotas, warned) in [
        (4, serde_json::json!({}), true),
        (1, serde_json::json!({}), false),
        (4, serde_json::json!({ "max_twins_per_source": 2 }), false),
        (4, serde_json::json!({ "max_twins_per_actor": 1 }), false),
        // A rate of grants bounds no number held at once.
        (4, serde_json::json!({ "max_grants_per_source": 9 }), true),
    ] {
        let section = serde_json::json!({
            "driver": { "kind": "memory", "targets": {} },
            "pool": {
                "kinds": [], "max_total_twins": most, "probe_max_age_ms": 30_000,
                "probe_timeout_ms": 1_000, "allow_without_probes": true,
                "destroy_attempts": 1, "timeouts": { "ready_poll_ms": 10 },
                "quotas": quotas,
            },
        });
        config.twins = Some(serde_json::from_value(section).unwrap_or_else(|e| panic!("{e}")));
        let report = rsh_farm::check::check(&config, env()).await;
        let said = report.warnings.iter().find(|w| w.contains("every twin"));
        assert_eq!(
            said.is_some(),
            warned,
            "{most} {quotas}: {:?}",
            report.warnings
        );
        if let Some(said) = said {
            assert!(said.contains("twins.pool.quotas.max_twins_per_source"));
            assert!(said.contains("twins.pool.quotas.max_twins_per_actor"));
        }
    }
}
