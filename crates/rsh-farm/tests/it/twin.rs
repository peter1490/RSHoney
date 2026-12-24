//! Misses handed to a twin (in-memory twin driver pointing at a local HTTP server), and the
//! fail-closed behaviour: a containment or recorder failure blocks twins while replica
//! traffic continues.

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use common::*;
use rsh_base::BoxFuture;
use rsh_core::fleet::{Decoy, TwinPoolSpec};
use rsh_farm::config::{NodeConfig, TwinsSection};
use rsh_recorder::{MemorySink, ObjectSink, ObjectUpload, StorageError};
use rsh_twin::{ContainmentProbe, StaticProbe};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub(crate) const POOL: &str = "gw-twin";

/// A stand-in for the real software: answers every request with `twin:<target>`.
pub(crate) struct TwinServer {
    pub(crate) addr: SocketAddr,
    pub(crate) connections: Arc<AtomicU64>,
}

pub(crate) async fn twin_server() -> TwinServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let connections = Arc::new(AtomicU64::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_twin(s));
        }
    });
    TwinServer { addr, connections }
}

async fn serve_twin(mut s: TcpStream) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let target = head.split_whitespace().nth(1).unwrap_or("?").to_owned();
            buf.drain(..end + 4);
            let body = format!("twin:{target}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nServer: twin\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            if s.write_all(resp.as_bytes()).await.is_err() {
                return;
            }
        }
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

pub(crate) fn twins_section(target: SocketAddr) -> TwinsSection {
    let kind = serde_json::json!({
        "spec": {
            "kind": POOL,
            "services": [{ "name": "http", "port": 80 }],
            "limits": serde_json::to_value(rsh_twin::ResourceLimits::conservative())
                .unwrap_or_else(|e| panic!("{e}")),
            "network": serde_json::to_value(rsh_twin::NetworkAttachment::default())
                .unwrap_or_else(|e| panic!("{e}")),
            "backend": {
                "driver": "docker",
                "image": "illustrative/gw-twin:latest",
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
        "driver": { "kind": "memory", "targets": { "http": target.to_string() } },
        "pool": pool,
        "node_rules": [{
            "name": "lab-grant",
            "effect": "grant",
            "when": { "exposure_class_in": ["lab"] },
        }],
        "maintain_interval_ms": 50,
    }))
    .unwrap_or_else(|e| panic!("twins section: {e}"))
}

pub(crate) fn pool_spec() -> TwinPoolSpec {
    serde_json::from_value(serde_json::json!({
        "name": POOL,
        "hypervisor": "firecracker",
        "image": "illustrative/gw-twin",
        "image_sha256": "0".repeat(64),
        "min_warm": 1,
        "max_size": 2,
        "idle_timeout_seconds": 60,
        "max_session_seconds": 600,
        "limits": { "vcpus": 1, "memory_mib": 256, "disk_mib": 512, "bandwidth_kbps": 1000 },
    }))
    .unwrap_or_else(|e| panic!("pool spec: {e}"))
}

pub(crate) fn twin_decoy(fleet: &Fleet) -> Decoy {
    let mut d = fleet.decoy();
    d.twin_policy.enabled = true;
    d.twin_policy.pool = Some(POOL.into());
    d
}

async fn twin_farm(
    target: SocketAddr,
    probes: Vec<Arc<dyn ContainmentProbe>>,
    sink: Option<Arc<dyn ObjectSink>>,
) -> Farm {
    let section = twins_section(target);
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            c.twins = Some(section)
        })),
        twin_pools: vec![pool_spec()],
        decoys_from: Some(Box::new(|f: &Fleet| vec![twin_decoy(f)])),
        twin_probes: probes,
        object_sink: sink,
        ..FarmOpts::default()
    })
    .await
}

fn str_at<'a>(e: &'a serde_json::Value, p: &str) -> Option<&'a str> {
    e.pointer(p).and_then(|v| v.as_str())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn miss_goes_to_a_twin_with_both_sides_recorded() {
    let twin = twin_server().await;
    let mut farm = twin_farm(twin.addr, Vec::new(), None).await;
    let addr = farm.http_addr();

    let mut s = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // A hit stays on the replica.
    s.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(read_response(&mut s).await, golden("favicon.http"));
    // A miss goes to the twin, after the earlier request is replayed to it.
    s.write_all(&get_request("/api/nope"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let r = read_response(&mut s).await;
    assert!(
        r.ends_with(b"twin:/api/nope"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    // The session stays on the twin, even for paths the profile knows.
    s.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let r = read_response(&mut s).await;
    assert!(
        r.ends_with(b"twin:/favicon.ico"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    drop(s);
    assert_eq!(twin.connections.load(Ordering::SeqCst), 1);

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    let bases: Vec<_> = http
        .iter()
        .filter_map(|e| str_at(e, "/rshoney/response/basis"))
        .collect();
    assert_eq!(bases, ["exact", "twin", "twin"], "{http:?}");
    assert!(
        http[1..]
            .iter()
            .all(|e| str_at(e, "/rshoney/response/source") == Some("twin")),
        "{http:?}"
    );
    let twin_events = of_dataset(&events, "rshoney.twin");
    assert!(
        twin_events
            .iter()
            .any(|e| str_at(e, "/rshoney/twin/state") == Some("attached")),
        "{twin_events:?}"
    );
    assert!(
        twin_events
            .iter()
            .all(|e| str_at(e, "/rshoney/twin/pool") == Some(POOL))
    );

    // Both sides are in the recording: the client stream and the twin stream.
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
    assert_eq!(twin_stream.peer, twin.addr);
    let seen = serde_json::to_value(twin_stream.bytes_seen).unwrap_or_default();
    let nonzero = seen
        .as_object()
        .map(|o| o.values().filter(|v| v.as_u64().unwrap_or(0) > 0).count())
        .unwrap_or(0);
    assert_eq!(nonzero, 2, "both directions recorded: {seen}");
    assert!(m.streams.len() >= 2);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn containment_failure_blocks_twins_and_replica_continues() {
    let twin = twin_server().await;
    let probe = Arc::new(StaticProbe::healthy("containment"));
    let mut farm = twin_farm(
        twin.addr,
        vec![probe.clone() as Arc<dyn ContainmentProbe>],
        None,
    )
    .await;
    let manager = farm
        .node()
        .twins()
        .cloned()
        .unwrap_or_else(|| panic!("no twins"));
    probe.fail("isolation check failed (test)");
    // Let a probe round see it.
    let pool = manager.pool().clone();
    eventually("pool notices the failed probe", || {
        matches!(pool.metrics().mode, rsh_twin::PoolMode::Frozen { .. })
    })
    .await;

    let addr = farm.http_addr();
    // Replica answers continue.
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    // A miss degrades instead of going to the twin.
    assert_eq!(
        http_once(addr, &get_request("/api/nope")).await,
        golden("miss-api.http")
    );
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);

    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let miss = of_dataset(&events, "rshoney.http")
        .into_iter()
        .find(|e| str_at(e, "/url/path") == Some("/api/nope"))
        .unwrap_or_else(|| panic!("no miss event"));
    assert_eq!(str_at(miss, "/rshoney/response/basis"), Some("degraded"));
    assert!(
        str_at(miss, "/rshoney/response/twin_refused").is_some(),
        "{miss}"
    );
    farm.stop().await;
}

/// A memory sink that can be made to fail.
struct FlakySink {
    inner: Arc<MemorySink>,
    failing: AtomicBool,
}

impl ObjectSink for FlakySink {
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        Box::pin(async move {
            if self.failing.load(Ordering::SeqCst) {
                return Err(StorageError::Backend(
                    "object store unavailable (test)".into(),
                ));
            }
            self.inner.begin(media_type).await
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorder_failure_trips_the_gate_until_rearmed() {
    let twin = twin_server().await;
    let flaky = Arc::new(FlakySink {
        inner: Arc::new(MemorySink::new()),
        failing: AtomicBool::new(false),
    });
    let mut farm = twin_farm(
        twin.addr,
        Vec::new(),
        Some(flaky.clone() as Arc<dyn ObjectSink>),
    )
    .await;
    let manager = farm
        .node()
        .twins()
        .cloned()
        .unwrap_or_else(|| panic!("no twins"));
    assert!(manager.gate().is_open());
    flaky.failing.store(true, Ordering::SeqCst);
    let gate = manager.gate().clone();
    eventually("the recorder probe trips the gate", || !gate.is_open()).await;

    let addr = farm.http_addr();
    // Replica traffic continues unrecorded; misses do not reach the twin.
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    assert_eq!(
        http_once(addr, &get_request("/api/nope")).await,
        golden("miss-api.http")
    );
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);

    // Storage recovers; the gate stays closed until an operator re-arms it.
    flaky.failing.store(false, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!gate.is_open(), "the gate re-armed by itself");
    manager
        .rearm()
        .await
        .unwrap_or_else(|e| panic!("rearm: {e}"));
    assert!(gate.is_open());
    let r = http_once(addr, &get_request("/api/nope")).await;
    assert!(
        r.ends_with(b"twin:/api/nope"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    farm.stop().await;
}

fn declared(section: &mut TwinsSection) {
    section.identities.insert(
        POOL.into(),
        rsh_farm::config::KindIdentity {
            stands_in_for: Some(rsh_core::fleet::Hypervisor::Firecracker),
            ..Default::default()
        },
    );
}

/// A desired pool the node's kind cannot honour (here `dressed`) gives no twin: the miss
/// degrades and says why, no twin is kept warm and the metric counts it. Once the desired
/// state agrees with the kind, sessions get twins again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_the_kind_cannot_honour_gives_no_twin_until_it_agrees() {
    let twin = twin_server().await;
    let mut section = twins_section(twin.addr);
    declared(&mut section);
    let mut pool = pool_spec();
    pool.dressed = true;
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            c.twins = Some(section)
        })),
        twin_pools: vec![pool],
        decoys_from: Some(Box::new(|f: &Fleet| vec![twin_decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    let manager = farm
        .node()
        .twins()
        .cloned()
        .unwrap_or_else(|| panic!("no twins"));
    let refused = manager.refused_pools();
    assert!(
        refused.get(POOL).is_some_and(|why| why.contains("dressed")),
        "{refused:?}"
    );
    assert_eq!(
        metric_value(&farm.node().metrics_text(), "twin_pools_refused"),
        1
    );
    let kind = rsh_twin::TwinKind::new(POOL).unwrap_or_else(|e| panic!("{e}"));
    eventually("no warm twin of the refused kind", || {
        manager
            .metrics()
            .kinds
            .get(&kind)
            .is_none_or(|k| k.warm == 0)
    })
    .await;
    assert_eq!(
        http_once(farm.http_addr(), &get_request("/api/nope")).await,
        golden("miss-api.http")
    );
    assert_eq!(twin.connections.load(Ordering::SeqCst), 0);
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let miss = of_dataset(&events, "rshoney.http")[0];
    assert!(
        str_at(miss, "/rshoney/response/twin_refused")
            .is_some_and(|r| r.contains("twin pool refused") && r.contains("dressed")),
        "{miss}"
    );

    farm.fleet.twin_pools = vec![pool_spec()];
    let decoys = vec![twin_decoy(&farm.fleet)];
    farm.apply(decoys).await;
    assert!(manager.refused_pools().is_empty());
    assert_eq!(
        metric_value(&farm.node().metrics_text(), "twin_pools_refused"),
        0
    );
    eventually("a warm twin again", || {
        manager
            .metrics()
            .kinds
            .get(&kind)
            .is_some_and(|k| k.warm >= 1)
    })
    .await;
    let r = http_once(farm.http_addr(), &get_request("/api/nope")).await;
    assert!(
        r.ends_with(b"twin:/api/nope"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    farm.stop().await;
}

/// SSH `direct-tcpip` forwarding to a twin counts against the pool's quotas: the second
/// forward of one source is refused by them (and the first is granted, which it would not be
/// with no requester to count it against).
#[cfg(feature = "svc-shell")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_forwarding_to_a_twin_counts_against_the_quotas() {
    use crate::svc_shell_support::*;

    let Some(ssh) = OpenSsh::find() else {
        eprintln!("SKIPPED: no OpenSSH client on PATH");
        return;
    };
    let twin = twin_server().await;
    let mut section = twins_section(twin.addr);
    section.pool.quotas.max_grants_per_source = Some(1);
    section.watchlist = vec!["127.0.0.1".into()];
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, dir| {
            shell_catalog(c);
            let base = std::fs::read_to_string(fixtures().join("illustrative-ssh.yaml"))
                .unwrap_or_else(|e| panic!("{e}"));
            let forwarding = "forwarding:\n  direct_tcpip:\n    rules:\n      \
                              - { action: !twin { service: http } }\n";
            let path = dir.join("ssh-forward.yaml");
            std::fs::write(&path, format!("{base}{forwarding}")).unwrap_or_else(|e| panic!("{e}"));
            c.catalog
                .descriptors
                .entry("ssh".into())
                .or_default()
                .insert(PROFILE_NAME.into(), path);
            c.twins = Some(section);
        })),
        twin_pools: vec![pool_spec()],
        decoys_from: Some(Box::new(|f: &Fleet| {
            let mut d = shell_decoy(f);
            d.twin_policy.enabled = true;
            d.twin_policy.pool = Some(POOL.into());
            d.twin_policy.max_concurrent = 4;
            vec![d]
        })),
        ..FarmOpts::default()
    })
    .await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let manager = farm
        .node()
        .twins()
        .cloned()
        .unwrap_or_else(|| panic!("no twins"));
    eventually("a warm twin", || {
        manager.metrics().kinds.values().any(|k| k.warm >= 1)
    })
    .await;
    let mut answers = Vec::new();
    for target in ["app.internal:80", "db.internal:80"] {
        let mut c = ssh.command(port, USER, PASSWORD, false, &["-W", target]);
        c.stdin(std::process::Stdio::piped());
        let mut child = c.spawn().unwrap_or_else(|e| panic!("ssh: {e}"));
        let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("no stdin"));
        let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
        let _ = stdin
            .write_all(b"GET /through-ssh HTTP/1.1\r\nHost: x\r\n\r\n")
            .await;
        let mut got = Vec::new();
        let mut chunk = [0u8; 1024];
        while !got.ends_with(b"twin:/through-ssh") {
            match tokio::time::timeout(std::time::Duration::from_secs(15), stdout.read(&mut chunk))
                .await
            {
                Ok(Ok(n)) if n > 0 => got.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        answers.push(got);
        drop(stdin);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(20), child.wait()).await;
    }
    assert!(
        answers[0].ends_with(b"twin:/through-ssh"),
        "{}",
        String::from_utf8_lossy(&answers[0])
    );
    assert!(!answers[1].ends_with(b"twin:/through-ssh"));
    assert_eq!(twin.connections.load(Ordering::SeqCst), 1);
    let events = farm
        .wait_for("a refused forward", |v| {
            of_dataset(v, "rshoney.twin")
                .iter()
                .any(|e| str_at(e, "/rshoney/twin/state") == Some("unavailable"))
        })
        .await;
    let refusal = of_dataset(&events, "rshoney.twin")
        .into_iter()
        .find(|e| str_at(e, "/rshoney/twin/state") == Some("unavailable"))
        .and_then(|e| str_at(e, "/rshoney/twin/reason"))
        .unwrap_or_default()
        .to_owned();
    assert!(refusal.contains("quota"), "{refusal}");
    farm.stop().await;
}
