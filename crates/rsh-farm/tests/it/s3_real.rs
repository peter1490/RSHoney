//! The S3 recording sink against a real S3 server: the RustFS image `deploy/dev` pins, in a
//! throwaway container named `rsh-farm-s3-*` on an ephemeral loopback port. Skips (with a
//! `SKIPPED` line) when Docker or the image is missing; images are never pulled.
//!
//! What it covers: small and multipart objects written and read back, a store that stops
//! answering (paused container) with objects waiting in the spool and draining later, a wrong
//! secret key that loses nothing, and a node whose recordings reach the store.

use crate::common;

use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use rsh_base::{Env, SystemEnv};
use rsh_farm::config::RecorderSink;
use rsh_farm::metrics::Metrics;
use rsh_farm::node::{Node, NodeOptions};
use rsh_farm::objects::{
    ObjectSpoolConfig, S3SinkConfig, SpoolFull, SpoolingObjectSink, StoreUploader, s3_store,
};
use rsh_recorder::{ObjectSink, Sha256Digest};
use rsh_store::objects::{ObjectKind, ObjectStoreExt, S3ObjectStore};
use sha2::Digest;

/// The version and digest of `deploy/dev/compose.yaml`.
const IMAGE: &str =
    "rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c";
const ACCESS: &str = "rsh-farm-test-access";
const SECRET: &str = "rsh-farm-test-secret-4c1b";
const BUCKET: &str = "rsh-captures";

fn docker(args: &[&str]) -> Option<String> {
    let out = Command::new("docker")
        .args(args)
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The server, removed on drop (also on panic).
struct Server {
    name: String,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.name]);
    }
}

fn start_server() -> Option<Server> {
    if docker(&["info", "--format", "{{.ServerVersion}}"]).is_none() {
        eprintln!("SKIPPED: docker image of the S3 store not available: Docker does not answer");
        return None;
    }
    if docker(&["image", "inspect", IMAGE]).is_none() {
        eprintln!("SKIPPED: docker image {IMAGE} is not present (tests do not pull images)");
        return None;
    }
    let name = format!("rsh-farm-s3-{}", std::process::id());
    let _ = docker(&["rm", "-f", "-v", &name]);
    let access = format!("RUSTFS_ACCESS_KEY={ACCESS}");
    let secret = format!("RUSTFS_SECRET_KEY={SECRET}");
    let started = docker(&[
        "run",
        "-d",
        "--name",
        &name,
        "--memory",
        "512m",
        "-v",
        "/data",
        "-p",
        "127.0.0.1::9000",
        "-e",
        &access,
        "-e",
        &secret,
        "-e",
        "RUSTFS_REGION=us-east-1",
        "-e",
        "RUSTFS_VOLUMES=/data",
        "-e",
        "RUSTFS_ADDRESS=0.0.0.0:9000",
        "-e",
        "RUSTFS_CONSOLE_ENABLE=false",
        "-e",
        "RUSTFS_OBS_LOGGER_LEVEL=warn",
        IMAGE,
    ]);
    let mut server = Server { name, port: 0 };
    assert!(started.is_some(), "docker run failed");
    let ports = docker(&["port", &server.name, "9000/tcp"]).unwrap_or_default();
    server.port = ports
        .lines()
        .filter_map(|l| l.rsplit(':').next())
        .find_map(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("no published port: {ports}"));
    Some(server)
}

fn env() -> Arc<dyn Env> {
    Arc::new(SystemEnv::new())
}

fn sink_config(dir: &std::path::Path, port: u16, secret: &str, spool_dir: &str) -> S3SinkConfig {
    let access_file = dir.join("s3-access");
    let secret_file = dir.join(format!("{spool_dir}-secret"));
    std::fs::write(&access_file, format!("{ACCESS}\n")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&secret_file, format!("{secret}\n")).unwrap_or_else(|e| panic!("{e}"));
    S3SinkConfig {
        endpoint: format!("http://127.0.0.1:{port}"),
        region: "us-east-1".into(),
        bucket: BUCKET.into(),
        key_prefix: "farm-test/".into(),
        path_style: true,
        access_key_id_file: Some(access_file),
        secret_access_key_file: Some(secret_file),
        ca_file: None,
        expirable: false,
        request_timeout_ms: 3_000,
        spool: ObjectSpoolConfig {
            dir: dir.join(spool_dir),
            max_bytes: 256 << 20,
            max_objects: 1_000,
            body_share_percent: 50,
            source_share_percent: 100,
            on_full: SpoolFull::Refuse,
            retry_initial_ms: 100,
            retry_max_ms: 500,
        },
    }
}

/// The sink as the node builds it from `cfg`, with the client it uploads through.
fn open_sink(
    cfg: &S3SinkConfig,
) -> (
    Arc<SpoolingObjectSink>,
    Arc<dyn ObjectStoreExt>,
    Arc<Metrics>,
) {
    let store = s3_store(cfg, env(), &|_| None).unwrap_or_else(|e| panic!("{e}"));
    let metrics = Arc::new(Metrics::default());
    let sink = SpoolingObjectSink::open(
        cfg.spool.clone(),
        Arc::new(StoreUploader::new(store.clone(), false)),
        metrics.clone(),
        env(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    (sink, store, metrics)
}

/// Creates the bucket; waits while the server starts.
async fn make_bucket(port: u16) {
    let cfg = rsh_store::config::S3Config {
        endpoint: format!("http://127.0.0.1:{port}"),
        region: "us-east-1".into(),
        access_key_id: ACCESS.into(),
        secret_access_key: rsh_store::config::Secret::new(SECRET.to_owned()),
        path_style: true,
        buckets: rsh_store::config::Buckets {
            captures: BUCKET.into(),
            ..rsh_store::config::Buckets::default()
        },
        request_timeout_ms: 3_000,
        ..rsh_store::config::S3Config::default()
    };
    let store =
        S3ObjectStore::new(&cfg, ObjectKind::Capture, env()).unwrap_or_else(|e| panic!("{e}"));
    let start = Instant::now();
    loop {
        match store.ensure_bucket().await {
            Ok(_) => return,
            Err(e) if start.elapsed() > Duration::from_secs(90) => {
                panic!("the S3 server did not become ready: {e}")
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(300)).await,
        }
    }
}

async fn put(sink: &SpoolingObjectSink, data: &[u8]) -> Sha256Digest {
    let mut up = sink
        .begin("application/octet-stream")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    for chunk in data.chunks(1 << 20) {
        up.write(chunk).await.unwrap_or_else(|e| panic!("{e}"));
    }
    let digest = Sha256Digest(sha2::Sha256::digest(data).into());
    up.commit(digest, data.len() as u64)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    digest
}

async fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn stored(store: &Arc<dyn ObjectStoreExt>, d: &Sha256Digest) -> Vec<u8> {
    store
        .get(&rsh_core::digest::Sha256Digest(d.0))
        .await
        .unwrap_or_else(|e| panic!("get: {e}"))
        .unwrap_or_else(|| panic!("not in the store"))
        .to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sink_writes_to_a_real_s3_server() {
    let Some(server) = start_server() else {
        return;
    };
    make_bucket(server.port).await;
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cfg = sink_config(dir.path(), server.port, SECRET, "spool");
    let (sink, store, metrics) = open_sink(&cfg);

    // A small capture, and one past the client's multipart threshold (16 MiB).
    let small = b"a small capture\x00\x01\x02".to_vec();
    let large: Vec<u8> = (0..20u32 << 20)
        .map(|i| (i.wrapping_mul(31) >> 7) as u8)
        .collect();
    let a = put(&sink, &small).await;
    let b = put(&sink, &large).await;
    wait("uploads", || {
        metrics.objects_uploaded.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(sink.stats().objects, 0);
    assert_eq!(stored(&store, &a).await, small);
    let got = stored(&store, &b).await;
    assert_eq!(got.len(), large.len());
    assert!(got == large, "the large object differs");

    // The server stops answering: the object waits in the spool, then drains.
    assert!(docker(&["pause", &server.name]).is_some());
    let waiting = put(&sink, b"captured while the store was away").await;
    wait("an upload failure", || {
        metrics.objects_upload_failures.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(sink.stats().objects, 1);
    assert!(docker(&["unpause", &server.name]).is_some());
    wait("the spool to drain", || sink.stats().objects == 0).await;
    assert_eq!(
        stored(&store, &waiting).await,
        b"captured while the store was away"
    );
    sink.shutdown(Duration::from_secs(5)).await;

    // A wrong secret key: the server refuses, nothing is lost, and a restart with the right
    // key uploads what waited.
    let wrong = sink_config(dir.path(), server.port, "not-the-secret", "spool-2");
    let (sink, _, metrics) = open_sink(&wrong);
    let kept = put(&sink, b"kept until the key is right").await;
    wait("refused uploads", || {
        metrics.objects_upload_failures.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(sink.stats().objects, 1);
    assert_eq!(metrics.objects_uploaded.load(Ordering::SeqCst), 0);
    assert!(
        store
            .get(&rsh_core::digest::Sha256Digest(kept.0))
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .is_none()
    );
    sink.shutdown(Duration::ZERO).await;
    drop(sink);
    let right = sink_config(dir.path(), server.port, SECRET, "spool-2");
    let (sink, store, _) = open_sink(&right);
    wait("the leftover upload", || sink.stats().objects == 0).await;
    assert_eq!(stored(&store, &kept).await, b"kept until the key is right");
    sink.shutdown(Duration::from_secs(5)).await;

    // A node records to the server: the manifest its session summary names is there.
    let node_dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    fleet.write(
        &node_dir.path().join("desired.json"),
        &fleet.state(1, vec![fleet.decoy()]),
    );
    let mut config = base_config(node_dir.path(), &fleet);
    config.recorder.sink = RecorderSink::S3(Box::new(sink_config(
        node_dir.path(),
        server.port,
        SECRET,
        "object-spool",
    )));
    let mut options = NodeOptions::new(env());
    let publisher = Arc::new(TestPublisher::default());
    options.publisher = Some(publisher.clone());
    let node = Node::start(config, options)
        .await
        .unwrap_or_else(|e| panic!("node start: {e}"));
    let addr = node
        .bound(&rsh_farm::frontend::Endpoint::tcp(decoy_addr(DECOY_IP, 80)))
        .unwrap_or_else(|| panic!("bound"));
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    let manifest = || {
        publisher.messages().iter().find_map(|m| {
            serde_json::from_slice::<serde_json::Value>(&m.payload)
                .ok()?
                .pointer("/rshoney/capture/manifest_sha256")?
                .as_str()
                .map(str::to_owned)
        })
    };
    wait("a session summary with a manifest", || manifest().is_some()).await;
    let hex = manifest().unwrap_or_default();
    let digest = rsh_core::digest::Sha256Digest::parse(&hex).unwrap_or_else(|e| panic!("{e:?}"));
    wait("the node's uploads", || {
        let m = node.metrics_text();
        metric_value(&m, "objects_uploaded") >= 1
    })
    .await;
    let client = s3_store(&right, env(), &|_| None).unwrap_or_else(|e| panic!("{e}"));
    let start = Instant::now();
    let body = loop {
        if let Some(body) = client
            .get(&digest)
            .await
            .unwrap_or_else(|e| panic!("get: {e}"))
        {
            break body;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the manifest is not in the store"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let got: [u8; 32] = sha2::Sha256::digest(&body).into();
    assert_eq!(got, digest.0);
    let text = node.metrics_text();
    assert!(!text.contains(SECRET) && !text.contains(ACCESS));
    node.shutdown().await;
    drop(server);
}
