//! Recordings in an S3-compatible object store behind a bounded local spool: objects reach
//! the store (rsh-store's in-memory double here), wait in the spool while it is unreachable
//! and drain later, the spool-full policy is applied and counted, leftovers survive a
//! restart, and the credentials appear nowhere.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_base::{BoxFuture, Env, SystemEnv};
use rsh_core::ports::ObjectStore;
use rsh_farm::config::RecorderSink;
use rsh_farm::metrics::Metrics;
use rsh_farm::node::{Node, NodeOptions};
use rsh_farm::objects::{
    ObjectSpoolConfig, ObjectUploader, S3SinkConfig, SpoolFull, SpoolingObjectSink, StoreUploader,
};
use rsh_recorder::{ObjectSink, Sha256Digest, StorageError};
use rsh_store::objects::{ByteStream, MemoryObjects};
use sha2::Digest;

const ACCESS: &str = "AKIA-farm-test-7Q2";
const SECRET: &str = "s3cr3t-farm-test-value-9f8e7d";

/// An uploader over the in-memory store that can be switched off.
struct Flaky {
    inner: StoreUploader,
    down: AtomicBool,
}

impl ObjectUploader for Flaky {
    fn upload(
        &self,
        digest: Sha256Digest,
        size: u64,
        body: ByteStream,
    ) -> BoxFuture<'_, Result<(), String>> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err("unavailable".into()) });
        }
        self.inner.upload(digest, size, body)
    }
}

fn env() -> Arc<dyn Env> {
    Arc::new(SystemEnv::new())
}

fn store() -> Arc<MemoryObjects> {
    Arc::new(MemoryObjects::new(env()))
}

fn flaky(store: &Arc<MemoryObjects>, down: bool) -> Arc<Flaky> {
    Arc::new(Flaky {
        inner: StoreUploader::new(store.clone(), false),
        down: AtomicBool::new(down),
    })
}

fn spool(dir: &std::path::Path, max_objects: usize, on_full: SpoolFull) -> ObjectSpoolConfig {
    ObjectSpoolConfig {
        dir: dir.to_path_buf(),
        max_bytes: 1 << 20,
        max_objects,
        body_share_percent: 50,
        source_share_percent: 10,
        on_full,
        retry_initial_ms: 20,
        retry_max_ms: 100,
    }
}

async fn put(sink: &SpoolingObjectSink, data: &[u8]) -> Result<Sha256Digest, String> {
    let mut up = sink
        .begin("application/octet-stream")
        .await
        .map_err(|e| e.to_string())?;
    up.write(data).await.map_err(|e| e.to_string())?;
    let digest = Sha256Digest(sha2::Sha256::digest(data).into());
    up.commit(digest, data.len() as u64)
        .await
        .map_err(|e| e.to_string())?;
    Ok(digest)
}

async fn in_store(store: &MemoryObjects, d: &Sha256Digest) -> Option<Bytes> {
    store
        .get(&rsh_core::digest::Sha256Digest(d.0))
        .await
        .ok()
        .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn objects_spool_while_the_store_is_down_and_drain_later() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let s = store();
    let up = flaky(&s, true);
    let metrics = Arc::new(Metrics::default());
    let sink = SpoolingObjectSink::open(
        spool(dir.path(), 16, SpoolFull::Refuse),
        up.clone(),
        metrics.clone(),
        env(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let a = put(&sink, b"first capture")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let b = put(&sink, b"second capture")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // Deduplicated while waiting.
    assert!(put(&sink, b"first capture").await.is_ok());
    eventually("upload attempts fail", || {
        metrics.objects_upload_failures.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(sink.stats().objects, 2);
    assert!(in_store(&s, &a).await.is_none());

    // The store comes back: everything drains, oldest first, digests verified by the store.
    up.down.store(false, Ordering::SeqCst);
    eventually("spool drained", || sink.stats().objects == 0).await;
    assert_eq!(
        in_store(&s, &a).await.as_deref(),
        Some(&b"first capture"[..])
    );
    assert_eq!(
        in_store(&s, &b).await.as_deref(),
        Some(&b"second capture"[..])
    );
    // The counter moves after the object left the spool: wait for it, then check it is exact.
    eventually("uploads counted", || {
        metrics.objects_uploaded.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(metrics.objects_uploaded.load(Ordering::SeqCst), 2);
    assert_eq!(metrics.objects_spooled.load(Ordering::SeqCst), 2);
    sink.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_spool_applies_its_policy_and_counts_it() {
    // Refuse: the third object is refused, the first two stay.
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let s = store();
    let metrics = Arc::new(Metrics::default());
    let sink = SpoolingObjectSink::open(
        spool(dir.path(), 2, SpoolFull::Refuse),
        flaky(&s, true),
        metrics.clone(),
        env(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(put(&sink, b"one").await.is_ok());
    assert!(put(&sink, b"two").await.is_ok());
    let refused = put(&sink, b"three").await;
    assert!(refused.is_err());
    assert_eq!(metrics.objects_spool_refused.load(Ordering::SeqCst), 1);
    assert_eq!(sink.stats().objects, 2);
    sink.shutdown(Duration::ZERO).await;

    // Drop oldest: room is made by deleting the oldest waiting object (not the one being
    // uploaded).
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let metrics = Arc::new(Metrics::default());
    let sink = SpoolingObjectSink::open(
        spool(dir.path(), 2, SpoolFull::DropOldest),
        flaky(&s, true),
        metrics.clone(),
        env(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    for d in [&b"a"[..], b"b", b"c", b"d"] {
        assert!(put(&sink, d).await.is_ok());
    }
    assert_eq!(sink.stats().objects, 2);
    assert!(metrics.objects_spool_evicted.load(Ordering::SeqCst) >= 2);
    let files = std::fs::read_dir(dir.path().join("ready"))
        .map(|r| r.count())
        .unwrap_or(0);
    assert_eq!(files, 2, "evicted objects are deleted from disk");
    sink.shutdown(Duration::ZERO).await;
}

/// One object of what a client at `from` sent.
async fn put_body(
    sink: &SpoolingObjectSink,
    data: &[u8],
    from: &str,
) -> Result<Sha256Digest, StorageError> {
    let from = from.parse().unwrap_or_else(|e| panic!("{e}"));
    let mut up = sink.begin_body("application/octet-stream", from).await?;
    up.write(data).await?;
    let digest = Sha256Digest(sha2::Sha256::digest(data).into());
    up.commit(digest, data.len() as u64).await?;
    Ok(digest)
}

fn declined(r: &Result<Sha256Digest, StorageError>) -> bool {
    matches!(r, Err(StorageError::Refused(_)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_clients_send_never_takes_the_room_of_captures() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let s = store();
    let up = flaky(&s, true);
    let metrics = Arc::new(Metrics::default());
    // Ten objects: five for what clients send, two of those for one address.
    let cfg = ObjectSpoolConfig {
        source_share_percent: 40,
        ..spool(dir.path(), 10, SpoolFull::Refuse)
    };
    let sink = SpoolingObjectSink::open(cfg.clone(), up.clone(), metrics.clone(), env())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(put_body(&sink, b"a1", "192.0.2.1").await.is_ok());
    assert!(put_body(&sink, b"a2", "192.0.2.1").await.is_ok());
    assert!(declined(&put_body(&sink, b"a3", "192.0.2.1").await));
    // The same bytes again cost nothing, over budget or not.
    assert!(put_body(&sink, b"a1", "192.0.2.1").await.is_ok());
    assert_eq!(sink.stats().body_objects, 2);
    // Another client has its own budget, and an IPv6 /64 is one client.
    assert!(put_body(&sink, b"b1", "2001:db8:0:1::1").await.is_ok());
    assert!(put_body(&sink, b"b2", "2001:db8:0:1::2").await.is_ok());
    assert!(declined(&put_body(&sink, b"b3", "2001:db8:0:1::3").await));
    assert!(put_body(&sink, b"c1", "192.0.2.3").await.is_ok());
    // The share of all clients is full: nobody adds to it ...
    assert!(declined(&put_body(&sink, b"d1", "192.0.2.4").await));
    assert_eq!(sink.stats().body_objects, 5);
    // ... and captures and manifests still have their half.
    for i in 0..5 {
        assert!(put(&sink, format!("capture {i}").as_bytes()).await.is_ok());
    }
    assert!(put(&sink, b"one too many").await.is_err());
    assert!(metrics.objects_spool_refused.load(Ordering::SeqCst) >= 3);

    // What an earlier run left is still counted as what clients sent.
    sink.shutdown(Duration::ZERO).await;
    let sink =
        SpoolingObjectSink::open(cfg, up.clone(), metrics, env()).unwrap_or_else(|e| panic!("{e}"));
    let stats = sink.stats();
    assert_eq!((stats.objects, stats.body_objects), (10, 5));
    assert!(declined(&put_body(&sink, b"d1", "192.0.2.4").await));
    // Once the store has them, the room and every budget are free again.
    up.down.store(false, Ordering::SeqCst);
    eventually("spool drained", || sink.stats().objects == 0).await;
    assert_eq!(sink.stats().body_bytes, 0);
    assert!(put_body(&sink, b"a4", "192.0.2.1").await.is_ok());
    sink.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_oldest_drops_what_clients_sent_before_any_capture() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let s = store();
    let sink = SpoolingObjectSink::open(
        spool(dir.path(), 4, SpoolFull::DropOldest),
        flaky(&s, true),
        Arc::new(Metrics::default()),
        env(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let first = put(&sink, b"capture 1").await;
    let second = put(&sink, b"capture 2").await;
    assert!(first.is_ok() && second.is_ok());
    // Two of the four objects may be what clients sent: a third one takes the place of the
    // oldest of those, never of a capture. One address holds one of them at most.
    for (d, from) in [
        (&b"x"[..], "192.0.2.1"),
        (b"y", "192.0.2.2"),
        (b"z", "192.0.2.3"),
    ] {
        assert!(put_body(&sink, d, from).await.is_ok());
    }
    assert!(declined(&put_body(&sink, b"w", "192.0.2.3").await));
    let stats = sink.stats();
    assert_eq!((stats.objects, stats.body_objects), (4, 2));
    // A capture finds room among what clients sent.
    assert!(put(&sink, b"capture 3").await.is_ok());
    assert!(put(&sink, b"capture 4").await.is_ok());
    let stats = sink.stats();
    assert_eq!((stats.objects, stats.body_objects), (4, 0));
    sink.shutdown(Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn objects_left_at_shutdown_are_uploaded_after_the_next_start() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let s = store();
    let sink = SpoolingObjectSink::open(
        spool(dir.path(), 16, SpoolFull::Refuse),
        flaky(&s, true),
        Arc::new(Metrics::default()),
        env(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let a = put(&sink, b"left behind")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // An upload interrupted mid-write leaves a temporary file: removed at the next start.
    let mut half = sink.begin("x").await.unwrap_or_else(|e| panic!("{e}"));
    half.write(b"partial")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    std::mem::forget(half);
    sink.shutdown(Duration::from_millis(50)).await;
    drop(sink);

    let sink = SpoolingObjectSink::open(
        spool(dir.path(), 16, SpoolFull::Refuse),
        flaky(&s, false),
        Arc::new(Metrics::default()),
        env(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    eventually("leftover uploaded", || sink.stats().objects == 0).await;
    assert_eq!(in_store(&s, &a).await.as_deref(), Some(&b"left behind"[..]));
    let tmp = std::fs::read_dir(dir.path().join("tmp"))
        .map(|r| r.count())
        .unwrap_or(0);
    assert_eq!(tmp, 0);
    sink.shutdown(Duration::ZERO).await;
}

fn s3_config(dir: &std::path::Path) -> S3SinkConfig {
    let access = dir.join("s3-access");
    let secret = dir.join("s3-secret");
    std::fs::write(&access, format!("{ACCESS}\n")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&secret, format!("{SECRET}\n")).unwrap_or_else(|e| panic!("{e}"));
    S3SinkConfig {
        // Never contacted in these tests (the uploader is injected, or nothing is uploaded).
        endpoint: "http://127.0.0.1:9".into(),
        region: "us-east-1".into(),
        bucket: "rsh-captures".into(),
        key_prefix: String::new(),
        path_style: true,
        access_key_id_file: Some(access),
        secret_access_key_file: Some(secret),
        ca_file: None,
        expirable: false,
        request_timeout_ms: 1_000,
        spool: spool(&dir.join("object-spool"), 1_000, SpoolFull::Refuse),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_records_to_the_object_store_and_never_shows_the_credentials() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![fleet.decoy()]),
    );
    let mut config = base_config(dir.path(), &fleet);
    config.recorder.sink = RecorderSink::S3(Box::new(s3_config(dir.path())));

    // The configuration, its Debug form and `--check` never show a credential.
    let shown = format!("{config:?}");
    assert!(!shown.contains(SECRET) && !shown.contains(ACCESS));
    let report = rsh_farm::check::check(&config, env()).await;
    let text = serde_json::to_string(&report).unwrap_or_default();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(!text.contains(SECRET) && !text.contains(ACCESS));

    // A missing credential is a clear error that names the file, not a value.
    let mut broken = config.clone();
    if let RecorderSink::S3(s3) = &mut broken.recorder.sink {
        s3.secret_access_key_file = Some(dir.path().join("missing-secret"));
    }
    let report = rsh_farm::check::check(&broken, env()).await;
    assert!(
        report.errors.iter().any(|e| e.contains("missing-secret")),
        "{:?}",
        report.errors
    );

    // The node: recordings go through the spool to the store.
    let s = store();
    let up = flaky(&s, false);
    let mut options = NodeOptions::new(env());
    options.object_uploader = Some(up.clone());
    let publisher = Arc::new(TestPublisher::default());
    options.publisher = Some(publisher.clone());
    let node = Node::start(config.clone(), options)
        .await
        .unwrap_or_else(|e| panic!("node start: {e}"));
    let addr = node
        .bound(&rsh_farm::frontend::Endpoint::tcp(decoy_addr(DECOY_IP, 80)))
        .unwrap_or_else(|| panic!("bound"));
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    eventually("recording uploaded", || {
        let m = node.metrics_text();
        metric_value(&m, "objects_uploaded") >= 1
    })
    .await;
    let metrics = node.metrics_text();
    assert!(!metrics.contains(SECRET) && !metrics.contains(ACCESS));
    // The manifest named by the close event is in the store. The summary is published by the
    // session task, which may finish after the upload counter moved: wait for it.
    eventually("summary published", || {
        publisher.messages().iter().any(|m| {
            serde_json::from_slice::<serde_json::Value>(&m.payload)
                .ok()
                .is_some_and(|e| e.pointer("/rshoney/capture/manifest_sha256").is_some())
        })
    })
    .await;
    let summary = publisher
        .messages()
        .iter()
        .filter_map(|m| serde_json::from_slice::<serde_json::Value>(&m.payload).ok())
        .find(|e| e.pointer("/rshoney/capture/manifest_sha256").is_some())
        .unwrap_or_else(|| panic!("no summary with a manifest"));
    let hex = summary
        .pointer("/rshoney/capture/manifest_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let digest = rsh_core::digest::Sha256Digest::parse(&hex).unwrap_or_else(|e| panic!("{e:?}"));
    eventually("manifest stored", || {
        futures::executor::block_on(s.get(&digest))
            .ok()
            .flatten()
            .is_some()
    })
    .await;
    node.shutdown().await;
    for m in publisher.messages() {
        let p = String::from_utf8_lossy(&m.payload);
        assert!(
            !p.contains(SECRET) && !p.contains(ACCESS),
            "credential in an event"
        );
    }
}

#[test]
fn credentials_come_from_files_or_the_environment_and_errors_never_quote_them() {
    use rsh_farm::objects::{ENV_ACCESS_KEY_ID, ENV_SECRET_ACCESS_KEY, credential, s3_store};
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let mut cfg = s3_config(dir.path());
    let none = |_: &str| None::<String>;
    // From files (trimmed).
    let got = credential(
        cfg.access_key_id_file.as_deref(),
        ENV_ACCESS_KEY_ID,
        "access key id",
        &none,
    );
    assert_eq!(got.ok().as_deref(), Some(ACCESS));
    // From the environment when no file is configured.
    cfg.access_key_id_file = None;
    cfg.secret_access_key_file = None;
    let env_lookup = |k: &str| match k {
        ENV_ACCESS_KEY_ID => Some(ACCESS.to_owned()),
        ENV_SECRET_ACCESS_KEY => Some(SECRET.to_owned()),
        _ => None,
    };
    assert!(s3_store(&cfg, env(), &env_lookup).is_ok());
    // Missing: the error names the variable, never a value.
    let e = s3_store(&cfg, env(), &none)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(e.contains(ENV_ACCESS_KEY_ID), "{e}");
    // Empty file: an error, still without a value.
    let empty = dir.path().join("empty");
    std::fs::write(&empty, "  \n").unwrap_or_else(|e| panic!("{e}"));
    cfg.secret_access_key_file = Some(empty);
    let e = s3_store(&cfg, env(), &env_lookup)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(e.contains("empty") && !e.contains(ACCESS), "{e}");
    assert!(!format!("{cfg:?}").contains(ACCESS));
}
