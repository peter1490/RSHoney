//! Object store against a real S3 service (the dev stack's RustFS image, in a throwaway
//! container). Skips when Docker or the image is missing.

mod common;
#[path = "../../rsh-core/tests/common/mod.rs"]
#[allow(dead_code, clippy::all)]
mod core_samples;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use parking_lot::Mutex;
use rsh_base::{Env, SystemEnv};
use rsh_core::Sha256Digest;
use rsh_core::ports::{ObjectStore, PortError};
use rsh_store::config::{ObjectLockConfig, ObjectLockMode, S3Config};
use rsh_store::conformance;
use rsh_store::conformance::objects::ObjectCaps;
use rsh_store::objects::{MAX_VERSIONS, ObjectKind, ObjectStoreExt, PutOptions, S3ObjectStore};
use rsh_store::observer::{Backend, StoreObserver};
use rsh_store::retention::RetentionPolicy;
use rsh_store::{Secret, StoreError};

use common::docker::{self, Container, RUSTFS_IMAGE};

const ACCESS: &str = "rsh-store-access";
const SECRET: &str = "rsh-store-secret-key";

type R<T> = Result<T, String>;

fn err<E: std::fmt::Display>(ctx: &str) -> impl FnOnce(E) -> String + '_ {
    move |e| format!("{ctx}: {e}")
}

fn config(port: u16) -> S3Config {
    S3Config {
        endpoint: format!("http://127.0.0.1:{port}"),
        access_key_id: ACCESS.into(),
        secret_access_key: Secret::new(SECRET),
        multipart_threshold: 6 << 20,
        part_size: 5 << 20,
        request_timeout_ms: 60_000,
        ..S3Config::default()
    }
}

fn env() -> Arc<dyn Env> {
    // Signing needs the real clock.
    Arc::new(SystemEnv::new())
}

fn store(cfg: &S3Config, kind: ObjectKind) -> R<S3ObjectStore> {
    S3ObjectStore::new(cfg, kind, env()).map_err(err("store"))
}

#[derive(Default)]
struct Ops(Mutex<Vec<&'static str>>);

impl StoreObserver for Ops {
    fn operation(&self, _: Backend, op: &'static str, _: Duration, _: bool) {
        self.0.lock().push(op);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_backend() {
    let container = match std::env::var("RSH_STORE_S3_CONTAINER") {
        Ok(spec) => Container::existing(&spec).expect("RSH_STORE_S3_CONTAINER=<name>:<port>"),
        Err(_) => match docker::start(
            "s3",
            RUSTFS_IMAGE,
            &[
                ("RUSTFS_ACCESS_KEY", ACCESS),
                ("RUSTFS_SECRET_KEY", SECRET),
                ("RUSTFS_REGION", "us-east-1"),
                ("RUSTFS_VOLUMES", "/data"),
                ("RUSTFS_ADDRESS", "0.0.0.0:9000"),
                ("RUSTFS_CONSOLE_ENABLE", "false"),
                ("RUSTFS_OBS_LOGGER_LEVEL", "warn"),
            ],
            &["--memory", "512m", "-v", "/data"],
            9000,
            &[],
        ) {
            Some(c) => c,
            None => return,
        },
    };
    let port = container.host_port;
    let probe = store(&config(port), ObjectKind::Capture).expect("store");
    let probe = &probe;
    // A starting server answers 503: wait until it says whether the bucket is there.
    let ready = docker::wait_until(Duration::from_secs(60), || async move {
        let h = probe.health().await;
        h.schema_current || h.detail.is_some_and(|d| d.ends_with("does not exist"))
    })
    .await;
    assert!(ready, "rustfs did not start:\n{}", docker::logs(&container));

    let steps = std::env::var("RSH_STORE_STEPS").ok();
    let wanted = |name: &str| {
        steps
            .as_deref()
            .is_none_or(|s| s.split(',').any(|x| x == name))
    };
    let mut failures = Vec::new();
    macro_rules! step {
        ($name:literal, $e:expr) => {{
            if wanted($name) {
                let t = Instant::now();
                match $e.await {
                    Ok(()) => eprintln!("ok   {} ({:?})", $name, t.elapsed()),
                    Err(e) => {
                        eprintln!("FAIL {}: {e}", $name);
                        failures.push(format!("{}: {e}", $name));
                    }
                }
            }
        }};
    }
    step!("buckets_and_health", buckets(port));
    step!("conformance", conformance_plain(port));
    step!("conformance_object_lock", conformance_locked(port));
    step!("multipart_used_for_large_objects", multipart(port));
    step!("hash_mismatch_detected", hash_mismatch(port));
    step!("lifecycle_from_retention", lifecycle(port));
    step!("versioned_purge", versioned_purge(port));
    step!("wrong_credentials", wrong_credentials(port));
    step!("offered_again_is_marked", offered_again(port));
    drop(container);
    assert!(
        failures.is_empty(),
        "{} step(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

async fn buckets(port: u16) -> R<()> {
    let cfg = config(port);
    for kind in ObjectKind::ALL {
        let s = store(&cfg, *kind)?;
        let h = s.health().await;
        if h.is_healthy() {
            return Err(format!("{kind}: healthy before the bucket exists"));
        }
        if !s.ensure_bucket().await.map_err(err("create"))? {
            return Err(format!("{kind}: bucket not reported as created"));
        }
        if s.ensure_bucket().await.map_err(err("create again"))? {
            return Err(format!("{kind}: second create reported as created"));
        }
        let h = s.health().await;
        if !h.is_healthy() {
            return Err(format!("{kind}: unhealthy: {h:?}"));
        }
    }
    Ok(())
}

async fn conformance_plain(port: u16) -> R<()> {
    let s = store(&config(port), ObjectKind::Artifact)?;
    s.ensure_bucket().await.map_err(err("bucket"))?;
    conformance::objects::run(
        &s,
        &SystemEnv::new(),
        ObjectCaps {
            legal_hold: false,
            large_object_bytes: 12 << 20,
        },
    )
    .await
    .map_err(|e| e.to_string())
}

async fn conformance_locked(port: u16) -> R<()> {
    let mut cfg = config(port);
    cfg.buckets.samples = "rsh-store-locked".into();
    cfg.object_lock = Some(ObjectLockConfig {
        mode: ObjectLockMode::Governance,
        retain_days: 1,
    });
    let s = store(&cfg, ObjectKind::Sample)?;
    s.ensure_bucket().await.map_err(err("bucket"))?;
    conformance::objects::run(
        &s,
        &SystemEnv::new(),
        ObjectCaps {
            legal_hold: true,
            large_object_bytes: 7 << 20,
        },
    )
    .await
    .map_err(|e| e.to_string())
}

async fn multipart(port: u16) -> R<()> {
    let ops = Arc::new(Ops::default());
    let s = store(&config(port), ObjectKind::Capture)?.with_observer(ops.clone());
    s.ensure_bucket().await.map_err(err("bucket"))?;
    let data: Bytes = (0..(13u32 << 20))
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect::<Vec<u8>>()
        .into();
    let stored = s.put(data.clone()).await.map_err(err("put"))?;
    let parts = ops.0.lock().iter().filter(|o| **o == "upload_part").count();
    if parts != 3 {
        return Err(format!("{parts} parts for 13 MiB with 5 MiB parts"));
    }
    let back = s
        .get(&stored.sha256)
        .await
        .map_err(err("get"))?
        .ok_or("missing")?;
    if back != data {
        return Err("multipart object differs".into());
    }
    // Streamed without a digest: staging upload, copy, staging deleted.
    ops.0.lock().clear();
    let other: Bytes = data.iter().map(|b| b ^ 0x5a).collect::<Vec<u8>>().into();
    let chunks: Vec<Result<Bytes, StoreError>> = other
        .chunks(1 << 20)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    let streamed = s
        .put_stream(futures::stream::iter(chunks).boxed(), PutOptions::default())
        .await
        .map_err(err("put_stream"))?;
    if streamed.sha256 != Sha256Digest::of(&other) {
        return Err("streamed digest".into());
    }
    let seen = ops.0.lock().clone();
    if !seen.contains(&"copy") || seen.iter().filter(|o| **o == "delete").count() != 1 {
        return Err(format!("expected staging copy and delete, saw {seen:?}"));
    }
    let staging = raw_list(port, "rsh-captures", "staging/").await?;
    if staging != 0 {
        return Err(format!("{staging} staging objects left"));
    }
    Ok(())
}

/// Lists keys under `prefix` with a raw client (not through the store).
async fn raw_list(port: u16, bucket: &str, prefix: &str) -> R<usize> {
    let (client, bucket, creds) = raw(port, bucket)?;
    let mut action = bucket.list_objects_v2(Some(&creds));
    action.with_prefix(prefix);
    let url = rusty_s3::S3Action::sign(&action, Duration::from_secs(60));
    let text = client
        .get(url)
        .send()
        .await
        .map_err(err("list"))?
        .text()
        .await
        .map_err(err("body"))?;
    let parsed = rusty_s3::actions::ListObjectsV2::parse_response(&text).map_err(err("parse"))?;
    Ok(parsed.contents.len())
}

fn raw(port: u16, bucket: &str) -> R<(reqwest::Client, rusty_s3::Bucket, rusty_s3::Credentials)> {
    #[allow(deprecated)]
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
    let client = reqwest::Client::builder().build().map_err(err("client"))?;
    let endpoint = url::Url::parse(&format!("http://127.0.0.1:{port}")).map_err(err("url"))?;
    let bucket = rusty_s3::Bucket::new(
        endpoint,
        rusty_s3::UrlStyle::Path,
        bucket.to_owned(),
        "us-east-1".to_owned(),
    )
    .map_err(err("bucket"))?;
    Ok((client, bucket, rusty_s3::Credentials::new(ACCESS, SECRET)))
}

async fn hash_mismatch(port: u16) -> R<()> {
    let s = store(&config(port), ObjectKind::Capture)?;
    s.ensure_bucket().await.map_err(err("bucket"))?;
    for size in [64usize, 7 << 20] {
        let data: Bytes = vec![0xA5; size].into();
        let stored = s.put(data.clone()).await.map_err(err("put"))?;
        // Overwrite the bytes under the same key, bypassing the store.
        let (client, bucket, creds) = raw(port, s.bucket_name())?;
        let key = s.key(&stored.sha256);
        let url = rusty_s3::S3Action::sign(
            &bucket.put_object(Some(&creds), &key),
            Duration::from_secs(60),
        );
        let mut tampered = data.to_vec();
        if let Some(b) = tampered.get_mut(size / 2) {
            *b ^= 1;
        }
        let resp = client
            .put(url)
            .body(tampered)
            .send()
            .await
            .map_err(err("raw put"))?;
        if !resp.status().is_success() {
            return Err(format!("raw put: {}", resp.status()));
        }
        match s.get(&stored.sha256).await {
            Err(PortError::Integrity(_)) => {}
            other => return Err(format!("get of tampered object ({size} B): {other:?}")),
        }
        let mut stream = s
            .get_stream(&stored.sha256)
            .await
            .map_err(err("get_stream"))?
            .ok_or("missing")?;
        let mut last = None;
        while let Some(item) = stream.next().await {
            last = Some(item.map(|b| b.len()));
        }
        if !matches!(last, Some(Err(StoreError::Integrity(_)))) {
            return Err(format!("stream of tampered object ended with {last:?}"));
        }
        // Rewriting through the store heals nothing silently: the size matches, so the
        // object is considered present, and reads keep failing until it is deleted.
        s.delete(&stored.sha256).await.map_err(err("delete"))?;
        s.put(data.clone()).await.map_err(err("re-put"))?;
        let back = s.get(&stored.sha256).await.map_err(err("get healed"))?;
        if back.as_ref() != Some(&data) {
            return Err("object not restored".into());
        }
    }
    Ok(())
}

async fn lifecycle(port: u16) -> R<()> {
    let s = store(&config(port), ObjectKind::Capture)?;
    s.ensure_bucket().await.map_err(err("bucket"))?;
    s.apply_lifecycle(&RetentionPolicy::default())
        .await
        .map_err(err("apply"))?;
    let xml = s
        .lifecycle_xml()
        .await
        .map_err(err("read"))?
        .ok_or("no lifecycle configuration")?;
    for id in ["rsh-abort-multipart", "rsh-staging"] {
        if !xml.contains(id) {
            return Err(format!("rule {id} missing from {xml}"));
        }
    }
    // Idempotent.
    s.apply_lifecycle(&RetentionPolicy::default())
        .await
        .map_err(err("apply again"))?;
    // What the server gives back reads as what was applied, and a changed period as drift.
    let drift = s
        .retention_drift(&RetentionPolicy::default())
        .await
        .map_err(err("drift"))?;
    if !drift.is_empty() {
        let xml = s.lifecycle_xml().await.map_err(err("read"))?;
        return Err(format!("applied rules read as drift {drift:?}: {xml:?}"));
    }
    let other = RetentionPolicy {
        captures_days: 45,
        staging_days: 2,
        objects_transition: None,
        ..RetentionPolicy::default()
    };
    if s.retention_drift(&other)
        .await
        .map_err(err("drift other"))?
        .len()
        != 3
    {
        return Err("a changed period is not told".into());
    }
    s.apply_retention(&other)
        .await
        .map_err(err("apply other"))?;
    let drift = s
        .retention_drift(&other)
        .await
        .map_err(err("drift after"))?;
    if !drift.is_empty() {
        return Err(format!("{drift:?}"));
    }
    Ok(())
}

/// Sends `n` plain deletes of `key`: in a versioned bucket each adds a delete marker.
async fn mark_deleted(cfg: &S3Config, key: &str, n: usize) -> R<()> {
    use rusty_s3::actions::S3Action as _;
    // An error says a provider is there already.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
    let url = cfg.endpoint.parse().map_err(err("endpoint"))?;
    let bucket = rusty_s3::Bucket::new(
        url,
        rusty_s3::UrlStyle::Path,
        cfg.buckets.artifacts.clone(),
        cfg.region.clone(),
    )
    .map_err(err("bucket url"))?;
    let credentials = rusty_s3::Credentials::new(ACCESS, SECRET);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(err("client"))?;
    // A small server answers 503 (SlowDown) when pressed: wait and send again, as the store
    // does for its own requests.
    let delete = |_| {
        let (client, bucket, credentials) = (&client, &bucket, &credentials);
        async move {
            let mut pause = Duration::from_millis(100);
            loop {
                let url = bucket
                    .delete_object(Some(credentials), key)
                    .sign(Duration::from_secs(900));
                let status = client
                    .delete(url)
                    .send()
                    .await
                    .map_err(err("delete"))?
                    .status();
                if status.is_success() {
                    return Ok(());
                }
                if status.as_u16() != 503 || pause > Duration::from_secs(10) {
                    return Err(format!("delete answered {status}"));
                }
                tokio::time::sleep(pause).await;
                pause *= 2;
            }
        }
    };
    let mut deletes = futures::stream::iter((0..n).map(delete)).buffer_unordered(8);
    while let Some(answer) = deletes.next().await {
        answer?;
    }
    Ok(())
}

/// A versioned bucket (object lock turns versioning on): a delete only hides the object,
/// `purge_versions` removes every version and marker, and neither a retention nor a legal hold
/// is bypassed.
async fn versioned_purge(port: u16) -> R<()> {
    let mut cfg = config(port);
    cfg.buckets.artifacts = "rsh-store-versioned".into();
    let plain = store(&cfg, ObjectKind::Artifact)?;
    cfg.object_lock = Some(ObjectLockConfig {
        mode: ObjectLockMode::Governance,
        retain_days: 1,
    });
    let locking = store(&cfg, ObjectKind::Artifact)?;
    locking.ensure_bucket().await.map_err(err("bucket"))?;

    // Written without a retention: two versions and the marker between them.
    let data = Bytes::from_static(b"erase me");
    let sha = plain.put(data.clone()).await.map_err(err("put"))?.sha256;
    let other = plain
        .put(Bytes::from_static(b"keep me"))
        .await
        .map_err(err("put other"))?
        .sha256;
    if !plain.delete(&sha).await.map_err(err("delete"))? {
        return Err("delete reported nothing".into());
    }
    if plain.head(&sha).await.map_err(err("head"))?.is_some() {
        return Err("still there after delete".into());
    }
    let kept = plain.versions(&sha).await.map_err(err("versions"))?;
    if kept.len() != 2 || !kept.iter().any(|v| v.delete_marker && v.is_latest) {
        return Err(format!(
            "a delete keeps the version under a marker: {kept:?}"
        ));
    }
    plain.put(data.clone()).await.map_err(err("put again"))?;
    let n = plain.versions(&sha).await.map_err(err("versions"))?.len();
    if n != 3 {
        return Err(format!("expected 3 versions, got {n}"));
    }
    let removed = plain.purge_versions(&sha).await.map_err(err("purge"))?;
    let left = plain.versions(&sha).await.map_err(err("versions"))?;
    if removed != 3 || !left.is_empty() {
        return Err(format!("removed {removed}, left {left:?}"));
    }
    if plain.purge_versions(&sha).await.map_err(err("again"))? != 0 {
        return Err("a second purge removed something".into());
    }
    if plain.head(&other).await.map_err(err("head"))?.is_none() {
        return Err("another object went too".into());
    }

    // More entries than one listing gives: the purge goes on round after round. The listing
    // size is lowered for that; RSH_STORE_S3_FULL_PURGE=1 keeps the default (10 000) and
    // writes more, which takes RustFS a long time (it rewrites the object's metadata, every
    // version in it, for each).
    let full = std::env::var_os("RSH_STORE_S3_FULL_PURGE").is_some();
    let listing = if full { MAX_VERSIONS } else { 10 };
    let bounded = plain.clone().with_versions_per_listing(listing);
    let entries = listing + 6;
    let many = plain
        .put(Bytes::from_static(b"deleted over and over"))
        .await
        .map_err(err("put many"))?
        .sha256;
    mark_deleted(&cfg, &plain.key(&many), entries - 1).await?;
    let listed = bounded
        .versions(&many)
        .await
        .map_err(err("versions"))?
        .len();
    if listed != listing {
        return Err(format!("{listed} of {entries} listed"));
    }
    let started = std::time::Instant::now();
    let removed = bounded
        .purge_versions(&many)
        .await
        .map_err(err("purge many"))?;
    println!(
        "versioned_purge: {removed} versions removed, {listing} listed at a time, in {:?}",
        started.elapsed()
    );
    let left = plain.versions(&many).await.map_err(err("versions"))?;
    if removed != entries as u64 || !left.is_empty() {
        return Err(format!("removed {removed}, left {}", left.len()));
    }

    // A legal hold, on the live version and under a delete marker.
    let held = plain
        .put(Bytes::from_static(b"held"))
        .await
        .map_err(err("put held"))?
        .sha256;
    plain
        .set_legal_hold(&held, true)
        .await
        .map_err(err("hold"))?;
    match locking.purge_versions(&held).await {
        Err(StoreError::Forbidden(_)) => {}
        other => return Err(format!("held, lock configured: {other:?}")),
    }
    match plain.purge_versions(&held).await {
        Err(StoreError::Forbidden(_)) => {}
        other => return Err(format!("held, the server's refusal: {other:?}")),
    }
    let url_still = plain.head(&held).await.map_err(err("head held"))?;
    if url_still.is_none() {
        return Err("a held object was removed".into());
    }

    // A retention that has not run out is not bypassed.
    let retained = locking
        .put(Bytes::from_static(b"retained"))
        .await
        .map_err(err("put retained"))?
        .sha256;
    match locking.purge_versions(&retained).await {
        Err(StoreError::Forbidden(_)) => {}
        other => return Err(format!("retained: {other:?}")),
    }
    if locking
        .head(&retained)
        .await
        .map_err(err("head"))?
        .is_none()
    {
        return Err("a retained object was removed".into());
    }
    Ok(())
}

async fn wrong_credentials(port: u16) -> R<()> {
    let mut cfg = config(port);
    cfg.secret_access_key = Secret::new("not-the-secret");
    let s = store(&cfg, ObjectKind::Capture)?;
    match s
        .put_with(Bytes::from_static(b"x"), PutOptions::default())
        .await
    {
        Err(StoreError::Forbidden(_)) => Ok(()),
        other => Err(format!("put with a wrong secret: {other:?}")),
    }
}

/// A capture offered again is marked, whichever way it was written, so that retention leaves
/// it; the mark is no object of the bucket and goes with the object.
async fn offered_again(port: u16) -> R<()> {
    for (bucket, locked) in [("rsh-store-seen", false), ("rsh-store-seen-locked", true)] {
        let mut cfg = config(port);
        cfg.buckets.captures = bucket.into();
        if locked {
            cfg.object_lock = Some(ObjectLockConfig {
                mode: ObjectLockMode::Governance,
                retain_days: 1,
            });
        }
        let s = store(&cfg, ObjectKind::Capture)?;
        s.ensure_bucket().await.map_err(err("bucket"))?;
        let small = Bytes::from_static(b"offered twice");
        let large = Bytes::from(vec![7u8; 7 << 20]);
        for (name, data) in [("small", small), ("multipart", large)] {
            let sha = Sha256Digest::of(&data);
            // As the farm uploads: a stream with the digest it must have.
            let opts = PutOptions {
                expected: Some(sha),
                ..PutOptions::default()
            };
            let body = || {
                let chunk = data.clone();
                futures::stream::once(async move { Ok::<_, StoreError>(chunk) }).boxed()
            };
            s.put_stream(body(), opts).await.map_err(err("put"))?;
            if s.seen_again(&sha).await.map_err(err("seen"))?.is_some() {
                return Err(format!("{name}: marked after one upload"));
            }
            s.put_stream(body(), opts).await.map_err(err("put again"))?;
            let first = s.seen_again(&sha).await.map_err(err("seen"))?;
            if first.is_none() {
                return Err(format!("{name}: not marked when offered again"));
            }
            // A mark of the last day is not written over: one second later it reads the same.
            tokio::time::sleep(Duration::from_millis(1100)).await;
            s.put_stream(body(), opts)
                .await
                .map_err(err("put a third time"))?;
            if s.seen_again(&sha).await.map_err(err("seen"))? != first {
                return Err(format!("{name}: a fresh mark was written again"));
            }
        }
        let listed = s.list(None, 100).await.map_err(err("list"))?;
        if listed.len() != 2 {
            return Err(format!("the marks are listed as objects: {listed:?}"));
        }
        if !locked {
            let sha = listed.first().ok_or("empty")?.sha256;
            s.delete(&sha).await.map_err(err("delete"))?;
            if s.seen_again(&sha).await.map_err(err("seen"))?.is_some() {
                return Err("the mark stays after its object".into());
            }
            let other = listed.last().ok_or("empty")?.sha256;
            s.purge_versions(&other).await.map_err(err("purge"))?;
            if s.seen_again(&other).await.map_err(err("seen"))?.is_some() {
                return Err("the mark stays after its object is purged".into());
            }
        }
    }
    Ok(())
}
