//! Recording storage in an S3-compatible object store, behind a bounded local spool.
//!
//! [`SpoolingObjectSink`] is the recorder's [`ObjectSink`] for `recorder.sink.kind: s3`.
//! Every object is first written to `<spool.dir>/tmp/`, then moved to `<spool.dir>/ready/<sha256>`
//! when the recorder commits it (`<sha256>.body` for what a client sent), and a background drainer uploads the ready objects, oldest
//! first, through an [`ObjectUploader`] (rsh-store's [`S3ObjectStore`] in production), which
//! verifies the digest. An object leaves the spool only once the store has it. While the store
//! is unreachable objects accumulate, within `spool.max_bytes` and `spool.max_objects`; when
//! the spool is full the configured policy applies (`refuse`: the new object is refused and
//! the recorder records the storage failure; `drop_oldest`: the oldest waiting objects are
//! deleted to make room), and both are counted. Objects left in the spool at shutdown are
//! uploaded after the next start.
//!
//! What clients send (bodies, files, stored requests) may only take `spool.body_share_percent`
//! of those two limits: the rest is for captures and manifests, which every session needs.
//! Within that share, one client address (an IPv6 /64) that already holds
//! `spool.source_share_percent` of it has its next object declined
//! ([`StorageError::Refused`]: a limit of that session, not a storage failure, so it does not
//! close the twin gate). Content-addressed: the same bytes waiting twice cost nothing.
//!
//! Credentials come from files named in the configuration, or from `RSH_S3_ACCESS_KEY_ID`
//! and `RSH_S3_SECRET_ACCESS_KEY`; they are read once at start and are never logged, put in
//! an event, a metric, an error message or `Debug` output. The endpoint comes only from the
//! configuration (or `RSH_S3_ENDPOINT`): nothing an attacker sends selects a destination.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_recorder::sink::CommitOutcome;
use rsh_recorder::{ObjectSink, ObjectUpload, Sha256Digest, StorageError};
use rsh_store::objects::{ByteStream, ObjectKind, ObjectStoreExt, PutOptions, S3ObjectStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::FarmError;
use crate::metrics::Metrics;

/// Environment variable holding the access key id when no file is configured.
pub const ENV_ACCESS_KEY_ID: &str = "RSH_S3_ACCESS_KEY_ID";
/// Environment variable holding the secret key when no file is configured.
pub const ENV_SECRET_ACCESS_KEY: &str = "RSH_S3_SECRET_ACCESS_KEY";
/// Largest credential file read.
const MAX_CREDENTIAL_BYTES: u64 = 4_096;
/// Largest CA bundle read.
const MAX_CA_BYTES: u64 = 1 << 20;
/// Read size when uploading from the spool.
const CHUNK: usize = 64 * 1024;

/// `recorder.sink` with `kind: s3`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3SinkConfig {
    /// Endpoint, `http://` or `https://` (`RSH_S3_ENDPOINT` overrides).
    pub endpoint: String,
    /// Region (`RSH_S3_REGION` overrides).
    #[serde(default = "d_region")]
    pub region: String,
    /// Bucket of recordings (captures, manifests, bodies the recorder stores).
    pub bucket: String,
    /// Prefix of every key.
    #[serde(default)]
    pub key_prefix: String,
    /// Path-style addressing.
    #[serde(default = "d_true")]
    pub path_style: bool,
    /// File holding the access key id (else `RSH_S3_ACCESS_KEY_ID`).
    #[serde(default)]
    pub access_key_id_file: Option<PathBuf>,
    /// File holding the secret key (else `RSH_S3_SECRET_ACCESS_KEY`).
    #[serde(default)]
    pub secret_access_key_file: Option<PathBuf>,
    /// Extra CA certificates (PEM) trusted for `https://`.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Tag uploaded objects for the captures bucket's expiry rule.
    #[serde(default)]
    pub expirable: bool,
    /// Per-request timeout, milliseconds.
    #[serde(default = "d_request_timeout")]
    pub request_timeout_ms: u64,
    /// The local spool.
    pub spool: ObjectSpoolConfig,
}

fn d_region() -> String {
    "us-east-1".into()
}
fn d_true() -> bool {
    true
}
fn d_request_timeout() -> u64 {
    60_000
}

/// The local spool in front of the object store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectSpoolConfig {
    /// Directory (created; `tmp/` and `ready/` inside).
    pub dir: PathBuf,
    /// Bytes waiting at most.
    #[serde(default = "d_spool_bytes")]
    pub max_bytes: u64,
    /// Objects waiting at most.
    #[serde(default = "d_spool_objects")]
    pub max_objects: usize,
    /// Share of `max_bytes` and of `max_objects`, in percent, that what clients send
    /// (bodies, files, stored requests) may take. The rest is for captures and manifests.
    #[serde(default = "d_body_share")]
    pub body_share_percent: u8,
    /// Share of the above, in percent, that one client address may hold waiting: past it,
    /// its next object is declined.
    #[serde(default = "d_source_share")]
    pub source_share_percent: u8,
    /// What happens to a new object when the spool is full.
    #[serde(default)]
    pub on_full: SpoolFull,
    /// First retry delay after a failed upload, milliseconds (doubles up to `retry_max_ms`).
    #[serde(default = "d_retry_initial")]
    pub retry_initial_ms: u64,
    /// Longest retry delay, milliseconds.
    #[serde(default = "d_retry_max")]
    pub retry_max_ms: u64,
}

fn d_spool_bytes() -> u64 {
    1 << 30
}
fn d_spool_objects() -> usize {
    100_000
}
fn d_body_share() -> u8 {
    50
}
fn d_source_share() -> u8 {
    10
}
fn d_retry_initial() -> u64 {
    500
}
fn d_retry_max() -> u64 {
    30_000
}

/// Spool-full policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpoolFull {
    /// Refuse the new object (the recorder records a storage failure).
    #[default]
    Refuse,
    /// Delete the oldest waiting objects to make room.
    DropOldest,
}

impl S3SinkConfig {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if !(self.endpoint.starts_with("https://") || self.endpoint.starts_with("http://")) {
            return Err("recorder.sink s3: endpoint must be http:// or https://".into());
        }
        if self.bucket.is_empty() {
            return Err("recorder.sink s3: bucket is required".into());
        }
        let s = &self.spool;
        if s.max_bytes == 0 || s.max_objects == 0 || s.retry_initial_ms == 0 || s.retry_max_ms == 0
        {
            return Err("recorder.sink s3: spool limits and retry delays must be positive".into());
        }
        if !(1..=100).contains(&s.body_share_percent)
            || !(1..=100).contains(&s.source_share_percent)
        {
            return Err("recorder.sink s3: spool shares are between 1 and 100 percent".into());
        }
        if self.request_timeout_ms == 0 {
            return Err("recorder.sink s3: request_timeout_ms must be positive".into());
        }
        Ok(())
    }
}

fn read_bounded(path: &Path, max: u64, what: &str) -> Result<Vec<u8>, FarmError> {
    let meta = std::fs::metadata(path).map_err(|e| {
        FarmError::Config(format!(
            "recorder.sink s3: cannot read the {what} file {}: {}",
            path.display(),
            e.kind()
        ))
    })?;
    if meta.len() > max {
        return Err(FarmError::Config(format!(
            "recorder.sink s3: the {what} file {} is larger than {max} bytes",
            path.display()
        )));
    }
    std::fs::read(path).map_err(|e| {
        FarmError::Config(format!(
            "recorder.sink s3: cannot read the {what} file {}: {}",
            path.display(),
            e.kind()
        ))
    })
}

/// One credential: from `file`, else from the environment variable `var` (looked up with
/// `lookup`). Errors name the file or variable, never the value.
pub fn credential(
    file: Option<&Path>,
    var: &str,
    what: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, FarmError> {
    let value = match file {
        Some(f) => {
            String::from_utf8(read_bounded(f, MAX_CREDENTIAL_BYTES, what)?).map_err(|_| {
                FarmError::Config(format!(
                    "recorder.sink s3: the {what} file {} is not UTF-8",
                    f.display()
                ))
            })?
        }
        None => lookup(var).ok_or_else(|| {
            FarmError::Config(format!(
                "recorder.sink s3: no {what}: set the {what} file in the configuration or {var}"
            ))
        })?,
    };
    let value = value.trim().to_owned();
    if value.is_empty() {
        return Err(FarmError::Config(format!(
            "recorder.sink s3: the {what} is empty"
        )));
    }
    Ok(value)
}

/// Builds the S3 client of `cfg` (credentials from files or `lookup`).
pub fn s3_store(
    cfg: &S3SinkConfig,
    env: Arc<dyn Env>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Arc<dyn ObjectStoreExt>, FarmError> {
    cfg.validate().map_err(FarmError::Config)?;
    let access = credential(
        cfg.access_key_id_file.as_deref(),
        ENV_ACCESS_KEY_ID,
        "access key id",
        lookup,
    )?;
    let secret = credential(
        cfg.secret_access_key_file.as_deref(),
        ENV_SECRET_ACCESS_KEY,
        "secret access key",
        lookup,
    )?;
    let ca_pem = match &cfg.ca_file {
        Some(f) => Some(
            String::from_utf8(read_bounded(f, MAX_CA_BYTES, "CA")?).map_err(|_| {
                FarmError::Config("recorder.sink s3: the CA file is not UTF-8".into())
            })?,
        ),
        None => None,
    };
    let s3 = rsh_store::config::S3Config {
        endpoint: cfg.endpoint.clone(),
        region: cfg.region.clone(),
        access_key_id: access,
        secret_access_key: rsh_store::config::Secret::new(secret),
        path_style: cfg.path_style,
        buckets: rsh_store::config::Buckets {
            captures: cfg.bucket.clone(),
            ..rsh_store::config::Buckets::default()
        },
        key_prefix: cfg.key_prefix.clone(),
        request_timeout_ms: cfg.request_timeout_ms,
        ca_pem,
        ..rsh_store::config::S3Config::default()
    };
    // The client's own errors may quote its configuration: report only that it failed.
    let store = S3ObjectStore::new(&s3, ObjectKind::Capture, env).map_err(|e| {
        FarmError::Config(format!(
            "recorder.sink s3: object store client not built ({})",
            store_error_kind(&e)
        ))
    })?;
    Ok(Arc::new(store))
}

fn store_error_kind(e: &rsh_store::StoreError) -> &'static str {
    use rsh_store::StoreError as E;
    match e {
        E::Unavailable(_) => "unavailable",
        E::Timeout(_) => "timeout",
        E::Rejected(_) => "rejected",
        E::Invalid(_) => "invalid settings",
        E::Integrity(_) => "integrity",
        _ => "error",
    }
}

/// Uploads one spooled object.
pub trait ObjectUploader: Send + Sync + 'static {
    /// Uploads `size` bytes read from `body`, whose SHA-256 is `digest`. Errors are short
    /// descriptions without secrets.
    fn upload(
        &self,
        digest: Sha256Digest,
        size: u64,
        body: ByteStream,
    ) -> BoxFuture<'_, Result<(), String>>;
}

/// [`ObjectUploader`] over an rsh-store object store (S3, or the in-memory double).
pub struct StoreUploader {
    store: Arc<dyn ObjectStoreExt>,
    expirable: bool,
}

impl std::fmt::Debug for StoreUploader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreUploader").finish_non_exhaustive()
    }
}

impl StoreUploader {
    /// An uploader over `store`.
    pub fn new(store: Arc<dyn ObjectStoreExt>, expirable: bool) -> Self {
        Self { store, expirable }
    }
}

impl ObjectUploader for StoreUploader {
    fn upload(
        &self,
        digest: Sha256Digest,
        _size: u64,
        body: ByteStream,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let opts = PutOptions {
                expected: Some(rsh_core::digest::Sha256Digest(digest.0)),
                expirable: self.expirable,
            };
            self.store
                .put_stream(body, opts)
                .await
                .map(|_| ())
                .map_err(|e| store_error_kind(&e).to_owned())
        })
    }
}

/// What an object holds, for the room it may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// What the recorder itself writes: captures, key logs, notes, manifests.
    Own,
    /// Bytes a client sent: its address, or `None` for an object left by an earlier run.
    Body(Option<IpAddr>),
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    digest: [u8; 32],
    size: u64,
    class: Class,
}

#[derive(Default)]
struct SpoolState {
    queue: VecDeque<Entry>,
    names: HashSet<[u8; 32]>,
    bytes: u64,
    uploading: Option<[u8; 32]>,
    body_bytes: u64,
    body_objects: usize,
    /// Bytes and objects waiting from each client address; an entry only while it holds some.
    sources: HashMap<IpAddr, (u64, usize)>,
}

impl SpoolState {
    fn push(&mut self, e: Entry) {
        self.bytes = self.bytes.saturating_add(e.size);
        if let Class::Body(from) = e.class {
            self.body_bytes = self.body_bytes.saturating_add(e.size);
            self.body_objects = self.body_objects.saturating_add(1);
            if let Some(ip) = from {
                let held = self.sources.entry(ip).or_default();
                held.0 = held.0.saturating_add(e.size);
                held.1 = held.1.saturating_add(1);
            }
        }
        self.names.insert(e.digest);
        self.queue.push_back(e);
    }

    fn remove(&mut self, i: usize) -> Option<Entry> {
        let e = self.queue.remove(i)?;
        self.bytes = self.bytes.saturating_sub(e.size);
        self.names.remove(&e.digest);
        if let Class::Body(from) = e.class {
            self.body_bytes = self.body_bytes.saturating_sub(e.size);
            self.body_objects = self.body_objects.saturating_sub(1);
            if let Some(ip) = from
                && let Some(held) = self.sources.get_mut(&ip)
            {
                held.0 = held.0.saturating_sub(e.size);
                held.1 = held.1.saturating_sub(1);
                if held.1 == 0 {
                    self.sources.remove(&ip);
                }
            }
        }
        Some(e)
    }

    /// The oldest object that is not being uploaded, a client's one when `bodies_only`.
    fn oldest(&self, bodies_only: bool) -> Option<usize> {
        self.queue.iter().position(|e| {
            Some(e.digest) != self.uploading && (!bodies_only || matches!(e.class, Class::Body(_)))
        })
    }
}

/// `percent` of `max`.
fn share(max: u64, percent: u8) -> u64 {
    u64::try_from(u128::from(max) * u128::from(percent.min(100)) / 100).unwrap_or(u64::MAX)
}

impl ObjectSpoolConfig {
    /// Bytes and objects what clients send may take.
    fn body_room(&self) -> (u64, u64) {
        (
            share(self.max_bytes, self.body_share_percent),
            share(
                u64::try_from(self.max_objects).unwrap_or(u64::MAX),
                self.body_share_percent,
            ),
        )
    }

    /// What one client address may hold before its next object is declined (never less
    /// than one object, so that a client with nothing waiting is served).
    fn source_room(&self) -> (u64, u64) {
        let (bytes, objects) = self.body_room();
        (
            share(bytes, self.source_share_percent).max(1),
            share(objects, self.source_share_percent).max(1),
        )
    }
}

/// The address a budget counts: an IPv4 address, or an IPv6 /64.
fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

struct SinkInner {
    cfg: ObjectSpoolConfig,
    uploader: Arc<dyn ObjectUploader>,
    state: Mutex<SpoolState>,
    notify: Notify,
    idle: Notify,
    metrics: Arc<Metrics>,
    env: Arc<dyn Env>,
    stop: CancellationToken,
}

/// Sizes of the spool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpoolStats {
    /// Objects waiting.
    pub objects: usize,
    /// Their bytes.
    pub bytes: u64,
    /// Of those objects, the ones holding what a client sent.
    pub body_objects: usize,
    /// Their bytes.
    pub body_bytes: u64,
}

/// The recorder's object sink for an S3-compatible store, behind a bounded local spool.
pub struct SpoolingObjectSink {
    inner: Arc<SinkInner>,
    drainer: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for SpoolingObjectSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpoolingObjectSink")
            .field("spool", &self.inner.cfg.dir)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

fn tmp_dir(dir: &Path) -> PathBuf {
    dir.join("tmp")
}

fn ready_dir(dir: &Path) -> PathBuf {
    dir.join("ready")
}

/// Suffix of a ready object holding what a client sent, so that a restart keeps counting
/// it as such.
const BODY_SUFFIX: &str = ".body";

fn ready_path(dir: &Path, digest: &[u8; 32], body: bool) -> PathBuf {
    let suffix = if body { BODY_SUFFIX } else { "" };
    ready_dir(dir).join(format!("{}{suffix}", hex::encode(digest)))
}

fn entry_path(dir: &Path, e: &Entry) -> PathBuf {
    ready_path(dir, &e.digest, matches!(e.class, Class::Body(_)))
}

impl SpoolingObjectSink {
    /// Opens the spool (keeping objects left by an earlier run, deleting unfinished ones)
    /// and starts the drainer.
    pub fn open(
        cfg: ObjectSpoolConfig,
        uploader: Arc<dyn ObjectUploader>,
        metrics: Arc<Metrics>,
        env: Arc<dyn Env>,
    ) -> Result<Arc<Self>, FarmError> {
        let tmp = tmp_dir(&cfg.dir);
        let ready = ready_dir(&cfg.dir);
        for d in [&tmp, &ready] {
            std::fs::create_dir_all(d).map_err(|e| FarmError::io(d, e))?;
        }
        if let Ok(rd) = std::fs::read_dir(&tmp) {
            for e in rd.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        let mut found: Vec<(std::time::SystemTime, Entry)> = Vec::new();
        let rd = std::fs::read_dir(&ready).map_err(|e| FarmError::io(&ready, e))?;
        for e in rd.flatten() {
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            let (name, class) = match name.strip_suffix(BODY_SUFFIX) {
                Some(n) => (n, Class::Body(None)),
                None => (name, Class::Own),
            };
            let Some(digest) = hex::decode(name)
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            else {
                continue;
            };
            let Ok(meta) = e.metadata() else { continue };
            let when = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            found.push((
                when,
                Entry {
                    digest,
                    size: meta.len(),
                    class,
                },
            ));
        }
        found.sort_by_key(|(t, _)| *t);
        let mut state = SpoolState::default();
        for (_, e) in found {
            state.push(e);
        }
        if !state.queue.is_empty() {
            tracing::info!(
                objects = state.queue.len(),
                bytes = state.bytes,
                "object spool holds objects from an earlier run"
            );
        }
        let inner = Arc::new(SinkInner {
            cfg,
            uploader,
            state: Mutex::new(state),
            notify: Notify::new(),
            idle: Notify::new(),
            metrics,
            env,
            stop: CancellationToken::new(),
        });
        let drainer = tokio::spawn(drain(inner.clone()));
        Ok(Arc::new(Self {
            inner,
            drainer: Mutex::new(Some(drainer)),
        }))
    }

    /// Sizes of the spool.
    pub fn stats(&self) -> SpoolStats {
        let st = self.inner.state.lock();
        SpoolStats {
            objects: st.queue.len(),
            bytes: st.bytes,
            body_objects: st.body_objects,
            body_bytes: st.body_bytes,
        }
    }

    /// Gives the drainer up to `grace` to empty the spool, then stops it. What is left is
    /// uploaded after the next start.
    pub async fn shutdown(&self, grace: Duration) {
        let deadline = tokio::time::Instant::now() + grace;
        loop {
            let idle = self.inner.idle.notified();
            if self.inner.state.lock().queue.is_empty() {
                break;
            }
            if tokio::time::timeout_at(deadline, idle).await.is_err() {
                break;
            }
        }
        self.inner.stop.cancel();
        let handle = self.drainer.lock().take();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    }
}

impl Drop for SpoolingObjectSink {
    fn drop(&mut self) {
        self.inner.stop.cancel();
    }
}

fn file_stream(file: tokio::fs::File) -> ByteStream {
    Box::pin(futures::stream::unfold(Some(file), |state| async move {
        let mut file = state?;
        let mut buf = vec![0u8; CHUNK];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(Bytes::from(buf)), Some(file)))
            }
            Err(e) => Some((
                Err(rsh_store::StoreError::Unavailable(format!(
                    "spool read: {}",
                    e.kind()
                ))),
                None,
            )),
        }
    }))
}

async fn drain(inner: Arc<SinkInner>) {
    let initial = Duration::from_millis(inner.cfg.retry_initial_ms.max(1));
    let max = Duration::from_millis(inner.cfg.retry_max_ms.max(1));
    let mut backoff = initial;
    loop {
        let next = {
            let mut st = inner.state.lock();
            let e = st.queue.front().copied();
            st.uploading = e.map(|e| e.digest);
            e
        };
        let Some(entry) = next else {
            inner.idle.notify_waiters();
            tokio::select! {
                () = inner.notify.notified() => continue,
                () = inner.stop.cancelled() => return,
            }
        };
        let path = entry_path(&inner.cfg.dir, &entry);
        let file = match tokio::fs::File::open(&path).await {
            Ok(f) => f,
            Err(_) => {
                // Gone (deleted outside the node): forget it.
                forget(&inner, &entry);
                continue;
            }
        };
        let result = tokio::select! {
            r = inner.uploader.upload(Sha256Digest(entry.digest), entry.size, file_stream(file)) => r,
            () = inner.stop.cancelled() => {
                inner.state.lock().uploading = None;
                return;
            }
        };
        match result {
            Ok(()) => {
                forget(&inner, &entry);
                let _ = tokio::fs::remove_file(&path).await;
                Metrics::inc(&inner.metrics.objects_uploaded);
                backoff = initial;
            }
            Err(e) => {
                inner.state.lock().uploading = None;
                Metrics::inc(&inner.metrics.objects_upload_failures);
                tracing::debug!(error = %e, "object upload failed; retrying");
                tokio::select! {
                    () = tokio::time::sleep(backoff) => {}
                    () = inner.stop.cancelled() => return,
                }
                backoff = backoff.saturating_mul(2).min(max);
            }
        }
    }
}

fn forget(inner: &SinkInner, entry: &Entry) {
    let mut st = inner.state.lock();
    if let Some(i) = st.queue.iter().position(|e| e.digest == entry.digest) {
        st.remove(i);
    }
    st.uploading = None;
}

struct SpoolUpload {
    inner: Arc<SinkInner>,
    path: PathBuf,
    file: Option<tokio::fs::File>,
    written: u64,
    class: Class,
}

impl SpoolingObjectSink {
    /// Read access to the objects of this sink: the spool's waiting objects first, then
    /// `store` (the object store behind the spool, when the caller has one). For the
    /// recorder's chain recovery at start-up.
    pub fn object_source(
        &self,
        store: Option<Arc<dyn ObjectStoreExt>>,
    ) -> Arc<dyn rsh_recorder::ObjectSource> {
        Arc::new(SpoolSource {
            dir: self.inner.cfg.dir.clone(),
            store,
        })
    }
}

/// [`rsh_recorder::ObjectSource`] over the spool and the store behind it.
struct SpoolSource {
    dir: PathBuf,
    store: Option<Arc<dyn ObjectStoreExt>>,
}

/// An object store stream read as bytes.
struct StreamRead {
    stream: ByteStream,
    current: Bytes,
}

impl tokio::io::AsyncRead for StreamRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use futures::StreamExt as _;
        use std::task::Poll;
        loop {
            if !self.current.is_empty() {
                let n = self.current.len().min(buf.remaining());
                let chunk = self.current.split_to(n);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match self.stream.poll_next_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(
                        store_error_kind(&e).to_owned(),
                    )));
                }
                Poll::Ready(Some(Ok(b))) => self.current = b,
            }
        }
    }
}

impl rsh_recorder::ObjectSource for SpoolSource {
    fn open<'a>(
        &'a self,
        digest: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<rsh_recorder::sink::ObjectReader>, StorageError>> {
        Box::pin(async move {
            for body in [false, true] {
                match tokio::fs::File::open(ready_path(&self.dir, &digest.0, body)).await {
                    Ok(f) => return Ok(Some(Box::new(f) as rsh_recorder::sink::ObjectReader)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(StorageError::Io(e)),
                }
            }
            let Some(store) = &self.store else {
                return Ok(None);
            };
            match store
                .get_stream(&rsh_core::digest::Sha256Digest(digest.0))
                .await
            {
                Ok(Some(stream)) => Ok(Some(Box::new(StreamRead {
                    stream,
                    current: Bytes::new(),
                })
                    as rsh_recorder::sink::ObjectReader)),
                Ok(None) => Ok(None),
                Err(e) => Err(StorageError::Backend(store_error_kind(&e).to_owned())),
            }
        })
    }
}

impl SpoolingObjectSink {
    async fn start(&self, class: Class) -> Result<Box<dyn ObjectUpload>, StorageError> {
        let name = hex::encode(rsh_base::random_array::<16>(self.inner.env.as_ref()));
        let path = tmp_dir(&self.inner.cfg.dir).join(format!("{name}.part"));
        let file = tokio::fs::File::create(&path).await?;
        Ok(Box::new(SpoolUpload {
            inner: self.inner.clone(),
            path,
            file: Some(file),
            written: 0,
            class,
        }))
    }
}

impl ObjectSink for SpoolingObjectSink {
    fn begin<'a>(
        &'a self,
        _media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        Box::pin(self.start(Class::Own))
    }

    fn begin_body<'a>(
        &'a self,
        _media_type: &'a str,
        from: IpAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        // Budgets are applied at commit, once the digest says whether the bytes are new.
        Box::pin(self.start(Class::Body(Some(source_of(from)))))
    }
}

/// Why a client's object of `size` bytes cannot be taken, whatever the policy does about old
/// ones: its address holds its budget already, or (under `refuse`) the share is full.
fn no_room(
    cfg: &ObjectSpoolConfig,
    st: &SpoolState,
    from: Option<IpAddr>,
    size: u64,
) -> Option<&'static str> {
    let (bytes, objects) = cfg.source_room();
    if let Some(held) = from.and_then(|ip| st.sources.get(&ip))
        && (held.0 >= bytes || u64::try_from(held.1).unwrap_or(u64::MAX) >= objects)
    {
        return Some("object spool: this client's budget is used up");
    }
    let (bytes, objects) = cfg.body_room();
    if size > bytes || objects == 0 {
        return Some("object spool: larger than the share for what clients send");
    }
    if cfg.on_full == SpoolFull::Refuse
        && (st.body_bytes.saturating_add(size) > bytes
            || u64::try_from(st.body_objects).unwrap_or(u64::MAX) >= objects)
    {
        return Some("object spool: the share for what clients send is full");
    }
    None
}

impl ObjectUpload for SpoolUpload {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let n = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            self.written = self.written.saturating_add(n);
            if matches!(self.class, Class::Body(_)) && self.written > self.inner.cfg.body_room().0 {
                return Err(StorageError::Refused(
                    "object spool: larger than the share for what clients send".into(),
                ));
            }
            if self.written > self.inner.cfg.max_bytes {
                return Err(StorageError::Backend(
                    "object larger than the object spool".into(),
                ));
            }
            let Some(f) = self.file.as_mut() else {
                return Err(StorageError::Backend("upload already finished".into()));
            };
            f.write_all(chunk).await?;
            Ok(())
        })
    }

    fn commit(
        mut self: Box<Self>,
        digest: Sha256Digest,
        size: u64,
    ) -> BoxFuture<'static, Result<CommitOutcome, StorageError>> {
        Box::pin(async move {
            if let Some(mut f) = self.file.take() {
                f.flush().await?;
                f.sync_all().await?;
            }
            let inner = self.inner.clone();
            let entry = Entry {
                digest: digest.0,
                size: size.max(self.written),
                class: self.class,
            };
            let outcome = admit(&inner, &self.path, entry);
            if outcome.is_err() || matches!(outcome, Ok(CommitOutcome { deduplicated: true })) {
                let _ = tokio::fs::remove_file(&self.path).await;
            }
            outcome
        })
    }

    fn abort(mut self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            drop(self.file.take());
            let _ = tokio::fs::remove_file(&self.path).await;
        })
    }
}

/// Moves a committed object into the queue, applying the spool limits.
fn admit(inner: &SinkInner, tmp: &Path, entry: Entry) -> Result<CommitOutcome, StorageError> {
    let cfg = &inner.cfg;
    let mut st = inner.state.lock();
    if st.names.contains(&entry.digest) {
        return Ok(CommitOutcome { deduplicated: true });
    }
    let drop_oldest = cfg.on_full == SpoolFull::DropOldest;
    let evict = |st: &mut SpoolState, bodies_only: bool| {
        let Some(e) = st.oldest(bodies_only).and_then(|i| st.remove(i)) else {
            return false;
        };
        let _ = std::fs::remove_file(entry_path(&cfg.dir, &e));
        Metrics::inc(&inner.metrics.objects_spool_evicted);
        true
    };
    if let Class::Body(from) = entry.class {
        if let Some(why) = no_room(cfg, &st, from, entry.size) {
            Metrics::inc(&inner.metrics.objects_spool_refused);
            return Err(StorageError::Refused(why.into()));
        }
        // Under `drop_oldest` a full share makes room among its own objects only.
        let (bytes, objects) = cfg.body_room();
        let fits = |st: &SpoolState| {
            u64::try_from(st.body_objects).unwrap_or(u64::MAX) < objects
                && st.body_bytes.saturating_add(entry.size) <= bytes
        };
        while drop_oldest && !fits(&st) && evict(&mut st, true) {}
        if !fits(&st) {
            Metrics::inc(&inner.metrics.objects_spool_refused);
            return Err(StorageError::Refused(
                "object spool: the share for what clients send is full".into(),
            ));
        }
    }
    let fits = |st: &SpoolState| {
        st.queue.len() < cfg.max_objects && st.bytes.saturating_add(entry.size) <= cfg.max_bytes
    };
    // What clients sent goes first; a client's object never pushes out a capture.
    while drop_oldest && !fits(&st) && evict(&mut st, true) {}
    while drop_oldest && entry.class == Class::Own && !fits(&st) && evict(&mut st, false) {}
    if !fits(&st) {
        Metrics::inc(&inner.metrics.objects_spool_refused);
        return Err(StorageError::Backend("object spool full".into()));
    }
    std::fs::rename(tmp, entry_path(&cfg.dir, &entry))?;
    st.push(entry);
    drop(st);
    Metrics::inc(&inner.metrics.objects_spooled);
    inner.notify.notify_one();
    Ok(CommitOutcome {
        deduplicated: false,
    })
}
