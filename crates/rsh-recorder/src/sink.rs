//! Content-addressed object storage: the [`ObjectSink`] trait the recorder writes through, an
//! in-memory and a local-directory implementation, and [`ObjectWriter`], which streams an
//! object to a sink in bounded memory while hashing it.
//!
//! The recorder computes the SHA-256 of every object as it streams it and hands the digest to
//! the sink at commit; sinks store the object under that digest and deduplicate. An upload that
//! is neither committed nor aborted (task cancelled, process killed) never becomes visible
//! under a digest: the directory sink writes to a temporary file and renames it at commit.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWriteExt};

use crate::manifest::ChainHead;

/// A SHA-256 digest; serialised as 64 lower-case hex characters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    /// Digest of `data`.
    pub fn of(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }

    /// Lower-case hex form.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.to_hex())
    }
}

/// Error parsing a [`Sha256Digest`].
#[derive(Debug, thiserror::Error)]
#[error("invalid sha256 digest")]
pub struct DigestParseError;

impl FromStr for Sha256Digest {
    type Err = DigestParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(DigestParseError);
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).map_err(|_| DigestParseError)?;
        Ok(Self(out))
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Storage failure.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage backend error: {0}")]
    Backend(String),
    /// The sink declines this object under its own limits; nothing is broken. For a body or
    /// a file the recorder records a limit hit, not a storage failure.
    #[error("storage refused: {0}")]
    Refused(String),
}

/// Result of committing an upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitOutcome {
    /// The sink already held an object with this digest; the upload was discarded.
    pub deduplicated: bool,
}

/// Where the recorder writes objects. Implemented here for memory and a local directory;
/// integration crates add object stores.
pub trait ObjectSink: Send + Sync + 'static {
    /// Starts a new object. `media_type` is a hint (for example `application/vnd.tcpdump.pcap`).
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>>;

    /// Starts an object holding bytes a client sent (a body or a file), `from` its address.
    /// A sink that budgets these, so that one client cannot use the room of everybody's
    /// captures and manifests, answers [`StorageError::Refused`] past its budget. A sink
    /// that wraps another forwards this.
    fn begin_body<'a>(
        &'a self,
        media_type: &'a str,
        from: IpAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        let _ = from;
        self.begin(media_type)
    }

    /// Keeps `head` (the latest of its decoy) next to the objects, for a manifest the chain
    /// checkpoint could not record; [`ObjectSource::recorded_heads`] gives it back. A sink
    /// that cannot keep it does nothing, which is the default. A sink that wraps another
    /// forwards this.
    fn record_chain_head<'a>(
        &'a self,
        head: &'a ChainHead,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        let _ = head;
        Box::pin(async { Ok(()) })
    }
}

/// One object being written.
pub trait ObjectUpload: Send {
    /// Appends bytes.
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), StorageError>>;
    /// Makes the object durable and visible under `digest` (computed by the caller over exactly
    /// the bytes written). If an object with that digest exists, the upload is discarded.
    fn commit(
        self: Box<Self>,
        digest: Sha256Digest,
        size: u64,
    ) -> BoxFuture<'static, Result<CommitOutcome, StorageError>>;
    /// Discards the upload.
    fn abort(self: Box<Self>) -> BoxFuture<'static, ()>;
}

/// A readable object.
pub type ObjectReader = Box<dyn AsyncRead + Send + Unpin>;

/// Read access to stored objects, for verification and export.
pub trait ObjectSource: Send + Sync + 'static {
    /// Opens the object stored under `digest`, if any.
    fn open<'a>(
        &'a self,
        digest: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<ObjectReader>, StorageError>>;

    /// The heads kept by [`ObjectSink::record_chain_head`], at most `max` of them; none by
    /// default.
    fn recorded_heads(&self, max: usize) -> BoxFuture<'_, Result<Vec<ChainHead>, StorageError>> {
        let _ = max;
        Box::pin(async { Ok(Vec::new()) })
    }
}

// ---------------------------------------------------------------------------------------------
// In-memory sink
// ---------------------------------------------------------------------------------------------

/// Keeps objects in memory. For tests and small deployments.
#[derive(Clone, Debug, Default)]
pub struct MemorySink {
    objects: Arc<Mutex<HashMap<Sha256Digest, Bytes>>>,
    heads: Arc<Mutex<BTreeMap<String, ChainHead>>>,
}

impl MemorySink {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// The object stored under `digest`.
    pub fn get(&self, digest: &Sha256Digest) -> Option<Bytes> {
        self.objects.lock().get(digest).cloned()
    }

    /// Number of distinct objects.
    pub fn len(&self) -> usize {
        self.objects.lock().len()
    }

    /// Whether the sink is empty.
    pub fn is_empty(&self) -> bool {
        self.objects.lock().is_empty()
    }

    /// Replaces an object's bytes without changing its key (to test tamper detection).
    pub fn tamper(&self, digest: &Sha256Digest, bytes: Bytes) {
        self.objects.lock().insert(*digest, bytes);
    }

    /// Removes an object (to test deletion detection).
    pub fn remove(&self, digest: &Sha256Digest) -> Option<Bytes> {
        self.objects.lock().remove(digest)
    }
}

struct MemoryUpload {
    objects: Arc<Mutex<HashMap<Sha256Digest, Bytes>>>,
    buf: Vec<u8>,
}

impl ObjectSink for MemorySink {
    fn begin<'a>(
        &'a self,
        _media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        let up = MemoryUpload {
            objects: Arc::clone(&self.objects),
            buf: Vec::new(),
        };
        Box::pin(async move { Ok(Box::new(up) as Box<dyn ObjectUpload>) })
    }

    fn record_chain_head<'a>(
        &'a self,
        head: &'a ChainHead,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.heads
            .lock()
            .insert(head.decoy_id.clone(), head.clone());
        Box::pin(async { Ok(()) })
    }
}

impl ObjectUpload for MemoryUpload {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), StorageError>> {
        self.buf.extend_from_slice(chunk);
        Box::pin(async { Ok(()) })
    }

    fn commit(
        self: Box<Self>,
        digest: Sha256Digest,
        _size: u64,
    ) -> BoxFuture<'static, Result<CommitOutcome, StorageError>> {
        let this = *self;
        let outcome = match this.objects.lock().entry(digest) {
            std::collections::hash_map::Entry::Occupied(_) => CommitOutcome { deduplicated: true },
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(Bytes::from(this.buf));
                CommitOutcome {
                    deduplicated: false,
                }
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn abort(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

impl ObjectSource for MemorySink {
    fn open<'a>(
        &'a self,
        digest: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<ObjectReader>, StorageError>> {
        let found = self.get(digest);
        Box::pin(
            async move { Ok(found.map(|b| Box::new(std::io::Cursor::new(b)) as ObjectReader)) },
        )
    }

    fn recorded_heads(&self, max: usize) -> BoxFuture<'_, Result<Vec<ChainHead>, StorageError>> {
        let heads: Vec<ChainHead> = self.heads.lock().values().take(max).cloned().collect();
        Box::pin(async move { Ok(heads) })
    }
}

// ---------------------------------------------------------------------------------------------
// Local-directory sink
// ---------------------------------------------------------------------------------------------

/// Stores objects as files: `<root>/objects/sha256/<first two hex>/<hex>`, written through
/// `<root>/tmp/` and renamed into place at commit. Recorded chain heads are files
/// `<root>/chain-heads/<SHA-256 of the decoy id>.json`, replaced the same way. With `fsync`, the file is synced before the
/// rename and the directory holding it (and a newly created prefix directory's parent) after
/// it, so a committed object survives a crash.
#[derive(Clone, Debug)]
pub struct DirSink {
    root: PathBuf,
    fsync: bool,
    counter: Arc<AtomicU64>,
}

impl DirSink {
    /// Uses (and creates) `root`. With `fsync`, data is flushed to disk before the rename and
    /// the directory entries after it.
    pub async fn open(root: impl Into<PathBuf>, fsync: bool) -> Result<Self, StorageError> {
        let root = root.into();
        tokio::fs::create_dir_all(root.join("tmp")).await?;
        tokio::fs::create_dir_all(root.join("objects").join("sha256")).await?;
        Ok(Self {
            root,
            fsync,
            counter: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Path at which an object with `digest` is (or would be) stored.
    pub fn object_path(&self, digest: &Sha256Digest) -> PathBuf {
        let hex = digest.to_hex();
        let prefix = hex.get(..2).unwrap_or("00").to_owned();
        self.root
            .join("objects")
            .join("sha256")
            .join(prefix)
            .join(hex)
    }

    /// Root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    async fn write_head(&self, head: &ChainHead) -> Result<(), StorageError> {
        let dir = self.root.join("chain-heads");
        tokio::fs::create_dir_all(&dir).await?;
        let bytes = serde_json::to_vec(head)
            .map_err(|e| StorageError::Backend(format!("chain head encoding: {e}")))?;
        let name = Sha256Digest::of(head.decoy_id.as_bytes()).to_hex();
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .root
            .join("tmp")
            .join(format!("{}-{n}.head", std::process::id()));
        let mut file = tokio::fs::File::create(&tmp).await?;
        file.write_all(&bytes).await?;
        file.flush().await?;
        if self.fsync {
            file.sync_all().await?;
        }
        drop(file);
        tokio::fs::rename(&tmp, dir.join(format!("{name}.json"))).await?;
        if self.fsync {
            sync_dir(&dir).await?;
            sync_dir(&self.root).await?;
        }
        Ok(())
    }

    async fn read_heads(&self, max: usize) -> Result<Vec<ChainHead>, StorageError> {
        let mut entries = match tokio::fs::read_dir(self.root.join("chain-heads")).await {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StorageError::Io(e)),
        };
        let mut heads = Vec::new();
        while heads.len() < max
            && let Some(entry) = entries.next_entry().await?
        {
            let path = entry.path();
            if tokio::fs::metadata(&path).await?.len() > MAX_HEAD_FILE_BYTES {
                continue;
            }
            // A file that is not a head (a stray one) is passed over.
            if let Ok(head) = serde_json::from_slice::<ChainHead>(&tokio::fs::read(&path).await?) {
                heads.push(head);
            }
        }
        Ok(heads)
    }
}

/// Largest recorded chain head file read back.
const MAX_HEAD_FILE_BYTES: u64 = 64 * 1024;

struct DirUpload {
    file: Option<tokio::fs::File>,
    tmp: PathBuf,
    dest_for: Box<dyn Fn(&Sha256Digest) -> PathBuf + Send + Sync>,
    fsync: bool,
    finished: bool,
}

impl Drop for DirUpload {
    fn drop(&mut self) {
        if !self.finished {
            // Best effort: an abandoned upload must not linger; it is never visible anyway.
            drop(self.file.take());
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

impl ObjectSink for DirSink {
    fn begin<'a>(
        &'a self,
        _media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        Box::pin(async move {
            let pid = std::process::id();
            for _ in 0..16 {
                let n = self.counter.fetch_add(1, Ordering::Relaxed);
                let tmp = self.root.join("tmp").join(format!("{pid}-{n}.part"));
                match tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                    .await
                {
                    Ok(file) => {
                        let me = self.clone();
                        return Ok(Box::new(DirUpload {
                            file: Some(file),
                            tmp,
                            dest_for: Box::new(move |d| me.object_path(d)),
                            fsync: self.fsync,
                            finished: false,
                        }) as Box<dyn ObjectUpload>);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(StorageError::Io(e)),
                }
            }
            Err(StorageError::Backend(
                "could not allocate a temporary file".into(),
            ))
        })
    }

    fn record_chain_head<'a>(
        &'a self,
        head: &'a ChainHead,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(self.write_head(head))
    }
}

impl ObjectUpload for DirUpload {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            match self.file.as_mut() {
                Some(f) => f.write_all(chunk).await.map_err(StorageError::Io),
                None => Err(StorageError::Backend("upload already closed".into())),
            }
        })
    }

    fn commit(
        mut self: Box<Self>,
        digest: Sha256Digest,
        _size: u64,
    ) -> BoxFuture<'static, Result<CommitOutcome, StorageError>> {
        Box::pin(async move {
            let mut file = self
                .file
                .take()
                .ok_or_else(|| StorageError::Backend("upload already closed".into()))?;
            file.flush().await?;
            if self.fsync {
                file.sync_all().await?;
            }
            drop(file);
            let dest = (self.dest_for)(&digest);
            if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
                let _ = tokio::fs::remove_file(&self.tmp).await;
                self.finished = true;
                return Ok(CommitOutcome { deduplicated: true });
            }
            let mut new_dir = false;
            if let Some(parent) = dest.parent() {
                new_dir = !tokio::fs::try_exists(parent).await.unwrap_or(false);
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::rename(&self.tmp, &dest).await?;
            self.finished = true;
            if self.fsync
                && let Some(parent) = dest.parent()
            {
                sync_dir(parent).await?;
                if new_dir && let Some(grand) = parent.parent() {
                    sync_dir(grand).await?;
                }
            }
            Ok(CommitOutcome {
                deduplicated: false,
            })
        })
    }

    fn abort(mut self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            drop(self.file.take());
            let _ = tokio::fs::remove_file(&self.tmp).await;
            self.finished = true;
        })
    }
}

/// Makes a directory's entries durable (`fsync` on the directory). A no-op where directories
/// cannot be opened as files.
pub(crate) async fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let d = tokio::fs::File::open(dir).await?;
        d.sync_all().await?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

impl ObjectSource for DirSink {
    fn open<'a>(
        &'a self,
        digest: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<ObjectReader>, StorageError>> {
        Box::pin(async move {
            match tokio::fs::File::open(self.object_path(digest)).await {
                Ok(f) => Ok(Some(Box::new(f) as ObjectReader)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(StorageError::Io(e)),
            }
        })
    }

    fn recorded_heads(&self, max: usize) -> BoxFuture<'_, Result<Vec<ChainHead>, StorageError>> {
        Box::pin(self.read_heads(max))
    }
}

// ---------------------------------------------------------------------------------------------
// Hashing writer
// ---------------------------------------------------------------------------------------------

/// A stored object: its digest and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredObject {
    pub sha256: Sha256Digest,
    pub size: u64,
    /// The sink already had it.
    pub deduplicated: bool,
    /// More bytes were offered than the size limit allowed; only the first `size` are stored.
    pub truncated: bool,
    /// Bytes offered, stored or not.
    pub offered: u64,
}

/// Streams one object to a sink, hashing it, with a size limit past which bytes are counted
/// but not stored.
pub struct ObjectWriter {
    upload: Option<Box<dyn ObjectUpload>>,
    hasher: Sha256,
    size: u64,
    offered: u64,
    limit: u64,
}

impl ObjectWriter {
    /// Begins an object on `sink`.
    pub async fn begin(
        sink: &dyn ObjectSink,
        media_type: &str,
        limit: u64,
    ) -> Result<Self, StorageError> {
        Ok(Self::over(sink.begin(media_type).await?, limit))
    }

    /// Begins an object of bytes a client sent ([`ObjectSink::begin_body`]).
    pub async fn begin_body(
        sink: &dyn ObjectSink,
        media_type: &str,
        from: IpAddr,
        limit: u64,
    ) -> Result<Self, StorageError> {
        Ok(Self::over(sink.begin_body(media_type, from).await?, limit))
    }

    fn over(upload: Box<dyn ObjectUpload>, limit: u64) -> Self {
        Self {
            upload: Some(upload),
            hasher: Sha256::new(),
            size: 0,
            offered: 0,
            limit,
        }
    }

    /// Appends bytes; past the limit they are only counted.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), StorageError> {
        self.offered = self.offered.saturating_add(data.len() as u64);
        let room = self.limit.saturating_sub(self.size);
        let take = usize::try_from(room).unwrap_or(usize::MAX).min(data.len());
        let Some(part) = data.get(..take) else {
            return Ok(());
        };
        if part.is_empty() {
            return Ok(());
        }
        let up = self
            .upload
            .as_mut()
            .ok_or_else(|| StorageError::Backend("writer already closed".into()))?;
        up.write(part).await?;
        self.hasher.update(part);
        self.size = self.size.saturating_add(part.len() as u64);
        Ok(())
    }

    /// Whether bytes have been dropped because of the limit.
    pub fn truncated(&self) -> bool {
        self.offered > self.size
    }

    /// Bytes stored so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Bytes offered so far, stored or not.
    pub fn offered(&self) -> u64 {
        self.offered
    }

    /// Commits the object.
    pub async fn finish(mut self) -> Result<StoredObject, StorageError> {
        let up = self
            .upload
            .take()
            .ok_or_else(|| StorageError::Backend("writer already closed".into()))?;
        let digest = Sha256Digest(self.hasher.clone().finalize().into());
        let outcome = up.commit(digest, self.size).await?;
        Ok(StoredObject {
            sha256: digest,
            size: self.size,
            deduplicated: outcome.deduplicated,
            truncated: self.offered > self.size,
            offered: self.offered,
        })
    }

    /// Discards the object.
    pub async fn abort(mut self) {
        if let Some(up) = self.upload.take() {
            up.abort().await;
        }
    }
}

/// Re-hashes a stored object. Returns its digest and size, or `None` if it is missing.
pub async fn rehash(
    source: &dyn ObjectSource,
    digest: &Sha256Digest,
) -> Result<Option<(Sha256Digest, u64)>, StorageError> {
    use tokio::io::AsyncReadExt;
    let Some(mut r) = source.open(digest).await? else {
        return Ok(None);
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or(&[]));
        size = size.saturating_add(n as u64);
    }
    Ok(Some((Sha256Digest(h.finalize().into()), size)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_sink_dedups_and_limits() {
        let sink = MemorySink::new();
        let mut w = ObjectWriter::begin(&sink, "x", 4)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(w.write(b"abcdef").await.is_ok());
        let a = w.finish().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.size, 4);
        assert!(a.truncated);
        assert_eq!(a.offered, 6);
        assert_eq!(a.sha256, Sha256Digest::of(b"abcd"));
        let mut w = ObjectWriter::begin(&sink, "x", 100)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(w.write(b"abcd").await.is_ok());
        let b = w.finish().await.unwrap_or_else(|e| panic!("{e}"));
        assert!(b.deduplicated);
        assert_eq!(sink.len(), 1);
    }

    #[tokio::test]
    async fn dir_sink_round_trip_dedup_and_abandon() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sink = DirSink::open(dir.path(), false)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut w = ObjectWriter::begin(&sink, "x", 1 << 20)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(w.write(b"hello ").await.is_ok());
        assert!(w.write(b"world").await.is_ok());
        let a = w.finish().await.unwrap_or_else(|e| panic!("{e}"));
        assert!(!a.deduplicated);
        let back = rehash(&sink, &a.sha256)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back, Some((Sha256Digest::of(b"hello world"), 11)));
        let mut w = ObjectWriter::begin(&sink, "x", 1 << 20)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(w.write(b"hello world").await.is_ok());
        assert!(
            w.finish()
                .await
                .unwrap_or_else(|e| panic!("{e}"))
                .deduplicated
        );
        // An abandoned upload leaves nothing behind.
        let mut w = ObjectWriter::begin(&sink, "x", 1 << 20)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(w.write(b"partial").await.is_ok());
        drop(w);
        let leftovers = std::fs::read_dir(dir.path().join("tmp"))
            .map(|r| r.count())
            .unwrap_or(usize::MAX);
        assert_eq!(leftovers, 0);
        assert_eq!(
            rehash(&sink, &Sha256Digest::of(b"partial"))
                .await
                .ok()
                .flatten(),
            None
        );
    }

    #[test]
    fn digest_parse_is_strict() {
        assert!("ABCD".parse::<Sha256Digest>().is_err());
        let d = Sha256Digest::of(b"x");
        assert_eq!(d.to_hex().parse::<Sha256Digest>().ok(), Some(d));
        assert!(d.to_hex().to_uppercase().parse::<Sha256Digest>().is_err());
    }
}
