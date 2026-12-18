//! Upload capture: a streaming sink trait for evidence, a hashing and capping wrapper the
//! engine always puts in front of it, and an in-memory sink.
//!
//! Every uploaded byte up to `limits.max_upload_bytes` reaches the sink as it arrives, and the
//! SHA-256 is computed over exactly what the sink received, whatever the sink implementation
//! does. The filesystem overlay receives the same bytes separately so the attacker can list
//! and fetch what they dropped.

use std::sync::{Arc, Mutex};

use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fs::WriteMode;

/// What is being uploaded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadInfo {
    /// Principal of the session.
    pub principal: String,
    /// Full path in the filesystem.
    pub path: String,
    /// The name argument exactly as sent (raw bytes).
    pub name_raw: Vec<u8>,
    /// STOR, APPE or STOU.
    pub mode: WriteMode,
    /// Restart offset.
    pub offset: u64,
}

/// How an upload ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadOutcome {
    /// Bytes received on the data connection.
    pub size: u64,
    /// Bytes handed to the sink (`size` capped).
    pub stored: u64,
    /// SHA-256 of the stored bytes, lower-case hex.
    pub sha256: String,
    /// The cap was reached.
    pub truncated: bool,
    /// The data connection ended normally.
    pub complete: bool,
}

/// Sink error. The transfer continues; the event records that storage failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("upload sink error: {0}")]
pub struct SinkError(pub String);

/// Receives one upload as a stream.
pub trait UploadWriter: Send {
    /// Appends a chunk.
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>>;
    /// Ends the upload.
    fn finish(self: Box<Self>, outcome: UploadOutcome)
    -> BoxFuture<'static, Result<(), SinkError>>;
}

/// Destination of uploaded files (the malware pipeline in production).
pub trait UploadSink: Send + Sync + 'static {
    /// Starts receiving an upload.
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        info: &'a UploadInfo,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>>;
}

/// The engine's wrapper: hashes, counts and caps whatever passes to the sink.
pub struct HashingUpload {
    writer: Option<Box<dyn UploadWriter>>,
    cap: u64,
    size: u64,
    stored: u64,
    hasher: Sha256,
    sink_failed: bool,
}

impl HashingUpload {
    /// Wraps `writer` (absent when the sink could not open) with a cap of `cap` bytes.
    pub fn new(writer: Option<Box<dyn UploadWriter>>, cap: u64) -> Self {
        Self {
            sink_failed: writer.is_none(),
            writer,
            cap,
            size: 0,
            stored: 0,
            hasher: Sha256::new(),
        }
    }

    /// Feeds a chunk; returns the part kept (within the cap).
    pub async fn write<'c>(&mut self, chunk: &'c [u8]) -> &'c [u8] {
        self.size = self.size.saturating_add(chunk.len() as u64);
        let room = self.cap.saturating_sub(self.stored);
        let take = usize::try_from(room.min(chunk.len() as u64)).unwrap_or(0);
        let part = chunk.get(..take).unwrap_or(&[]);
        if part.is_empty() {
            return part;
        }
        self.hasher.update(part);
        self.stored = self.stored.saturating_add(part.len() as u64);
        if !self.sink_failed
            && let Some(w) = self.writer.as_mut()
            && w.write(part).await.is_err()
        {
            self.sink_failed = true;
        }
        part
    }

    /// Whether the cap was passed.
    pub fn truncated(&self) -> bool {
        self.size > self.cap
    }

    /// Bytes received so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Ends the upload; returns the outcome and whether the sink stored it.
    pub async fn finish(self, complete: bool) -> (UploadOutcome, bool) {
        let outcome = UploadOutcome {
            size: self.size,
            stored: self.stored,
            sha256: hex::encode(self.hasher.finalize()),
            truncated: self.size > self.cap,
            complete,
        };
        let ok = match self.writer {
            Some(w) => w.finish(outcome.clone()).await.is_ok() && !self.sink_failed,
            None => false,
        };
        (outcome, ok)
    }
}

/// An upload kept by [`MemoryUploadSink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredUpload {
    /// The connection.
    pub conn: ConnInfo,
    /// What was uploaded.
    pub info: UploadInfo,
    /// Bytes received (may be shorter than `outcome.stored` once the sink budget is spent).
    pub data: Vec<u8>,
    /// How it ended.
    pub outcome: Option<UploadOutcome>,
}

/// Keeps uploads in memory, up to a total byte budget. For tests and small deployments.
#[derive(Clone, Debug)]
pub struct MemoryUploadSink {
    inner: Arc<Mutex<(Vec<StoredUpload>, u64)>>,
    budget: u64,
}

impl MemoryUploadSink {
    /// A sink keeping at most `budget` bytes in total.
    pub fn new(budget: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new((Vec::new(), 0))),
            budget,
        }
    }

    /// Uploads received so far.
    pub fn uploads(&self) -> Vec<StoredUpload> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .clone()
    }
}

struct MemoryWriter {
    inner: Arc<Mutex<(Vec<StoredUpload>, u64)>>,
    budget: u64,
    index: usize,
}

impl UploadWriter for MemoryWriter {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let room = self.budget.saturating_sub(g.1);
        let take = usize::try_from(room.min(chunk.len() as u64)).unwrap_or(0);
        g.1 = g.1.saturating_add(take as u64);
        if let Some(u) = g.0.get_mut(self.index) {
            u.data.extend_from_slice(chunk.get(..take).unwrap_or(&[]));
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn finish(
        self: Box<Self>,
        outcome: UploadOutcome,
    ) -> BoxFuture<'static, Result<(), SinkError>> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(u) = g.0.get_mut(self.index) {
            u.outcome = Some(outcome);
        }
        Box::pin(std::future::ready(Ok(())))
    }
}

impl UploadSink for MemoryUploadSink {
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        info: &'a UploadInfo,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.0.len() >= 10_000 {
            return Box::pin(std::future::ready(Err(SinkError(
                "too many uploads".into(),
            ))));
        }
        g.0.push(StoredUpload {
            conn: conn.clone(),
            info: info.clone(),
            data: Vec::new(),
            outcome: None,
        });
        let w = MemoryWriter {
            inner: Arc::clone(&self.inner),
            budget: self.budget,
            index: g.0.len() - 1,
        };
        Box::pin(std::future::ready(Ok(Box::new(w) as Box<dyn UploadWriter>)))
    }
}

/// A sink that drops everything (the hash is still computed by the engine).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullUploadSink;

struct NullWriter;

impl UploadWriter for NullWriter {
    fn write<'a>(&'a mut self, _chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn finish(self: Box<Self>, _o: UploadOutcome) -> BoxFuture<'static, Result<(), SinkError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

impl UploadSink for NullUploadSink {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _info: &'a UploadInfo,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>> {
        Box::pin(std::future::ready(Ok(
            Box::new(NullWriter) as Box<dyn UploadWriter>
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> UploadInfo {
        UploadInfo {
            principal: "p".into(),
            path: "/x".into(),
            name_raw: b"x".to_vec(),
            mode: WriteMode::Store,
            offset: 0,
        }
    }

    #[tokio::test]
    async fn hashes_exactly_what_is_stored_and_caps() {
        let sink = MemoryUploadSink::new(1 << 20);
        let conn = ConnInfo::for_test();
        let w = sink.open(&conn, &info()).await.unwrap();
        let mut h = HashingUpload::new(Some(w), 5);
        assert_eq!(h.write(b"abc").await, b"abc");
        assert_eq!(h.write(b"defgh").await, b"de");
        assert!(h.write(b"zz").await.is_empty());
        assert!(h.truncated());
        let (o, ok) = h.finish(true).await;
        assert!(ok);
        assert_eq!((o.size, o.stored, o.truncated), (10, 5, true));
        // sha256("abcde")
        assert_eq!(
            o.sha256,
            "36bbe50ed96841d10443bcb670d6554f0a34b761be67ec9c4a8ad2c0c44ca42c"
        );
        let up = sink.uploads();
        assert_eq!(up[0].data, b"abcde");
        assert_eq!(up[0].outcome.as_ref().unwrap().stored, 5);
    }

    #[tokio::test]
    async fn memory_sink_budget() {
        let sink = MemoryUploadSink::new(3);
        let conn = ConnInfo::for_test();
        let w = sink.open(&conn, &info()).await.unwrap();
        let mut h = HashingUpload::new(Some(w), 100);
        h.write(b"123456").await;
        let (o, _) = h.finish(true).await;
        assert_eq!(o.stored, 6);
        assert_eq!(sink.uploads()[0].data, b"123");
    }
}
