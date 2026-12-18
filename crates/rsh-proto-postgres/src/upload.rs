//! Data a client uploads (bulk-load and copy paths, large binary literals, long parameter data).
//!
//! The engine never writes anything to disk. It streams uploaded bytes to a caller-supplied
//! [`UploadSink`], hashes everything it receives (SHA-256 over the full stream, including bytes
//! past the cap) and stops handing bytes to the sink once the per-upload cap is reached.

use std::sync::{Arc, Mutex};

use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Where the uploaded bytes came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadOrigin {
    /// `COPY … FROM STDIN` data (PostgreSQL).
    CopyIn,
    /// A large binary literal inside a statement (hex, escaped bytea, base64 or hex decoders).
    StatementLiteral,
    /// An argument of a fast-path function call (PostgreSQL `lowrite`, for example).
    FunctionCall,
    /// A large parameter value bound to a prepared statement.
    BoundParameter,
    /// Long parameter data sent ahead of a prepared-statement execution (MySQL).
    LongData,
    /// File content a client sent unsolicited on the local-infile path (MySQL).
    LocalInfile,
    /// Client data of a `COPY BOTH` stream (standby status, feedback) (PostgreSQL).
    CopyBoth,
}

/// What the engine knows about an upload when it starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadMeta {
    /// Origin of the bytes.
    pub origin: UploadOrigin,
    /// Position of the upload in the connection, from 0.
    pub index: u32,
    /// The statement that carried or announced the upload, truncated.
    pub statement: Option<String>,
    /// A name the client gave (copy target, file name, parameter index…).
    pub label: Option<String>,
}

/// How an upload ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadOutcome {
    /// Bytes received, including those past the cap.
    pub size: u64,
    /// Bytes handed to the sink.
    pub stored: u64,
    /// Bytes were dropped because of the cap or a sink error.
    pub truncated: bool,
    /// Lower-case hex SHA-256 of all bytes received.
    pub sha256: String,
    /// The client finished the transfer normally (not cancelled or cut off).
    pub complete: bool,
}

/// Error from an upload sink. The engine records it and drops further bytes of that upload.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("upload sink: {0}")]
pub struct SinkError(pub String);

/// Destination of uploaded bytes.
pub trait UploadSink: Send + Sync + 'static {
    /// Starts an upload.
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        meta: &'a UploadMeta,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>>;
}

/// One upload in progress.
pub trait UploadWriter: Send {
    /// Appends a chunk.
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>>;
    /// Ends the upload.
    fn finish(self: Box<Self>, outcome: UploadOutcome)
    -> BoxFuture<'static, Result<(), SinkError>>;
}

/// A sink that discards everything (hashes are still computed by the engine).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullUploadSink;

struct NullWriter;

impl UploadWriter for NullWriter {
    fn write<'a>(&'a mut self, _chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }
    fn finish(self: Box<Self>, _o: UploadOutcome) -> BoxFuture<'static, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }
}

impl UploadSink for NullUploadSink {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _meta: &'a UploadMeta,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>> {
        Box::pin(async { Ok(Box::new(NullWriter) as Box<dyn UploadWriter>) })
    }
}

/// An upload kept by [`MemoryUploadSink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredUpload {
    /// What the engine said at the start.
    pub meta: UploadMeta,
    /// Bytes received by the sink.
    pub data: Vec<u8>,
    /// Outcome, once finished.
    pub outcome: Option<UploadOutcome>,
}

/// Keeps uploads in memory, up to `capacity` bytes in total. For tests and small deployments.
#[derive(Clone, Debug)]
pub struct MemoryUploadSink {
    inner: Arc<Mutex<Vec<StoredUpload>>>,
    capacity: usize,
}

impl MemoryUploadSink {
    /// A sink keeping at most `capacity` bytes over all uploads.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Vec::new())),
            capacity,
        }
    }

    /// Uploads received so far.
    pub fn uploads(&self) -> Vec<StoredUpload> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

struct MemoryWriter {
    inner: Arc<Mutex<Vec<StoredUpload>>>,
    index: usize,
    capacity: usize,
}

impl MemoryWriter {
    fn with<R>(&self, f: impl FnOnce(&mut Vec<StoredUpload>) -> R) -> R {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }
}

impl UploadWriter for MemoryWriter {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        let r = self.with(|v| {
            let total: usize = v.iter().map(|u| u.data.len()).sum();
            if total.saturating_add(chunk.len()) > self.capacity {
                return Err(SinkError("memory sink full".into()));
            }
            if let Some(u) = v.get_mut(self.index) {
                u.data.extend_from_slice(chunk);
            }
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn finish(
        self: Box<Self>,
        outcome: UploadOutcome,
    ) -> BoxFuture<'static, Result<(), SinkError>> {
        self.with(|v| {
            if let Some(u) = v.get_mut(self.index) {
                u.outcome = Some(outcome);
            }
        });
        Box::pin(async { Ok(()) })
    }
}

impl UploadSink for MemoryUploadSink {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        meta: &'a UploadMeta,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>> {
        let index = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.push(StoredUpload {
                meta: meta.clone(),
                data: Vec::new(),
                outcome: None,
            });
            g.len() - 1
        };
        let w = MemoryWriter {
            inner: self.inner.clone(),
            index,
            capacity: self.capacity,
        };
        Box::pin(async move { Ok(Box::new(w) as Box<dyn UploadWriter>) })
    }
}

/// Engine-side state of one upload: hashing, cap, sink errors.
pub(crate) struct UploadStream {
    writer: Option<Box<dyn UploadWriter>>,
    hasher: Sha256,
    size: u64,
    stored: u64,
    cap: u64,
    truncated: bool,
    pub(crate) sink_error: Option<String>,
}

impl UploadStream {
    /// Opens an upload on `sink`. A sink error is remembered; bytes are still hashed.
    pub(crate) async fn open(
        sink: &dyn UploadSink,
        conn: &ConnInfo,
        meta: &UploadMeta,
        cap: u64,
    ) -> Self {
        let (writer, sink_error) = match sink.open(conn, meta).await {
            Ok(w) => (Some(w), None),
            Err(e) => (None, Some(e.0)),
        };
        Self {
            writer,
            hasher: Sha256::new(),
            size: 0,
            stored: 0,
            cap,
            truncated: false,
            sink_error,
        }
    }

    /// Feeds bytes.
    pub(crate) async fn write(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
        self.size = self.size.saturating_add(chunk.len() as u64);
        let room = self.cap.saturating_sub(self.stored);
        let take = usize::try_from(room).unwrap_or(usize::MAX).min(chunk.len());
        if take < chunk.len() {
            self.truncated = true;
        }
        if take == 0 {
            return;
        }
        let part = chunk.get(..take).unwrap_or_default();
        if let Some(w) = self.writer.as_mut() {
            match w.write(part).await {
                Ok(()) => self.stored = self.stored.saturating_add(take as u64),
                Err(e) => {
                    self.sink_error = Some(e.0);
                    self.truncated = true;
                    self.writer = None;
                }
            }
        } else {
            self.truncated = true;
        }
    }

    /// Ends the upload and returns its outcome.
    pub(crate) async fn finish(mut self, complete: bool) -> UploadOutcome {
        let outcome = UploadOutcome {
            size: self.size,
            stored: self.stored,
            truncated: self.truncated,
            sha256: hex::encode(self.hasher.finalize()),
            complete,
        };
        if let Some(w) = self.writer.take()
            && let Err(e) = w.finish(outcome.clone()).await
        {
            self.sink_error = Some(e.0);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn caps_and_hashes_everything() {
        let sink = MemoryUploadSink::new(1 << 20);
        let meta = UploadMeta {
            origin: UploadOrigin::CopyIn,
            index: 0,
            statement: None,
            label: None,
        };
        let mut s = UploadStream::open(&sink, &ConnInfo::for_test(), &meta, 5).await;
        s.write(b"abc").await;
        s.write(b"defg").await;
        let o = s.finish(true).await;
        assert_eq!(o.size, 7);
        assert_eq!(o.stored, 5);
        assert!(o.truncated);
        // sha256("abcdefg")
        assert_eq!(
            o.sha256,
            "7d1a54127b222502f5b79b5fb0803061152a44f92b37e23c6527baf665d4da9a"
        );
        let ups = sink.uploads();
        assert_eq!(ups[0].data, b"abcde");
        assert_eq!(ups[0].outcome.as_ref().map(|o| o.size), Some(7));
    }

    #[tokio::test]
    async fn memory_sink_capacity_error_truncates() {
        let sink = MemoryUploadSink::new(2);
        let meta = UploadMeta {
            origin: UploadOrigin::LongData,
            index: 0,
            statement: None,
            label: None,
        };
        let mut s = UploadStream::open(&sink, &ConnInfo::for_test(), &meta, 100).await;
        s.write(b"abc").await;
        assert!(s.sink_error.is_some());
        let o = s.finish(true).await;
        assert!(o.truncated);
        assert_eq!(o.stored, 0);
    }
}
