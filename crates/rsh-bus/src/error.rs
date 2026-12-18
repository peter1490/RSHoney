//! Error type shared by every part of the crate.

use thiserror::Error;

/// Errors returned by publishers, consumers, provisioning, key-value stores and the spool.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BusError {
    /// A subject or subject pattern is not valid.
    #[error("invalid subject {0:?}")]
    InvalidSubject(String),
    /// A header name or value is not valid on the wire.
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    /// A stream, consumer or bucket name is not valid.
    #[error("invalid name {0:?}")]
    InvalidName(String),
    /// A key-value key or key pattern is not valid.
    #[error("invalid key {0:?}")]
    InvalidKey(String),
    /// A declarative configuration is inconsistent.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// A message or value exceeds a configured limit.
    #[error("message too large: {size} bytes, limit {limit}")]
    TooLarge {
        /// Size of the rejected item, in bytes.
        size: usize,
        /// The limit, in bytes: the stream's or bucket's configured limit, or the server's
        /// largest payload as announced on connection (0 only when neither is known).
        limit: usize,
    },
    /// No stream captures the subject (or, on JetStream, nobody answered the publish).
    #[error("no stream accepts subject {0:?}")]
    NoStream(String),
    /// The named stream does not exist.
    #[error("stream {0:?} not found")]
    StreamNotFound(String),
    /// The named durable consumer does not exist.
    #[error("consumer {0:?} not found")]
    ConsumerNotFound(String),
    /// The named key-value bucket does not exist.
    #[error("bucket {0:?} not found")]
    BucketNotFound(String),
    /// A compare-and-set precondition failed.
    #[error("key-value conflict on {0:?}")]
    KvConflict(String),
    /// A per-key TTL was requested on a bucket that does not allow it.
    #[error("per-key TTL is not enabled on bucket {0:?}")]
    TtlNotEnabled(String),
    /// The credential in use is not allowed to perform the operation.
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// The operation did not complete in time.
    #[error("timed out: {0}")]
    Timeout(String),
    /// The connection to the bus is down.
    #[error("not connected to the bus")]
    Disconnected,
    /// The component was shut down.
    #[error("closed")]
    Closed,
    /// A key-value watch fell behind and lost events.
    #[error("watch lagged, {0} events lost")]
    WatchLagged(u64),
    /// The on-disk spool failed.
    #[error("spool: {0}")]
    Spool(String),
    /// I/O error from the spool.
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    /// Any other error reported by the backend.
    #[error("backend: {0}")]
    Backend(String),
    /// The backend does not offer the operation.
    #[error("unsupported: {0}")]
    Unsupported(String),
}

impl BusError {
    /// Whether retrying the same operation later can succeed.
    ///
    /// The spool uses this to decide between keeping a message for replay (transient) and
    /// dropping it with a counter (permanent, e.g. a payload the server will never accept).
    pub fn is_transient(&self) -> bool {
        match self {
            BusError::NoStream(_)
            | BusError::Timeout(_)
            | BusError::Disconnected
            | BusError::PermissionDenied(_)
            | BusError::Io(_)
            | BusError::Spool(_)
            | BusError::Backend(_)
            | BusError::StreamNotFound(_) => true,
            BusError::InvalidSubject(_)
            | BusError::InvalidHeader(_)
            | BusError::InvalidName(_)
            | BusError::InvalidKey(_)
            | BusError::InvalidConfig(_)
            | BusError::TooLarge { .. }
            | BusError::ConsumerNotFound(_)
            | BusError::BucketNotFound(_)
            | BusError::KvConflict(_)
            | BusError::TtlNotEnabled(_)
            | BusError::Closed
            | BusError::WatchLagged(_)
            | BusError::Unsupported(_) => false,
        }
    }
}
