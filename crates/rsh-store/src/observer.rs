//! Metrics hooks. The stores call an [`StoreObserver`] around every backend operation; a
//! binary adapts it to Prometheus or OpenTelemetry. Every method has an empty default.

use std::time::Duration;

/// Which backend an operation went to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Backend {
    /// Events store.
    ClickHouse,
    /// State store.
    Postgres,
    /// Object store.
    S3,
    /// An in-memory double.
    Memory,
}

impl Backend {
    /// Stable lower-case name, for metric labels.
    pub fn as_str(self) -> &'static str {
        match self {
            Backend::ClickHouse => "clickhouse",
            Backend::Postgres => "postgres",
            Backend::S3 => "s3",
            Backend::Memory => "memory",
        }
    }
}

/// Receives measurements. Implementations must be cheap and must not block.
pub trait StoreObserver: Send + Sync + 'static {
    /// One backend operation finished. `op` is a stable name (`search`, `insert`, `put`…).
    fn operation(&self, backend: Backend, op: &'static str, elapsed: Duration, ok: bool) {
        let _ = (backend, op, elapsed, ok);
    }
    /// Rows written by one insert.
    fn rows_written(&self, backend: Backend, rows: u64, bytes: u64) {
        let _ = (backend, rows, bytes);
    }
    /// Rows returned by one query.
    fn rows_read(&self, backend: Backend, op: &'static str, rows: u64) {
        let _ = (backend, op, rows);
    }
    /// A retryable failure that will be retried (`attempt` starts at 1).
    fn retry(&self, backend: Backend, op: &'static str, attempt: u32) {
        let _ = (backend, op, attempt);
    }
    /// Depth of the ingestion queue, sampled when a batch is cut.
    fn ingest_queue_depth(&self, depth: usize) {
        let _ = depth;
    }
    /// Events the ingester gave up on.
    fn ingest_rejected(&self, events: u64, permanent: bool) {
        let _ = (events, permanent);
    }
}

/// Observer that records nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopObserver;

impl StoreObserver for NoopObserver {}
