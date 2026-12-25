//! Outputs of the pipeline, behind traits.
//!
//! * [`EventStore`]: the normalised, enriched events (batched, idempotent by key).
//! * [`DerivedStore`]: derived records — sessions, visits, findings, token trips, credential
//!   records, quarantine records…
//! * [`DerivedPublisher`]: derived records marked `publish`, on the bus for live consumers.
//!
//! Every sink declares a [`SinkPolicy`] (batch size, longest wait before a partial batch is
//! written, retry backoff). A write that fails is retried with backoff for as long as it takes:
//! the pipeline stops consuming meanwhile (back-pressure through bounded queues) and never
//! drops a record. Writes must be idempotent by key: after a crash, the records written since
//! the last checkpoint are written again with the same keys.
//!
//! Implementations here: rsh-store ([`store`]: production), in-memory (tests), JSON lines
//! (development), bus publisher.

mod bus;
mod jsonl;
mod memory;
pub mod store;

use std::time::Duration;

use async_trait::async_trait;
use rsh_core::Event;
use serde::{Deserialize, Serialize};

use crate::records::Derived;

pub use bus::BusDerivedPublisher;
pub use jsonl::{JsonlDerivedStore, JsonlEventStore};
pub use memory::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, SinkControl};

/// A sink write failure. Always retried.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct SinkError(pub String);

/// Batching and retry of a sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SinkPolicy {
    /// Most records per write.
    pub max_batch: usize,
    /// Longest a record waits for its batch to fill, milliseconds.
    pub max_delay_ms: u64,
    /// First retry delay, milliseconds.
    pub retry_initial_ms: u64,
    /// Longest retry delay, milliseconds.
    pub retry_max_ms: u64,
}

impl Default for SinkPolicy {
    fn default() -> Self {
        Self {
            max_batch: 512,
            max_delay_ms: 200,
            retry_initial_ms: 50,
            retry_max_ms: 5_000,
        }
    }
}

impl SinkPolicy {
    /// Longest wait for a batch.
    pub fn max_delay(&self) -> Duration {
        Duration::from_millis(self.max_delay_ms)
    }

    /// Backoff before retry number `attempt` (from 1).
    pub fn backoff(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(20);
        let ms = self
            .retry_initial_ms
            .max(1)
            .saturating_mul(1u64 << shift)
            .min(self.retry_max_ms.max(1));
        Duration::from_millis(ms)
    }
}

/// An event as stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredEvent {
    /// Idempotency key (`evt:<id>:<digest>`).
    pub key: String,
    /// The event, with the pipeline block under `rshoney.pipeline`.
    pub event: Event,
    /// An earlier run of the pipeline may have written it already (its message came from the
    /// bus again): a store whose roll-ups count every write looks before writing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replayed: bool,
}

/// Where events go.
#[async_trait]
pub trait EventStore: Send + Sync {
    /// Name (metrics label).
    fn name(&self) -> &str;
    /// Batching and retry.
    fn policy(&self) -> SinkPolicy {
        SinkPolicy::default()
    }
    /// Writes a batch durably. Records whose key was already written are ignored.
    async fn write(&self, batch: &[StoredEvent]) -> Result<(), SinkError>;
    /// Makes everything written so far durable (called at each checkpoint).
    async fn flush(&self) -> Result<(), SinkError> {
        Ok(())
    }
}

/// Where derived records go.
#[async_trait]
pub trait DerivedStore: Send + Sync {
    /// Name (metrics label).
    fn name(&self) -> &str;
    /// Batching and retry.
    fn policy(&self) -> SinkPolicy {
        SinkPolicy::default()
    }
    /// Writes a batch durably. Records whose key was already written are ignored.
    async fn write(&self, batch: &[Derived]) -> Result<(), SinkError>;
    /// Makes everything written so far durable.
    async fn flush(&self) -> Result<(), SinkError> {
        Ok(())
    }
}

/// Where derived records marked `publish` go (the live feed).
#[async_trait]
pub trait DerivedPublisher: Send + Sync {
    /// Name (metrics label).
    fn name(&self) -> &str;
    /// Batching and retry.
    fn policy(&self) -> SinkPolicy {
        SinkPolicy {
            max_batch: 64,
            max_delay_ms: 50,
            ..SinkPolicy::default()
        }
    }
    /// Publishes a batch, each with its key as the bus idempotency key.
    async fn publish(&self, batch: &[Derived]) -> Result<(), SinkError>;
}

/// The set of outputs a pipeline writes to. Any of them may be absent (replay into chosen
/// sinks).
#[derive(Clone, Default)]
pub struct Sinks {
    /// Event store.
    pub events: Option<std::sync::Arc<dyn EventStore>>,
    /// Derived-records store.
    pub derived: Option<std::sync::Arc<dyn DerivedStore>>,
    /// Bus publisher.
    pub publisher: Option<std::sync::Arc<dyn DerivedPublisher>>,
}

impl std::fmt::Debug for Sinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sinks")
            .field("events", &self.events.as_ref().map(|s| s.name().to_owned()))
            .field(
                "derived",
                &self.derived.as_ref().map(|s| s.name().to_owned()),
            )
            .field(
                "publisher",
                &self.publisher.as_ref().map(|s| s.name().to_owned()),
            )
            .finish()
    }
}
