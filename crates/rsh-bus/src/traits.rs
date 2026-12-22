//! The object-safe traits every backend implements.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};

use crate::config::{ProvisionReport, StartTimeSpec, Topology};
use crate::error::BusError;
use crate::message::{Delivery, OutboundMessage, PublishAck};

/// Publishes messages and waits for the bus to persist them.
///
/// This is the only capability a farm node needs. Implementations must not require the
/// right to read, create or inspect streams.
#[async_trait]
pub trait Publisher: Send + Sync {
    /// Publishes `msg` and returns once the bus has stored it (or recognised a duplicate).
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError>;

    /// Whether the underlying connection is currently up. Backends without a connection
    /// return `true`.
    fn is_connected(&self) -> bool {
        true
    }
}

/// A handle on a durable pull consumer.
#[async_trait]
pub trait Consumer: Send + Sync {
    /// Returns up to `max_messages` messages, in stream order (redeliveries first).
    ///
    /// Returns as soon as at least one message is available, or with an empty batch once
    /// `max_wait` has elapsed. Messages that exceed the delivery limit are dead-lettered here
    /// and never returned.
    async fn fetch(
        &self,
        max_messages: usize,
        max_wait: Duration,
    ) -> Result<Vec<Delivery>, BusError>;

    /// Stream this consumer reads.
    fn stream(&self) -> &str;

    /// Durable name.
    fn name(&self) -> &str;
}

/// Binds to durable consumers that a [`Provisioner`] created.
#[async_trait]
pub trait ConsumerSource: Send + Sync {
    /// Binds to the durable consumer `name` on `stream`.
    async fn bind_consumer(&self, stream: &str, name: &str) -> Result<Arc<dyn Consumer>, BusError>;

    /// Creates an ephemeral consumer that starts at the first message stored at or after
    /// `spec.start` (no scan of older messages). Needs the right to create consumers on the
    /// stream. Backends without it return [`BusError::Unsupported`].
    async fn bind_from_time(&self, spec: &StartTimeSpec) -> Result<Arc<dyn Consumer>, BusError> {
        Err(BusError::Unsupported(format!(
            "start-time consumer on {}",
            spec.stream
        )))
    }
}

/// Creates or updates streams, consumers and buckets. Privileged: never given to the farm.
#[async_trait]
pub trait Provisioner: Send + Sync {
    /// Validates `topology` and applies it. Existing items are updated in place; nothing is
    /// deleted.
    async fn provision(&self, topology: &Topology) -> Result<ProvisionReport, BusError>;
}

/// One value in a key-value bucket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvEntry {
    /// Key.
    pub key: String,
    /// Value.
    pub value: Bytes,
    /// Revision of this value; increases with every write to the bucket.
    pub revision: u64,
}

/// Keys listed by [`KvStore::keys`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyListing {
    /// Live keys starting with the prefix, at most the limit, in no particular order.
    pub keys: Vec<String>,
    /// More matching keys exist than were returned.
    pub truncated: bool,
}

/// A change observed by [`KvStore::watch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvEvent {
    /// A value was written.
    Put(KvEntry),
    /// A key was deleted.
    Delete {
        /// Key.
        key: String,
        /// Revision of the delete.
        revision: u64,
    },
}

/// Whether the connection to the bus is up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    /// Connected.
    Connected,
    /// Not connected; the client is reconnecting.
    Disconnected,
}

/// A key-value store; the farm keeps per-actor state here.
///
/// TTLs have a granularity of one second; shorter or fractional TTLs are rounded up.
#[async_trait]
pub trait KvStore: Send + Sync {
    /// The current value of `key`, or `None` if absent, deleted or expired.
    async fn get(&self, key: &str) -> Result<Option<KvEntry>, BusError>;

    /// Writes `value` unconditionally, optionally expiring after `ttl`. Returns the new
    /// revision.
    async fn put(&self, key: &str, value: Bytes, ttl: Option<Duration>) -> Result<u64, BusError>;

    /// Writes `value` only if the current revision of `key` is `expected_revision`, or, when
    /// `expected_revision` is `None`, only if `key` is absent. Fails with
    /// [`BusError::KvConflict`] otherwise. Returns the new revision.
    async fn compare_and_set(
        &self,
        key: &str,
        value: Bytes,
        expected_revision: Option<u64>,
        ttl: Option<Duration>,
    ) -> Result<u64, BusError>;

    /// Deletes `key`. Deleting an absent key succeeds.
    async fn delete(&self, key: &str) -> Result<(), BusError>;

    /// Streams future changes to keys matching `pattern` (`*` one token, `>` the rest).
    /// Expiry of a TTL is not part of the contract: the in-memory store does not report it,
    /// JetStream may report it as a [`KvEvent::Delete`] (expiry marker). Do not rely on either.
    async fn watch(
        &self,
        pattern: &str,
    ) -> Result<BoxStream<'static, Result<KvEvent, BusError>>, BusError>;

    /// Up to `limit` live keys starting with `prefix` (empty: every key), in no particular
    /// order, and whether more exist. A store that cannot list keys answers
    /// [`BusError::Unsupported`] (the default). Listing may read the whole bucket: callers
    /// bound it with a timeout.
    async fn keys(&self, prefix: &str, limit: usize) -> Result<KeyListing, BusError> {
        let _ = (prefix, limit);
        Err(BusError::Unsupported("key listing".to_owned()))
    }

    /// The live keys starting with `prefix` that sort (by bytes) after `after` (`None`: from
    /// the first): the smallest `limit` of them, in ascending order, and whether more follow.
    /// A caller that passes the last key it got as the next `after` reaches every key, however
    /// small its `limit`. Listing may read the whole bucket, as [`KvStore::keys`] does; what it
    /// holds in memory is bounded by `limit`.
    async fn keys_after(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<KeyListing, BusError> {
        let _ = (prefix, after, limit);
        Err(BusError::Unsupported("key listing".to_owned()))
    }
}

/// Opens key-value buckets that a [`Provisioner`] created.
#[async_trait]
pub trait KvSource: Send + Sync {
    /// Opens `bucket`.
    async fn open_kv(&self, bucket: &str) -> Result<Arc<dyn KvStore>, BusError>;
}

/// Rounds a TTL up to whole seconds, at least one.
pub(crate) fn ttl_secs(ttl: Duration) -> u64 {
    let secs = ttl.as_secs();
    let secs = if ttl.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    };
    secs.max(1)
}
