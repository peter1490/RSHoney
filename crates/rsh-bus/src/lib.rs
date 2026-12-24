//! `rsh-bus` — the transport between the honeyfarm and the data platform.
//!
//! The farm processes hostile input and holds as little authority as possible: it may only
//! *write* events. The data platform never connects towards the farm. This crate carries
//! opaque payloads (a subject, a few headers and bytes) and knows nothing about the event
//! schema.
//!
//! * [`Publisher`] / [`Consumer`] / [`KvStore`] — object-safe traits.
//! * [`memory::MemoryBus`] — in-memory backend with the same delivery semantics as JetStream.
//! * [`jetstream`] — NATS JetStream backend: a write-only [`jetstream::JetStreamPublisher`]
//!   and a privileged [`jetstream::JetStreamBus`] (provisioning, consumers, key-value).
//! * [`spool::SpoolingPublisher`] — store-and-forward: bounded memory queue, on-disk journal
//!   when the bus is unreachable or slow, ordered replay, explicit back-pressure.
//! * [`telemetry`] — health snapshot and typed events; [`telemetry::prometheus_text`] renders
//!   the snapshot in the Prometheus text exposition format.
#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod jetstream;
pub mod memory;
pub mod message;
pub mod spool;
pub mod subject;
pub mod telemetry;
pub mod traits;

pub use config::{
    ConsumerSpec, KvBucketSpec, ProvisionReport, StartTimeSpec, StorageKind, StreamSpec, Topology,
};
pub use error::BusError;
pub use message::{
    DeadLetterReason, Delivery, DeliveryParts, Headers, OutboundMessage, PublishAck, header,
};
pub use telemetry::{
    BusEvent, BusMetrics, BusObserver, DropReason, HealthSnapshot, Telemetry, prometheus_text,
};
pub use traits::{
    Attempt, ConnectionState, Consumer, ConsumerSource, KeyListing, KvEntry, KvEvent, KvSource,
    KvStore, Provisioner, Publisher,
};
