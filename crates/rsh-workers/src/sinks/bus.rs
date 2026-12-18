//! Publishes derived records on the bus for live consumers.

use std::sync::Arc;

use async_trait::async_trait;
use rsh_bus::{OutboundMessage, Publisher};

use super::{DerivedPublisher, SinkError, SinkPolicy};
use crate::records::Derived;

/// Publishes each record to `<prefix>.<kind suffix>` (for example
/// `rsh.derived.session.closed`) with its key as `Nats-Msg-Id`, so a republication after a
/// restart is dropped by the bus within its duplicate window. Consumers that need exactly-once
/// beyond that window deduplicate on the key (also in the payload).
pub struct BusDerivedPublisher {
    publisher: Arc<dyn Publisher>,
    prefix: String,
    producer_id: String,
    policy: SinkPolicy,
}

impl std::fmt::Debug for BusDerivedPublisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusDerivedPublisher")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl BusDerivedPublisher {
    /// A publisher under `prefix` (default `rsh.derived`).
    pub fn new(
        publisher: Arc<dyn Publisher>,
        prefix: impl Into<String>,
        producer_id: impl Into<String>,
        policy: SinkPolicy,
    ) -> Self {
        Self {
            publisher,
            prefix: prefix.into(),
            producer_id: producer_id.into(),
            policy,
        }
    }

    /// Subject of `d`.
    pub fn subject(&self, d: &Derived) -> String {
        format!("{}.{}", self.prefix, d.record.subject_suffix())
    }
}

/// The bus idempotency key for a record key: keys can exceed header limits, so long ones are
/// replaced by a digest.
pub(crate) fn msg_id(key: &str) -> String {
    if key.len() <= 200 && key.bytes().all(|b| b.is_ascii_graphic()) {
        key.to_owned()
    } else {
        format!(
            "h{}",
            hex::encode(crate::idempotency::sha256(key.as_bytes()))
        )
    }
}

#[async_trait]
impl DerivedPublisher for BusDerivedPublisher {
    fn name(&self) -> &str {
        "bus-publisher"
    }
    fn policy(&self) -> SinkPolicy {
        self.policy
    }
    async fn publish(&self, batch: &[Derived]) -> Result<(), SinkError> {
        // In order, one at a time: the live feed sees records in pipeline order.
        for d in batch {
            let payload = serde_json::to_vec(d).map_err(|e| SinkError(e.to_string()))?;
            let msg = OutboundMessage::new(self.subject(d), payload)
                .content_type("application/json")
                .producer_id(self.producer_id.clone())
                .idempotency_key(msg_id(&d.key));
            self.publisher
                .publish(msg)
                .await
                .map_err(|e| SinkError(e.to_string()))?;
        }
        Ok(())
    }
}
