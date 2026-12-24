//! Alert and event sinks behind one [`Sink`] trait.
//!
//! | Sink | Module | Transport |
//! |---|---|---|
//! | Generic webhook, HMAC-SHA256 signed | [`webhook`] | HTTPS |
//! | SIEM event intake (JSON array, JSON lines, one object per request) | [`intake`] | HTTPS |
//! | Syslog RFC 5424, optional CEF body | [`syslog`] | TCP or TLS with octet-counting framing; RELP, plain or over TLS |
//! | Chat webhook with a templated message | [`chat`] | HTTPS |
//! | Paging through a generic events API | [`paging`] | HTTPS |
//! | Files for air-gapped export | [`file`] | Local directory |
//!
//! A sink renders and sends one [`Batch`]; retry, backoff, breaker, rate limit and dead letters
//! belong to the [delivery engine](crate::delivery). Every error a sink returns is classified as
//! transient or permanent and has secrets redacted from its text.

pub mod chat;
pub mod file;
pub mod http;
pub mod intake;
pub mod paging;
mod relp;
pub mod syslog;
pub mod webhook;

use std::collections::BTreeMap;
use std::time::Duration;

use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::alert::Severity;
use crate::destination::DestinationError;
use crate::secret::SecretError;
use crate::template::TemplateError;

/// What an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// An [`AlertEnvelope`](crate::AlertEnvelope).
    Alert,
    /// A single event (docs/06 §2 shape).
    Event,
    /// A feed document or feed change.
    Feed,
    /// Anything else.
    Other,
}

/// One thing to deliver.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeliveryItem {
    /// Stable identifier (alert id, event id); used for deduplication downstream.
    pub id: String,
    /// What it is.
    pub kind: ItemKind,
    /// Severity, when the item has one.
    #[serde(default)]
    pub severity: Option<Severity>,
    /// The document (already through the opsec filter when it reaches a sink).
    pub body: Value,
}

/// A group of items sent together. Its `id` is the idempotency key and stays the same across
/// retries.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Batch {
    /// Idempotency key.
    pub id: String,
    /// Destination name.
    pub destination: String,
    /// Attempt number, starting at 1.
    pub attempt: u32,
    /// Items.
    pub items: Vec<DeliveryItem>,
}

/// Coarse result class, recorded in the delivery log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseClass {
    /// Accepted.
    Success,
    /// A redirect, refused.
    Redirect,
    /// The destination rejected the request (4xx other than 408, 425, 429).
    ClientError,
    /// The destination asked to slow down (429).
    RateLimited,
    /// The destination failed (5xx, 408, 425).
    ServerError,
    /// No answer in time.
    Timeout,
    /// Could not connect (DNS, TCP, TLS handshake).
    Connect,
    /// The exchange broke mid-way.
    Protocol,
    /// Refused locally before sending (rendering, size limit, missing secret).
    Local,
    /// The circuit breaker is open.
    BreakerOpen,
    /// Dropped at shutdown or because a queue was full.
    Dropped,
}

/// A successful delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// Always [`ResponseClass::Success`].
    pub class: ResponseClass,
    /// Last HTTP status, for HTTP sinks.
    pub status: Option<u16>,
    /// Requests or messages sent.
    pub requests: usize,
    /// Items delivered.
    pub items: usize,
    /// Items intentionally not sent by this sink (for example below a paging threshold).
    pub filtered: usize,
    /// Bytes sent.
    pub bytes: usize,
}

impl Receipt {
    /// A receipt.
    pub fn new(status: Option<u16>, requests: usize, items: usize, bytes: usize) -> Self {
        Self {
            class: ResponseClass::Success,
            status,
            requests,
            items,
            filtered: 0,
            bytes,
        }
    }
}

/// A failed delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum DeliveryError {
    /// Worth retrying.
    #[error("transient {class:?} failure (status {status:?}): {detail}")]
    Transient {
        /// Class.
        class: ResponseClass,
        /// HTTP status, if any.
        status: Option<u16>,
        /// Delay the destination asked for (`Retry-After`).
        retry_after: Option<Duration>,
        /// Redacted description.
        detail: String,
    },
    /// Retrying will not help.
    #[error("permanent {class:?} failure (status {status:?}): {detail}")]
    Permanent {
        /// Class.
        class: ResponseClass,
        /// HTTP status, if any.
        status: Option<u16>,
        /// Redacted description.
        detail: String,
    },
}

impl DeliveryError {
    /// A transient error without status.
    pub fn transient(class: ResponseClass, detail: impl Into<String>) -> Self {
        DeliveryError::Transient {
            class,
            status: None,
            retry_after: None,
            detail: detail.into(),
        }
    }

    /// A permanent error without status.
    pub fn permanent(class: ResponseClass, detail: impl Into<String>) -> Self {
        DeliveryError::Permanent {
            class,
            status: None,
            detail: detail.into(),
        }
    }

    /// Whether retrying may help.
    pub fn is_retryable(&self) -> bool {
        matches!(self, DeliveryError::Transient { .. })
    }

    /// The class.
    pub fn class(&self) -> ResponseClass {
        match self {
            DeliveryError::Transient { class, .. } | DeliveryError::Permanent { class, .. } => {
                *class
            }
        }
    }

    /// The HTTP status, if any.
    pub fn status(&self) -> Option<u16> {
        match self {
            DeliveryError::Transient { status, .. } | DeliveryError::Permanent { status, .. } => {
                *status
            }
        }
    }

    /// The delay requested by the destination.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            DeliveryError::Transient { retry_after, .. } => *retry_after,
            DeliveryError::Permanent { .. } => None,
        }
    }

    /// The description.
    pub fn detail(&self) -> &str {
        match self {
            DeliveryError::Transient { detail, .. } | DeliveryError::Permanent { detail, .. } => {
                detail
            }
        }
    }
}

/// A destination that receives batches.
pub trait Sink: Send + Sync + 'static {
    /// Destination name, as configured.
    fn name(&self) -> &str;

    /// Sends one batch. Must not panic; must classify every failure.
    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>>;
}

/// A sink could not be built from its configuration.
#[derive(Debug, thiserror::Error)]
pub enum SinkConfigError {
    /// Destination refused.
    #[error(transparent)]
    Destination(#[from] DestinationError),
    /// Template does not parse.
    #[error(transparent)]
    Template(#[from] TemplateError),
    /// Secret could not be resolved.
    #[error(transparent)]
    Secret(#[from] SecretError),
    /// A header name or value is invalid.
    #[error("invalid header: {0}")]
    Header(String),
    /// TLS configuration failed.
    #[error("TLS configuration: {0}")]
    Tls(String),
    /// Any other invalid field.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// The document a template renders from for one item:
/// `{"item": body, "item_id", "kind", "severity", "batch": {"id", "attempt", "size"}, "destination"}`
/// plus any `extra` fields.
pub fn template_context(
    batch: &Batch,
    item: &DeliveryItem,
    extra: &BTreeMap<String, Value>,
) -> Value {
    let mut v = json!({
        "item": item.body,
        "item_id": item.id,
        "kind": item.kind,
        "severity": item.severity.map(Severity::as_str),
        "batch": { "id": batch.id, "attempt": batch.attempt, "size": batch.items.len() },
        "destination": batch.destination,
    });
    if let Some(m) = v.as_object_mut() {
        for (k, x) in extra {
            m.insert(k.clone(), x.clone());
        }
    }
    v
}

/// Tracks how many requests of a batch were already accepted, so a retry resumes after them
/// instead of re-sending (at-least-once with fewer duplicates). Bounded.
#[derive(Debug, Default)]
pub struct Progress {
    done: parking_lot::Mutex<BTreeMap<String, usize>>,
}

impl Progress {
    const MAX: usize = 4096;

    /// Requests of batch `id` already accepted.
    pub fn get(&self, id: &str) -> usize {
        self.done.lock().get(id).copied().unwrap_or(0)
    }

    /// Records that `n` requests of batch `id` were accepted.
    pub fn set(&self, id: &str, n: usize) {
        let mut m = self.done.lock();
        if m.len() >= Self::MAX
            && !m.contains_key(id)
            && let Some(first) = m.keys().next().cloned()
        {
            m.remove(&first);
        }
        m.insert(id.to_owned(), n);
    }

    /// Forgets batch `id` (fully delivered).
    pub fn clear(&self, id: &str) {
        self.done.lock().remove(id);
    }
}
