//! Messages: headers, outbound messages, publish acknowledgements and deliveries.
//!
//! The bus carries opaque payloads. It never looks inside them; the subject and a few
//! well-known headers are all it needs.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::BusError;
use crate::subject::{truncate_for_error, validate_subject};

/// Well-known header names.
pub mod header {
    /// MIME type of the payload, e.g. `application/json` or `application/x-protobuf`.
    pub const CONTENT_TYPE: &str = "Content-Type";
    /// Version of the payload schema, chosen by the producer.
    pub const SCHEMA_VERSION: &str = "Rsh-Schema-Version";
    /// Identity of the producing node or component.
    pub const PRODUCER_ID: &str = "Rsh-Producer-Id";
    /// Idempotency key. JetStream deduplicates on this header within the stream's
    /// deduplication window, and the in-memory bus does the same.
    pub const IDEMPOTENCY_KEY: &str = "Nats-Msg-Id";

    /// Dead-letter: why the message was dead-lettered (`max-deliveries` or `rejected`).
    pub const DLQ_REASON: &str = "Rsh-Dlq-Reason";
    /// Dead-letter: free-text detail supplied by the consumer (sanitised, truncated).
    pub const DLQ_DETAIL: &str = "Rsh-Dlq-Detail";
    /// Dead-letter: the subject the message was originally published to.
    pub const DLQ_ORIGINAL_SUBJECT: &str = "Rsh-Dlq-Original-Subject";
    /// Dead-letter: the stream the message came from.
    pub const DLQ_STREAM: &str = "Rsh-Dlq-Stream";
    /// Dead-letter: the durable consumer that gave up on it.
    pub const DLQ_CONSUMER: &str = "Rsh-Dlq-Consumer";
    /// Dead-letter: the message's sequence in its original stream.
    pub const DLQ_SEQUENCE: &str = "Rsh-Dlq-Sequence";
    /// Dead-letter: how many times the message had been delivered.
    pub const DLQ_DELIVERIES: &str = "Rsh-Dlq-Deliveries";
    /// Dead-letter: the original idempotency key, if any.
    pub const DLQ_ORIGINAL_ID: &str = "Rsh-Dlq-Original-Msg-Id";
}

/// Longest header name accepted, in bytes.
pub const MAX_HEADER_NAME_LEN: usize = 128;
/// Longest header value accepted, in bytes.
pub const MAX_HEADER_VALUE_LEN: usize = 4096;
/// Most header values accepted on one message.
pub const MAX_HEADERS: usize = 64;
/// Longest dead-letter detail kept, in bytes.
pub const MAX_DLQ_DETAIL_LEN: usize = 512;

/// Message headers: a sorted multi-map of ASCII names to ASCII values.
///
/// Names are case-sensitive. Iteration order is by name, then insertion order of values, so
/// both bus implementations return identical header sets regardless of wire order.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Headers(BTreeMap<String, Vec<String>>);

impl Headers {
    /// An empty header set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces every value of `name` with `value`.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.insert(name.into(), vec![value.into()]);
    }

    /// Adds `value` to the values of `name`.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.entry(name.into()).or_default().push(value.into());
    }

    /// The first value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|v| v.first()).map(String::as_str)
    }

    /// Every value of `name`.
    pub fn get_all(&self, name: &str) -> &[String] {
        self.0.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Removes `name`, returning its values.
    pub fn remove(&mut self, name: &str) -> Option<Vec<String>> {
        self.0.remove(name)
    }

    /// Iterates over `(name, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// Number of `(name, value)` pairs.
    pub fn len(&self) -> usize {
        self.0.values().map(Vec::len).sum()
    }

    /// Whether there is no header.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes the headers occupy once encoded (approximate, used for accounting).
    pub fn encoded_len(&self) -> usize {
        self.iter()
            .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(4))
            .fold(0usize, usize::saturating_add)
    }

    /// Checks names and values against the wire rules.
    ///
    /// Names: printable ASCII without `:`, at most [`MAX_HEADER_NAME_LEN`] bytes, and no
    /// `Nats-` prefix except [`header::IDEMPOTENCY_KEY`] (the server interprets those, e.g.
    /// roll-ups and TTLs). Values: printable ASCII or tab, no leading or trailing whitespace,
    /// at most [`MAX_HEADER_VALUE_LEN`] bytes.
    pub fn validate(&self) -> Result<(), BusError> {
        if self.len() > MAX_HEADERS {
            return Err(BusError::InvalidHeader(format!(
                "{} headers, at most {MAX_HEADERS}",
                self.len()
            )));
        }
        for (name, value) in self.iter() {
            validate_header_name(name)?;
            validate_header_value(name, value)?;
        }
        Ok(())
    }
}

fn validate_header_name(name: &str) -> Result<(), BusError> {
    let ok = !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_LEN
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b':');
    if !ok {
        return Err(BusError::InvalidHeader(format!(
            "bad name {:?}",
            truncate_for_error(name)
        )));
    }
    let reserved = name
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("nats-"));
    if reserved && name != header::IDEMPOTENCY_KEY {
        return Err(BusError::InvalidHeader(format!(
            "reserved name {:?}",
            truncate_for_error(name)
        )));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<(), BusError> {
    let ok = value.len() <= MAX_HEADER_VALUE_LEN
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) || b == b'\t')
        && value.trim() == value;
    if ok {
        Ok(())
    } else {
        Err(BusError::InvalidHeader(format!(
            "bad value for {:?}",
            truncate_for_error(name)
        )))
    }
}

/// Keeps only bytes that are valid in a header value, collapses whitespace at the ends and
/// truncates. Used for free text that may come from elsewhere (dead-letter details).
pub fn sanitize_header_value(text: &str, max_len: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(max_len)
        .collect();
    cleaned.trim().to_owned()
}

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// A message to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundMessage {
    /// Concrete subject (no wildcards).
    pub subject: String,
    /// Headers, including the well-known ones set by the builder methods.
    pub headers: Headers,
    /// Opaque payload.
    pub payload: Bytes,
}

impl OutboundMessage {
    /// A message with no headers.
    pub fn new(subject: impl Into<String>, payload: impl Into<Bytes>) -> Self {
        Self {
            subject: subject.into(),
            headers: Headers::new(),
            payload: payload.into(),
        }
    }

    /// Sets [`header::CONTENT_TYPE`].
    pub fn content_type(mut self, v: impl Into<String>) -> Self {
        self.headers.insert(header::CONTENT_TYPE, v);
        self
    }

    /// Sets [`header::SCHEMA_VERSION`].
    pub fn schema_version(mut self, v: impl Into<String>) -> Self {
        self.headers.insert(header::SCHEMA_VERSION, v);
        self
    }

    /// Sets [`header::PRODUCER_ID`].
    pub fn producer_id(mut self, v: impl Into<String>) -> Self {
        self.headers.insert(header::PRODUCER_ID, v);
        self
    }

    /// Sets [`header::IDEMPOTENCY_KEY`].
    pub fn idempotency_key(mut self, v: impl Into<String>) -> Self {
        self.headers.insert(header::IDEMPOTENCY_KEY, v);
        self
    }

    /// Sets any other header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// The idempotency key, if set.
    pub fn key(&self) -> Option<&str> {
        self.headers.get(header::IDEMPOTENCY_KEY)
    }

    /// Checks the subject and headers, and the payload against `max_payload` bytes.
    pub fn validate(&self, max_payload: usize) -> Result<(), BusError> {
        validate_subject(&self.subject)?;
        self.headers.validate()?;
        if self.payload.len() > max_payload {
            return Err(BusError::TooLarge {
                size: self.payload.len(),
                limit: max_payload,
            });
        }
        Ok(())
    }

    /// Approximate encoded size: subject, headers and payload.
    pub fn encoded_len(&self) -> usize {
        self.subject
            .len()
            .saturating_add(self.headers.encoded_len())
            .saturating_add(self.payload.len())
    }
}

/// The bus's confirmation that a message is persisted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishAck {
    /// Stream that stored the message.
    pub stream: String,
    /// Sequence of the message in that stream. For a duplicate, the sequence of the original.
    pub sequence: u64,
    /// The idempotency key was already seen within the deduplication window; nothing new
    /// was stored.
    pub duplicate: bool,
}

/// Why a message is sent to the dead-letter subject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeadLetterReason {
    /// The message was delivered more times than the consumer allows.
    MaxDeliveries,
    /// The consumer rejected it (e.g. it failed schema validation), with a detail.
    Rejected(String),
}

impl DeadLetterReason {
    /// Value of the [`header::DLQ_REASON`] header.
    pub fn code(&self) -> &'static str {
        match self {
            DeadLetterReason::MaxDeliveries => "max-deliveries",
            DeadLetterReason::Rejected(_) => "rejected",
        }
    }
}

/// Settlement operations for one delivery; implemented by each bus backend.
#[async_trait]
pub trait Acker: Send + Sync {
    /// Acknowledges successful processing.
    async fn ack(&self, delivery: &Delivery) -> Result<(), BusError>;
    /// Requests redelivery after `delay`; dead-letters instead when the delivery limit is
    /// reached.
    async fn nak(&self, delivery: &Delivery, delay: Duration) -> Result<(), BusError>;
    /// Publishes the message to the dead-letter subject (if any) and stops its redelivery.
    async fn dead_letter(
        &self,
        delivery: &Delivery,
        reason: DeadLetterReason,
    ) -> Result<(), BusError>;
    /// Resets the acknowledgement timer.
    async fn in_progress(&self, delivery: &Delivery) -> Result<(), BusError>;
}

/// A message handed to a consumer. It must be settled with [`Delivery::ack`],
/// [`Delivery::nak`] or [`Delivery::dead_letter`]; if dropped unsettled, it is redelivered
/// once the consumer's acknowledgement wait elapses.
pub struct Delivery {
    /// Subject the message was published to.
    pub subject: String,
    /// Headers as published.
    pub headers: Headers,
    /// Payload as published.
    pub payload: Bytes,
    /// Stream that holds the message.
    pub stream: String,
    /// Durable consumer that delivered it.
    pub consumer: String,
    /// Sequence in the stream.
    pub stream_sequence: u64,
    /// How many times this message has been delivered, this delivery included (1 = first).
    pub delivery_count: u32,
    /// When the bus stored the message.
    pub published: SystemTime,
    acker: Box<dyn Acker>,
}

/// The data part of a [`Delivery`], used by backends to build one.
#[derive(Clone, Debug)]
pub struct DeliveryParts {
    /// See [`Delivery::subject`].
    pub subject: String,
    /// See [`Delivery::headers`].
    pub headers: Headers,
    /// See [`Delivery::payload`].
    pub payload: Bytes,
    /// See [`Delivery::stream`].
    pub stream: String,
    /// See [`Delivery::consumer`].
    pub consumer: String,
    /// See [`Delivery::stream_sequence`].
    pub stream_sequence: u64,
    /// See [`Delivery::delivery_count`].
    pub delivery_count: u32,
    /// See [`Delivery::published`].
    pub published: SystemTime,
}

impl Delivery {
    /// Builds a delivery from its data and the backend's settlement handle.
    pub fn new(parts: DeliveryParts, acker: Box<dyn Acker>) -> Self {
        Self {
            subject: parts.subject,
            headers: parts.headers,
            payload: parts.payload,
            stream: parts.stream,
            consumer: parts.consumer,
            stream_sequence: parts.stream_sequence,
            delivery_count: parts.delivery_count,
            published: parts.published,
            acker,
        }
    }

    /// Acknowledges successful processing; the message is not delivered again.
    pub async fn ack(self) -> Result<(), BusError> {
        self.acker.ack(&self).await
    }

    /// Asks for redelivery after `delay`. When the delivery limit is reached, the message is
    /// dead-lettered instead.
    pub async fn nak(self, delay: Duration) -> Result<(), BusError> {
        self.acker.nak(&self, delay).await
    }

    /// Quarantines the message: publishes it to the consumer's dead-letter subject with
    /// diagnostic headers, then stops its redelivery. If the dead-letter publish fails, the
    /// message stays pending and is redelivered later.
    pub async fn dead_letter(self, detail: &str) -> Result<(), BusError> {
        let reason = DeadLetterReason::Rejected(sanitize_header_value(detail, MAX_DLQ_DETAIL_LEN));
        self.acker.dead_letter(&self, reason).await
    }

    /// Dead-letters with an explicit reason (used by backends for the delivery limit).
    pub(crate) async fn dead_letter_with(self, reason: DeadLetterReason) -> Result<(), BusError> {
        self.acker.dead_letter(&self, reason).await
    }

    /// Tells the bus that processing is still going on, resetting the acknowledgement wait.
    pub async fn in_progress(&self) -> Result<(), BusError> {
        self.acker.in_progress(self).await
    }
}

impl fmt::Debug for Delivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivery")
            .field("subject", &self.subject)
            .field("headers", &self.headers)
            .field("payload_len", &self.payload.len())
            .field("stream", &self.stream)
            .field("consumer", &self.consumer)
            .field("stream_sequence", &self.stream_sequence)
            .field("delivery_count", &self.delivery_count)
            .finish()
    }
}

/// Builds the message published to a dead-letter subject. Shared by every backend so that
/// dead-lettered messages look the same whichever bus produced them.
pub fn dead_letter_message(
    delivery: &Delivery,
    dead_letter_subject: &str,
    reason: &DeadLetterReason,
) -> OutboundMessage {
    let mut headers = delivery.headers.clone();
    if let Some(orig) = headers.remove(header::IDEMPOTENCY_KEY)
        && let Some(first) = orig.into_iter().next()
    {
        headers.insert(header::DLQ_ORIGINAL_ID, first);
    }
    headers.insert(header::DLQ_REASON, reason.code());
    if let DeadLetterReason::Rejected(detail) = reason
        && !detail.is_empty()
    {
        headers.insert(header::DLQ_DETAIL, detail.clone());
    }
    headers.insert(header::DLQ_ORIGINAL_SUBJECT, delivery.subject.clone());
    headers.insert(header::DLQ_STREAM, delivery.stream.clone());
    headers.insert(header::DLQ_CONSUMER, delivery.consumer.clone());
    headers.insert(header::DLQ_SEQUENCE, delivery.stream_sequence.to_string());
    headers.insert(header::DLQ_DELIVERIES, delivery.delivery_count.to_string());
    headers.insert(
        header::IDEMPOTENCY_KEY,
        format!(
            "dlq:{}:{}:{}",
            delivery.stream, delivery.consumer, delivery.stream_sequence
        ),
    );
    OutboundMessage {
        subject: dead_letter_subject.to_owned(),
        headers,
        payload: delivery.payload.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_rules() {
        let mut h = Headers::new();
        h.insert(header::CONTENT_TYPE, "application/json");
        h.insert(header::IDEMPOTENCY_KEY, "abc");
        assert!(h.validate().is_ok());
        h.insert("Nats-Rollup", "all");
        assert!(h.validate().is_err());
        let mut h = Headers::new();
        h.insert("X", "a\r\nb");
        assert!(h.validate().is_err());
        let mut h = Headers::new();
        h.insert("X:Y", "a");
        assert!(h.validate().is_err());
        let mut h = Headers::new();
        h.insert("X", " padded");
        assert!(h.validate().is_err());
    }

    #[test]
    fn sanitize() {
        assert_eq!(
            sanitize_header_value(" bad\r\nvalue\u{1} ", 100),
            "bad??value?"
        );
        assert_eq!(sanitize_header_value("abcdef", 3), "abc");
    }

    #[test]
    fn multi_values_sorted() {
        let mut h = Headers::new();
        h.append("B", "2");
        h.append("A", "1");
        h.append("B", "3");
        let v: Vec<_> = h.iter().collect();
        assert_eq!(v, vec![("A", "1"), ("B", "2"), ("B", "3")]);
        assert_eq!(h.len(), 3);
    }
}
