//! NATS JetStream backend.
//!
//! * [`JetStreamPublisher`] — publish only. It sends to subjects and waits for the stream's
//!   acknowledgement on its own reply inbox; it never calls the JetStream API, so a credential
//!   allowed to publish to the event subjects and to subscribe to its own inbox prefix is
//!   enough (see the crate README for the server permissions).
//! * [`JetStreamBus`] — privileged: provisioning, durable pull consumers, ephemeral
//!   start-time consumers (replays), key-value buckets.
//!
//! A JetStream domain or API prefix ([`NatsConfig::jetstream_domain`],
//! [`NatsConfig::jetstream_api_prefix`]) applies to every API call and key-value write.

mod atomic;
mod config;
mod kv;

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_nats::jetstream::consumer::{AckPolicy, DeliverPolicy, PullConsumer, pull};
use async_nats::jetstream::context::PublishErrorKind;
use async_nats::jetstream::message::PublishMessage;
use async_nats::jetstream::stream::{
    Config as StreamConfig, DiscardPolicy, RetentionPolicy, StorageType,
};
use async_nats::jetstream::{self, AckKind};
use async_nats::{HeaderMap, HeaderName, HeaderValue};
use async_trait::async_trait;
use futures::StreamExt;
use serde::{Deserialize, Serialize};

pub use self::config::{NatsAuth, NatsConfig, NatsTls, Secret};
pub use self::kv::JetStreamKv;

use crate::config::{
    ConsumerSpec, KvBucketSpec, ProvisionReport, StartTimeSpec, StorageKind, StreamSpec, Topology,
};
use crate::error::BusError;
use crate::message::{
    Acker, DeadLetterReason, Delivery, DeliveryParts, Headers, OutboundMessage, PublishAck,
    dead_letter_message, header,
};
use crate::telemetry::{BusEvent, Telemetry};
use crate::traits::{Attempt, Consumer, ConsumerSource, KvSource, KvStore, Provisioner, Publisher};

use self::atomic::{AtomicState, Ordered};

/// Consumer metadata key holding the delivery limit enforced by this crate.
pub const META_MAX_DELIVERIES: &str = "rsh.max_deliveries";
/// Consumer metadata key holding the dead-letter subject.
pub const META_DEAD_LETTER_SUBJECT: &str = "rsh.dead_letter_subject";

/// Publish behaviour of a [`JetStreamPublisher`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishSettings {
    /// Retries after a transient failure (timeout, no responder, broken connection). The
    /// idempotency key makes retries safe.
    #[serde(default = "default_retries")]
    pub max_retries: u32,
    /// Delay before the first retry, in milliseconds; doubles at each retry.
    #[serde(default = "default_backoff")]
    pub retry_backoff_ms: u64,
    /// Upper bound of the retry delay, in milliseconds.
    #[serde(default = "default_backoff_max")]
    pub retry_backoff_max_ms: u64,
}

fn default_retries() -> u32 {
    2
}
fn default_backoff() -> u64 {
    100
}
fn default_backoff_max() -> u64 {
    2_000
}

impl Default for PublishSettings {
    fn default() -> Self {
        Self {
            max_retries: default_retries(),
            retry_backoff_ms: default_backoff(),
            retry_backoff_max_ms: default_backoff_max(),
        }
    }
}

pub(crate) fn to_nats_headers(h: &Headers) -> Result<HeaderMap, BusError> {
    let mut map = HeaderMap::new();
    for (name, value) in h.iter() {
        let n = HeaderName::from_str(name)
            .map_err(|_| BusError::InvalidHeader(format!("bad name {name:?}")))?;
        let v = HeaderValue::from_str(value)
            .map_err(|_| BusError::InvalidHeader(format!("bad value for {name:?}")))?;
        map.append(n, v);
    }
    Ok(map)
}

/// The headers of a stored message, without the ones the server's own protocols leave on it
/// (`Nats-Batch-Id` and the like on a message that came in a batch): they are not part of the
/// message, and a message dead-lettered or replayed with them would be refused.
pub(crate) fn from_nats_headers(map: Option<&HeaderMap>) -> Headers {
    let mut h = Headers::new();
    if let Some(map) = map {
        for (name, values) in map.iter() {
            let name = AsRef::<str>::as_ref(name);
            if is_server_header(name) {
                continue;
            }
            for v in values {
                h.append(name, v.as_str());
            }
        }
    }
    h
}

fn is_server_header(name: &str) -> bool {
    name.get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("nats-"))
        && name != header::IDEMPOTENCY_KEY
}

/// Maps a publish error. `limit` is the best limit known (the server's largest payload, or a
/// stream limit), reported in [`BusError::TooLarge`].
pub(crate) fn map_publish_error(
    e: &async_nats::jetstream::context::PublishError,
    subject: &str,
    size: usize,
    limit: usize,
) -> BusError {
    match e.kind() {
        PublishErrorKind::StreamNotFound => BusError::NoStream(subject.to_owned()),
        PublishErrorKind::TimedOut => BusError::Timeout(format!("publish to {subject}")),
        PublishErrorKind::BrokenPipe => BusError::Disconnected,
        PublishErrorKind::MaxPayloadExceeded => BusError::TooLarge { size, limit },
        PublishErrorKind::WrongLastSequence => BusError::KvConflict(subject.to_owned()),
        _ => {
            let text = e.to_string();
            if text.contains("maximum") && text.contains("size") {
                BusError::TooLarge { size, limit }
            } else {
                BusError::Backend(text)
            }
        }
    }
}

/// The largest payload the server announced on connection (0 when not connected yet).
pub(crate) fn server_limit(js: &jetstream::Context) -> usize {
    js.client().server_info().max_payload
}

async fn publish_once(
    js: &jetstream::Context,
    msg: &OutboundMessage,
    headers: HeaderMap,
) -> Result<PublishAck, BusError> {
    let size = msg.payload.len();
    let limit = server_limit(js);
    let fut = js
        .send_publish(
            msg.subject.clone(),
            PublishMessage::build()
                .payload(msg.payload.clone())
                .headers(headers),
        )
        .await
        .map_err(|e| map_publish_error(&e, &msg.subject, size, limit))?;
    let ack = fut
        .await
        .map_err(|e| map_publish_error(&e, &msg.subject, size, limit))?;
    Ok(PublishAck {
        stream: ack.stream,
        sequence: ack.sequence,
        duplicate: ack.duplicate,
    })
}

async fn publish_with_retry(
    js: &jetstream::Context,
    msg: &OutboundMessage,
    settings: &PublishSettings,
) -> Result<PublishAck, BusError> {
    msg.validate(usize::MAX)?;
    let headers = to_nats_headers(&msg.headers)?;
    let mut attempt: u32 = 0;
    let mut delay = Duration::from_millis(settings.retry_backoff_ms);
    let max_delay = Duration::from_millis(settings.retry_backoff_max_ms);
    loop {
        match publish_once(js, msg, headers.clone()).await {
            Ok(ack) => return Ok(ack),
            Err(e) if e.is_transient() && attempt < settings.max_retries => {
                tracing::debug!(error = %e, attempt, "rsh-bus: publish retry");
                attempt = attempt.saturating_add(1);
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2).min(max_delay);
            }
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn build_context(
    client: async_nats::Client,
    timeout: Duration,
    api_prefix: Option<&str>,
) -> jetstream::Context {
    let builder = jetstream::ContextBuilder::new().timeout(timeout);
    match api_prefix {
        Some(p) => builder.api_prefix(p).build(client),
        None => builder.build(client),
    }
}

/// A publish-only JetStream client, for farm nodes holding a write-only credential.
#[derive(Clone)]
pub struct JetStreamPublisher {
    client: async_nats::Client,
    js: jetstream::Context,
    settings: PublishSettings,
    atomic: Arc<AtomicState>,
}

impl std::fmt::Debug for JetStreamPublisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JetStreamPublisher")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl JetStreamPublisher {
    /// Connects with `config`. Makes no JetStream API call.
    pub async fn connect(config: &NatsConfig, settings: PublishSettings) -> Result<Self, BusError> {
        let client = config.connect().await?;
        let js = config.jetstream_context(client.clone())?;
        Ok(Self {
            client,
            js,
            settings,
            atomic: Arc::default(),
        })
    }

    /// Wraps an existing connection. `ack_timeout` bounds each wait for an acknowledgement.
    pub fn new(
        client: async_nats::Client,
        ack_timeout: Duration,
        settings: PublishSettings,
    ) -> Self {
        let js = build_context(client.clone(), ack_timeout, None);
        Self {
            client,
            js,
            settings,
            atomic: Arc::default(),
        }
    }

    fn ordered(&self) -> Ordered<'_> {
        Ordered {
            client: &self.client,
            js: &self.js,
            settings: &self.settings,
            state: &self.atomic,
        }
    }
}

#[async_trait]
impl Publisher for JetStreamPublisher {
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError> {
        publish_with_retry(&self.js, &msg, &self.settings).await
    }

    async fn publish_ordered(&self, messages: &[OutboundMessage], step: Duration) -> Vec<Attempt> {
        self.ordered().publish(messages, step).await
    }

    fn batches_in_order(&self) -> bool {
        self.ordered().batches()
    }

    fn is_connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }
}

/// The privileged JetStream client: provisioning, consumers, key-value.
#[derive(Clone)]
pub struct JetStreamBus {
    client: async_nats::Client,
    js: jetstream::Context,
    telemetry: Telemetry,
    settings: PublishSettings,
    api_prefix: Option<String>,
    atomic: Arc<AtomicState>,
}

impl std::fmt::Debug for JetStreamBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JetStreamBus").finish_non_exhaustive()
    }
}

impl JetStreamBus {
    /// Connects with `config`.
    pub async fn connect(config: &NatsConfig, telemetry: Telemetry) -> Result<Self, BusError> {
        let client = config.connect().await?;
        Self::with_config(client, config, telemetry)
    }

    /// Wraps an existing connection, with the JetStream domain or API prefix and the request
    /// timeout of `config`.
    pub fn with_config(
        client: async_nats::Client,
        config: &NatsConfig,
        telemetry: Telemetry,
    ) -> Result<Self, BusError> {
        let api_prefix = config.jetstream_prefix()?;
        let js = build_context(
            client.clone(),
            config.request_timeout(),
            api_prefix.as_deref(),
        );
        Ok(Self {
            client,
            js,
            telemetry,
            settings: PublishSettings::default(),
            api_prefix,
            atomic: Arc::default(),
        })
    }

    /// Wraps an existing connection.
    pub fn new(
        client: async_nats::Client,
        request_timeout: Duration,
        telemetry: Telemetry,
    ) -> Self {
        let js = build_context(client.clone(), request_timeout, None);
        Self {
            client,
            js,
            telemetry,
            settings: PublishSettings::default(),
            api_prefix: None,
            atomic: Arc::default(),
        }
    }

    /// The underlying connection.
    pub fn client(&self) -> &async_nats::Client {
        &self.client
    }

    /// The JetStream context.
    pub fn context(&self) -> &jetstream::Context {
        &self.js
    }

    fn ordered(&self) -> Ordered<'_> {
        Ordered {
            client: &self.client,
            js: &self.js,
            settings: &self.settings,
            state: &self.atomic,
        }
    }
}

fn limit(v: u64) -> i64 {
    if v == 0 {
        -1
    } else {
        i64::try_from(v).unwrap_or(i64::MAX)
    }
}

fn storage(s: StorageKind) -> StorageType {
    match s {
        StorageKind::File => StorageType::File,
        StorageKind::Memory => StorageType::Memory,
    }
}

/// The JetStream stream configuration produced for a [`StreamSpec`]. Streams are
/// append-only: roll-ups, deletes and purges through the API are denied.
pub fn stream_config(spec: &StreamSpec) -> StreamConfig {
    StreamConfig {
        name: spec.name.clone(),
        subjects: spec.subjects.clone(),
        max_age: Duration::from_secs(spec.max_age_secs),
        max_bytes: limit(spec.max_bytes),
        max_messages: limit(spec.max_messages),
        max_message_size: if spec.max_message_bytes == 0 {
            -1
        } else {
            i32::try_from(spec.max_message_bytes).unwrap_or(i32::MAX)
        },
        num_replicas: usize::from(spec.replicas),
        duplicate_window: Duration::from_secs(spec.duplicate_window_secs),
        storage: storage(spec.storage),
        retention: RetentionPolicy::Limits,
        discard: DiscardPolicy::Old,
        allow_rollup: false,
        deny_delete: true,
        deny_purge: true,
        ..Default::default()
    }
}

/// The JetStream pull consumer configuration produced for a [`ConsumerSpec`]. The server
/// redelivers without limit; this crate enforces `max_deliveries` and dead-letters, reading
/// its policy back from the consumer metadata.
pub fn consumer_config(spec: &ConsumerSpec) -> pull::Config {
    let mut metadata = HashMap::new();
    metadata.insert(
        META_MAX_DELIVERIES.to_owned(),
        spec.max_deliveries.to_string(),
    );
    if let Some(d) = &spec.dead_letter_subject {
        metadata.insert(META_DEAD_LETTER_SUBJECT.to_owned(), d.clone());
    }
    let (filter_subject, filter_subjects) = match spec.filter_subjects.as_slice() {
        [] => (String::new(), Vec::new()),
        [one] => (one.clone(), Vec::new()),
        many => (String::new(), many.to_vec()),
    };
    pull::Config {
        durable_name: Some(spec.name.clone()),
        name: Some(spec.name.clone()),
        deliver_policy: DeliverPolicy::All,
        ack_policy: AckPolicy::Explicit,
        ack_wait: Duration::from_millis(spec.ack_wait_ms),
        max_deliver: -1,
        filter_subject,
        filter_subjects,
        max_ack_pending: i64::from(spec.max_ack_pending),
        metadata,
        ..Default::default()
    }
}

/// The JetStream pull consumer configuration of an ephemeral [`StartTimeSpec`] consumer: no
/// durable name (the server names it), delivery from the first message stored at or after
/// the start time, removed by the server after the inactivity threshold.
pub fn start_time_config(spec: &StartTimeSpec) -> pull::Config {
    let mut metadata = HashMap::new();
    metadata.insert(
        META_MAX_DELIVERIES.to_owned(),
        spec.max_deliveries.to_string(),
    );
    if let Some(d) = &spec.dead_letter_subject {
        metadata.insert(META_DEAD_LETTER_SUBJECT.to_owned(), d.clone());
    }
    let (filter_subject, filter_subjects) = match spec.filter_subjects.as_slice() {
        [] => (String::new(), Vec::new()),
        [one] => (one.clone(), Vec::new()),
        many => (String::new(), many.to_vec()),
    };
    pull::Config {
        durable_name: None,
        name: None,
        deliver_policy: DeliverPolicy::ByStartTime {
            start_time: spec.start.into(),
        },
        ack_policy: AckPolicy::Explicit,
        ack_wait: Duration::from_millis(spec.ack_wait_ms),
        max_deliver: -1,
        filter_subject,
        filter_subjects,
        max_ack_pending: i64::from(spec.max_ack_pending),
        inactive_threshold: Duration::from_millis(spec.inactive_threshold_ms),
        metadata,
        ..Default::default()
    }
}

fn consumer_error(
    e: &async_nats::jetstream::stream::ConsumerError,
    stream: &str,
    name: &str,
    what: &str,
) -> BusError {
    use async_nats::jetstream::stream::ConsumerErrorKind as K;
    match e.kind() {
        K::JetStream(j) if j.error_code() == jetstream::ErrorCode::CONSUMER_NOT_FOUND => {
            BusError::ConsumerNotFound(name.to_owned())
        }
        K::JetStream(j) if j.error_code() == jetstream::ErrorCode::STREAM_NOT_FOUND => {
            BusError::StreamNotFound(stream.to_owned())
        }
        K::TimedOut => BusError::Timeout(format!("{what} {stream}/{name}")),
        _ => BusError::Backend(format!("{what} {stream}/{name}: {e}")),
    }
}

fn kv_config(spec: &KvBucketSpec) -> jetstream::kv::Config {
    jetstream::kv::Config {
        bucket: spec.bucket.clone(),
        history: 1,
        max_age: Duration::from_secs(spec.max_age_secs),
        max_bytes: limit(spec.max_bytes),
        max_value_size: if spec.max_value_bytes == 0 {
            -1
        } else {
            i32::try_from(spec.max_value_bytes).unwrap_or(i32::MAX)
        },
        storage: storage(spec.storage),
        num_replicas: usize::from(spec.replicas),
        limit_markers: spec.per_key_ttl.then_some(Duration::from_secs(60)),
        ..Default::default()
    }
}

#[async_trait]
impl Provisioner for JetStreamBus {
    async fn provision(&self, topology: &Topology) -> Result<ProvisionReport, BusError> {
        topology.validate()?;
        let mut report = ProvisionReport::default();
        // Atomic batches (see `publish_ordered`): a field servers before 2.12 do not know.
        let atomic = self.client.is_server_compatible(2, 12, 0);
        for spec in &topology.streams {
            let mut config = stream_config(spec);
            config.allow_atomic_publish = atomic;
            self.js
                .create_or_update_stream(config)
                .await
                .map_err(|e| BusError::Backend(format!("stream {}: {e}", spec.name)))?;
            report.streams.push(spec.name.clone());
        }
        for spec in &topology.consumers {
            self.js
                .create_consumer_on_stream(consumer_config(spec), spec.stream.as_str())
                .await
                .map_err(|e| BusError::Backend(format!("consumer {}: {e}", spec.name)))?;
            report
                .consumers
                .push(format!("{}/{}", spec.stream, spec.name));
        }
        for spec in &topology.kv_buckets {
            self.js
                .create_or_update_key_value(kv_config(spec))
                .await
                .map_err(|e| BusError::Backend(format!("bucket {}: {e}", spec.bucket)))?;
            report.kv_buckets.push(spec.bucket.clone());
        }
        Ok(report)
    }
}

#[async_trait]
impl Publisher for JetStreamBus {
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError> {
        publish_with_retry(&self.js, &msg, &self.settings).await
    }

    async fn publish_ordered(&self, messages: &[OutboundMessage], step: Duration) -> Vec<Attempt> {
        self.ordered().publish(messages, step).await
    }

    fn batches_in_order(&self) -> bool {
        self.ordered().batches()
    }

    fn is_connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }
}

/// Dead-letter policy of a consumer, read from its metadata.
#[derive(Clone, Debug)]
struct Policy {
    max_deliveries: u32,
    dead_letter_subject: Option<String>,
}

#[async_trait]
impl ConsumerSource for JetStreamBus {
    async fn bind_consumer(&self, stream: &str, name: &str) -> Result<Arc<dyn Consumer>, BusError> {
        crate::subject::validate_name(stream)?;
        crate::subject::validate_name(name)?;
        let consumer: PullConsumer = self
            .js
            .get_consumer_from_stream(name, stream)
            .await
            .map_err(|e| consumer_error(&e, stream, name, "bind consumer"))?;
        Ok(Arc::new(self.wrap(stream, name, consumer)))
    }

    async fn bind_from_time(&self, spec: &StartTimeSpec) -> Result<Arc<dyn Consumer>, BusError> {
        spec.validate()?;
        let consumer: PullConsumer = self
            .js
            .create_consumer_on_stream(start_time_config(spec), spec.stream.as_str())
            .await
            .map_err(|e| consumer_error(&e, &spec.stream, "(start time)", "create consumer"))?;
        let name = consumer.cached_info().name.clone();
        Ok(Arc::new(self.wrap(&spec.stream, &name, consumer)))
    }
}

impl JetStreamBus {
    fn wrap(&self, stream: &str, name: &str, consumer: PullConsumer) -> JetStreamConsumer {
        let meta = &consumer.cached_info().config.metadata;
        let max_deliveries = meta
            .get(META_MAX_DELIVERIES)
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(u32::MAX);
        let dead_letter_subject = meta.get(META_DEAD_LETTER_SUBJECT).cloned();
        JetStreamConsumer {
            inner: Arc::new(ConsumerInner {
                js: self.js.clone(),
                stream: stream.to_owned(),
                name: name.to_owned(),
                policy: Policy {
                    max_deliveries,
                    dead_letter_subject,
                },
                telemetry: self.telemetry.clone(),
                settings: self.settings.clone(),
            }),
            consumer,
        }
    }
}

#[async_trait]
impl KvSource for JetStreamBus {
    async fn open_kv(&self, bucket: &str) -> Result<Arc<dyn KvStore>, BusError> {
        Ok(Arc::new(
            JetStreamKv::open_with_prefix(&self.js, bucket, self.api_prefix.as_deref()).await?,
        ))
    }
}

struct ConsumerInner {
    js: jetstream::Context,
    stream: String,
    name: String,
    policy: Policy,
    telemetry: Telemetry,
    settings: PublishSettings,
}

/// A durable pull consumer on JetStream.
pub struct JetStreamConsumer {
    inner: Arc<ConsumerInner>,
    consumer: PullConsumer,
}

/// How much longer than asked a pull may take. A server that restarted has forgotten the
/// request and never answers it.
const PULL_GRACE: Duration = Duration::from_secs(30);

impl JetStreamConsumer {
    async fn pull(
        &self,
        max: usize,
        wait: Option<Duration>,
    ) -> Result<Vec<jetstream::Message>, BusError> {
        let limit = wait.unwrap_or_default().saturating_add(PULL_GRACE);
        // What a dropped pull had already received is delivered again after its ack wait.
        tokio::time::timeout(limit, self.pull_unbounded(max, wait))
            .await
            .map_err(|_| BusError::Backend("pull: no answer from the server".into()))?
    }

    async fn pull_unbounded(
        &self,
        max: usize,
        wait: Option<Duration>,
    ) -> Result<Vec<jetstream::Message>, BusError> {
        let mut out = Vec::new();
        let batch = match wait {
            None => self.consumer.fetch().max_messages(max).messages().await,
            Some(w) => {
                self.consumer
                    .batch()
                    .max_messages(max)
                    .expires(w)
                    .messages()
                    .await
            }
        };
        let mut batch = batch.map_err(|e| BusError::Backend(format!("pull: {e}")))?;
        while let Some(item) = batch.next().await {
            match item {
                Ok(m) => out.push(m),
                Err(e) => {
                    if out.is_empty() {
                        return Err(BusError::Backend(format!("pull: {e}")));
                    }
                    break;
                }
            }
        }
        Ok(out)
    }
}

#[async_trait]
impl Consumer for JetStreamConsumer {
    async fn fetch(
        &self,
        max_messages: usize,
        max_wait: Duration,
    ) -> Result<Vec<Delivery>, BusError> {
        let max = max_messages.max(1);
        let started = tokio::time::Instant::now();
        let mut out = Vec::new();
        loop {
            // Take what is there now; if nothing, wait for one message, then take the rest.
            let mut raw = self.pull(max.saturating_sub(out.len()), None).await?;
            if raw.is_empty() {
                let left = max_wait.saturating_sub(started.elapsed());
                if left >= Duration::from_millis(10) {
                    raw = self.pull(1, Some(left)).await?;
                    if !raw.is_empty() && max > 1 {
                        let more = self.pull(max.saturating_sub(1), None).await?;
                        raw.extend(more);
                    }
                }
            }
            if raw.is_empty() {
                return Ok(out);
            }
            for m in raw {
                if let Some(d) = self.to_delivery(m).await {
                    out.push(d);
                }
            }
            // Everything pulled may have been dead-lettered; keep waiting if time is left.
            if !out.is_empty() || started.elapsed() >= max_wait {
                return Ok(out);
            }
        }
    }

    fn stream(&self) -> &str {
        &self.inner.stream
    }

    fn name(&self) -> &str {
        &self.inner.name
    }
}

impl JetStreamConsumer {
    async fn to_delivery(&self, m: jetstream::Message) -> Option<Delivery> {
        let info = match m.info() {
            Ok(i) => (
                i.stream.to_owned(),
                i.stream_sequence,
                u32::try_from(i.delivered).unwrap_or(u32::MAX),
                SystemTime::from(i.published),
            ),
            Err(e) => {
                tracing::warn!(error = %e, "rsh-bus: delivery without metadata");
                return None;
            }
        };
        let (stream, seq, delivered, published) = info;
        let (core, acker) = m.split();
        let parts = DeliveryParts {
            subject: core.subject.to_string(),
            headers: from_nats_headers(core.headers.as_ref()),
            payload: core.payload,
            stream,
            consumer: self.inner.name.clone(),
            stream_sequence: seq,
            delivery_count: delivered,
            published,
        };
        let t = &self.inner.telemetry;
        let ack = JetStreamAcker {
            inner: self.inner.clone(),
            acker,
        };
        let d = Delivery::new(parts, Box::new(ack));
        if delivered > self.inner.policy.max_deliveries {
            // Over the limit (e.g. ack wait expired repeatedly): quarantine, never hand out.
            if let Err(e) = d.dead_letter_with(DeadLetterReason::MaxDeliveries).await {
                tracing::warn!(error = %e, "rsh-bus: dead-letter failed; will retry");
            }
            return None;
        }
        t.metrics.add_delivered(delivered > 1);
        if delivered > 1 {
            t.emit(BusEvent::Redelivered {
                stream: d.stream.clone(),
                consumer: d.consumer.clone(),
                sequence: d.stream_sequence,
                delivery_count: delivered,
            });
        }
        Some(d)
    }
}

struct JetStreamAcker {
    inner: Arc<ConsumerInner>,
    acker: jetstream::message::Acker,
}

fn ack_err(e: impl std::fmt::Display) -> BusError {
    BusError::Backend(format!("ack: {e}"))
}

#[async_trait]
impl Acker for JetStreamAcker {
    async fn ack(&self, _d: &Delivery) -> Result<(), BusError> {
        self.acker.double_ack().await.map_err(ack_err)?;
        self.inner.telemetry.metrics.add_acked();
        Ok(())
    }

    async fn nak(&self, d: &Delivery, delay: Duration) -> Result<(), BusError> {
        if d.delivery_count >= self.inner.policy.max_deliveries {
            return self.dead_letter(d, DeadLetterReason::MaxDeliveries).await;
        }
        let kind = if delay.is_zero() {
            AckKind::Nak(None)
        } else {
            AckKind::Nak(Some(delay))
        };
        self.acker.double_ack_with(kind).await.map_err(ack_err)?;
        self.inner.telemetry.metrics.add_nakked();
        Ok(())
    }

    async fn dead_letter(&self, d: &Delivery, reason: DeadLetterReason) -> Result<(), BusError> {
        let published = match &self.inner.policy.dead_letter_subject {
            Some(subject) => {
                let msg = dead_letter_message(d, subject, &reason);
                publish_with_retry(&self.inner.js, &msg, &self.inner.settings).await?;
                true
            }
            None => false,
        };
        self.acker
            .double_ack_with(AckKind::Term)
            .await
            .map_err(ack_err)?;
        let t = &self.inner.telemetry;
        t.metrics.add_dead_lettered();
        t.emit(BusEvent::DeadLettered {
            stream: d.stream.clone(),
            consumer: d.consumer.clone(),
            sequence: d.stream_sequence,
            subject: d.subject.clone(),
            reason: reason.code().to_owned(),
            published,
        });
        Ok(())
    }

    async fn in_progress(&self, _d: &Delivery) -> Result<(), BusError> {
        self.acker
            .double_ack_with(AckKind::Progress)
            .await
            .map_err(ack_err)
    }
}
