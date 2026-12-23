//! Where messages come from: bus consumers, a JSON-lines file, or a channel (tests).
//!
//! A source hands over [`Incoming`] messages, each with a [`Settle`] handle the pipeline uses
//! once the message's outputs are durable (acknowledge), when it must come back later
//! (negative acknowledgement with delay) or when it is poison (dead-letter).

use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use rsh_bus::{Consumer, Delivery};
use tokio::sync::mpsc;

use crate::error::WorkerError;
use crate::item::Origin;

/// Identity of a message that survives redelivery.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct MessageId {
    /// Stream (or source name).
    pub stream: String,
    /// Sequence in the stream.
    pub sequence: u64,
}

/// Settlement of one message.
#[async_trait]
pub trait Settle: Send + Sync {
    /// Processed; outputs durable.
    async fn ack(self: Box<Self>) -> Result<(), String>;
    /// Deliver again after `delay`.
    async fn nak(self: Box<Self>, delay: Duration) -> Result<(), String>;
    /// Poison: send to the dead-letter subject with `detail`.
    async fn dead_letter(self: Box<Self>, detail: &str) -> Result<(), String>;
    /// Still working on it (resets the acknowledgement timer).
    async fn in_progress(&self) -> Result<(), String>;
}

/// A message read from a source.
pub struct Incoming {
    /// Payload as received.
    pub payload: Bytes,
    /// Where it came from.
    pub origin: Origin,
    /// Producer (header `Rsh-Producer-Id`), sanitised.
    pub producer: String,
    /// Identity for redelivery recognition (`None`: the source never redelivers).
    pub id: Option<MessageId>,
    /// Settlement handle.
    pub settle: Box<dyn Settle>,
}

impl std::fmt::Debug for Incoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Incoming")
            .field("len", &self.payload.len())
            .field("producer", &self.producer)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Result of a fetch.
#[derive(Debug)]
pub enum Fetched {
    /// Messages, in source order.
    Messages(Vec<Incoming>),
    /// Nothing within the wait.
    Idle,
    /// The source is exhausted (files, replay).
    End,
}

/// A message source.
#[async_trait]
pub trait MessageSource: Send {
    /// For logs.
    fn describe(&self) -> String;
    /// Up to `max` messages, waiting at most `wait` for the first.
    async fn fetch(&mut self, max: usize, wait: Duration) -> Result<Fetched, WorkerError>;
}

/// Keeps a producer identifier usable as a label and a key: printable ASCII, at most 64
/// characters, `unknown` when absent.
pub fn sanitize_producer(p: Option<&str>) -> String {
    let s: String = p
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    if s.is_empty() {
        "unknown".to_owned()
    } else {
        s
    }
}

// ------------------------------------------------------------------------------------------
// Bus
// ------------------------------------------------------------------------------------------

struct DeliverySettle(Delivery);

#[async_trait]
impl Settle for DeliverySettle {
    async fn ack(self: Box<Self>) -> Result<(), String> {
        self.0.ack().await.map_err(|e| e.to_string())
    }
    async fn nak(self: Box<Self>, delay: Duration) -> Result<(), String> {
        self.0.nak(delay).await.map_err(|e| e.to_string())
    }
    async fn dead_letter(self: Box<Self>, detail: &str) -> Result<(), String> {
        self.0.dead_letter(detail).await.map_err(|e| e.to_string())
    }
    async fn in_progress(&self) -> Result<(), String> {
        self.0.in_progress().await.map_err(|e| e.to_string())
    }
}

/// Converts a bus delivery. The payload is shared (not moved): a dead-letter republishes the
/// delivery's own bytes.
pub fn incoming_from_delivery(d: Delivery) -> Incoming {
    let payload = d.payload.clone();
    let producer = sanitize_producer(d.headers.get(rsh_bus::header::PRODUCER_ID));
    let origin = Origin {
        subject: d.subject.clone(),
        stream: d.stream.clone(),
        consumer: d.consumer.clone(),
        stream_sequence: d.stream_sequence,
        delivery_count: d.delivery_count,
        published: Some(d.published),
        headers: d.headers.clone(),
    };
    let id = Some(MessageId {
        stream: d.stream.clone(),
        sequence: d.stream_sequence,
    });
    Incoming {
        payload,
        origin,
        producer,
        id,
        settle: Box::new(DeliverySettle(d)),
    }
}

/// Reads one or more durable consumers, round robin.
pub struct BusSource {
    consumers: Vec<Arc<dyn Consumer>>,
    next: usize,
    range: Option<(SystemTime, SystemTime)>,
    end_when_idle: bool,
    end_at_range_end: bool,
    finished: bool,
}

impl BusSource {
    /// A source over `consumers`.
    pub fn new(consumers: Vec<Arc<dyn Consumer>>) -> Self {
        Self {
            consumers,
            next: 0,
            range: None,
            end_when_idle: false,
            end_at_range_end: false,
            finished: false,
        }
    }

    /// Replay mode: only messages the bus stored within `[from, to)` are returned (others are
    /// acknowledged on the replay consumer and skipped), and the source ends once caught up.
    pub fn replay(mut self, from: SystemTime, to: SystemTime) -> Self {
        self.range = Some((from, to));
        self.end_when_idle = true;
        self
    }

    /// Replay over ephemeral start-time consumers (`rsh_bus::ConsumerSource::bind_from_time`
    /// at `from`): as [`BusSource::replay`], and the source also ends at the first message
    /// stored at or after `to` (the stream stores in time order), which is left unacknowledged
    /// with everything after it, instead of reading the stream to its end.
    pub fn replay_until(mut self, from: SystemTime, to: SystemTime) -> Self {
        self.range = Some((from, to));
        self.end_when_idle = true;
        self.end_at_range_end = true;
        self
    }
}

#[async_trait]
impl MessageSource for BusSource {
    fn describe(&self) -> String {
        let names: Vec<String> = self
            .consumers
            .iter()
            .map(|c| format!("{}/{}", c.stream(), c.name()))
            .collect();
        format!("bus {}", names.join(","))
    }

    async fn fetch(&mut self, max: usize, wait: Duration) -> Result<Fetched, WorkerError> {
        let n = self.consumers.len();
        if n == 0 || self.finished {
            return Ok(Fetched::End);
        }
        let share = wait / u32::try_from(n).unwrap_or(u32::MAX).max(1);
        for _ in 0..n {
            let i = self.next % n;
            self.next = self.next.wrapping_add(1);
            let Some(c) = self.consumers.get(i) else {
                continue;
            };
            let batch = c
                .fetch(max.max(1), share.max(Duration::from_millis(1)))
                .await?;
            if batch.is_empty() {
                continue;
            }
            let mut out = Vec::with_capacity(batch.len());
            for d in batch {
                if let Some((from, to)) = self.range {
                    if self.end_at_range_end && d.published >= to {
                        // Past the range: this consumer is done (its remaining messages
                        // stay unacknowledged on the ephemeral consumer).
                        self.finished = n == 1;
                        if !self.finished {
                            self.consumers.remove(i);
                        }
                        break;
                    }
                    if d.published < from || d.published >= to {
                        let _ = d.ack().await;
                        continue;
                    }
                }
                out.push(incoming_from_delivery(d));
            }
            if !out.is_empty() {
                return Ok(Fetched::Messages(out));
            }
            if self.finished {
                return Ok(Fetched::End);
            }
            if self.consumers.len() != n {
                // A consumer reached the end of the range: start over with the others.
                return Ok(Fetched::Idle);
            }
        }
        if self.end_when_idle {
            Ok(Fetched::End)
        } else {
            Ok(Fetched::Idle)
        }
    }
}

// ------------------------------------------------------------------------------------------
// JSON lines
// ------------------------------------------------------------------------------------------

struct NoSettle;

#[async_trait]
impl Settle for NoSettle {
    async fn ack(self: Box<Self>) -> Result<(), String> {
        Ok(())
    }
    async fn nak(self: Box<Self>, _delay: Duration) -> Result<(), String> {
        Ok(())
    }
    async fn dead_letter(self: Box<Self>, _detail: &str) -> Result<(), String> {
        Ok(())
    }
    async fn in_progress(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Reads events from a JSON-lines file: either raw event lines, or the event store's own
/// output (`{"key":…,"event":…}`), whose `event` is taken. Lines longer than the limit are
/// passed on truncated to the limit plus one byte, so ingest quarantines them as oversize.
pub struct JsonlSource {
    path: PathBuf,
    reader: std::io::BufReader<std::fs::File>,
    line: u64,
    max_line: usize,
    range: Option<(SystemTime, SystemTime)>,
}

impl JsonlSource {
    /// Opens `path`; lines above `max_line` bytes are cut.
    pub fn open(path: impl AsRef<Path>, max_line: usize) -> std::io::Result<Self> {
        let f = std::fs::File::open(path.as_ref())?;
        Ok(Self {
            path: path.as_ref().to_owned(),
            reader: std::io::BufReader::new(f),
            line: 0,
            max_line,
            range: None,
        })
    }

    /// Keeps only events whose `@timestamp` is within `[from, to)` (lines without a readable
    /// timestamp are kept, so that ingest reports them).
    pub fn with_range(mut self, from: SystemTime, to: SystemTime) -> Self {
        self.range = Some((from, to));
        self
    }

    fn read_line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = Vec::new();
        let limit = self.max_line.saturating_add(1) as u64;
        let n = (&mut self.reader).take(limit).read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        if buf.last() != Some(&b'\n') && buf.len() as u64 >= limit {
            // Over-long: drop the rest of the line.
            let mut rest = Vec::new();
            loop {
                rest.clear();
                let m = (&mut self.reader)
                    .take(65536)
                    .read_until(b'\n', &mut rest)?;
                if m == 0 || rest.last() == Some(&b'\n') {
                    break;
                }
            }
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        Ok(Some(buf))
    }
}

fn unwrap_stored(line: &[u8]) -> Bytes {
    #[derive(serde::Deserialize)]
    struct Stored<'a> {
        #[serde(borrow)]
        key: &'a str,
        #[serde(borrow)]
        event: &'a serde_json::value::RawValue,
    }
    match serde_json::from_slice::<Stored<'_>>(line) {
        Ok(s) if !s.key.is_empty() => Bytes::copy_from_slice(s.event.get().as_bytes()),
        _ => Bytes::copy_from_slice(line),
    }
}

fn timestamp_of(payload: &[u8]) -> Option<SystemTime> {
    #[derive(serde::Deserialize)]
    struct T {
        #[serde(rename = "@timestamp")]
        ts: String,
    }
    let t: T = serde_json::from_slice(payload).ok()?;
    let ts = rsh_core::Timestamp::parse(&t.ts).ok()?;
    Some(ts.to_system_time())
}

#[async_trait]
impl MessageSource for JsonlSource {
    fn describe(&self) -> String {
        format!("file {}", self.path.display())
    }

    async fn fetch(&mut self, max: usize, _wait: Duration) -> Result<Fetched, WorkerError> {
        let mut out = Vec::new();
        while out.len() < max.max(1) {
            let Some(line) = self.read_line()? else {
                break;
            };
            self.line = self.line.saturating_add(1);
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let payload = unwrap_stored(&line);
            if let Some((from, to)) = self.range
                && let Some(ts) = timestamp_of(&payload)
                && (ts < from || ts >= to)
            {
                continue;
            }
            let name = self
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push(Incoming {
                payload,
                origin: Origin {
                    subject: name.clone(),
                    stream: String::new(),
                    consumer: String::new(),
                    stream_sequence: self.line,
                    delivery_count: 1,
                    published: None,
                    headers: rsh_bus::Headers::new(),
                },
                producer: "file".to_owned(),
                id: None,
                settle: Box::new(NoSettle),
            });
        }
        if out.is_empty() {
            Ok(Fetched::End)
        } else {
            Ok(Fetched::Messages(out))
        }
    }
}

// ------------------------------------------------------------------------------------------
// Channel (tests, harness)
// ------------------------------------------------------------------------------------------

/// How a channel message was settled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// Acknowledged.
    Ack,
    /// Negative acknowledgement.
    Nak(Duration),
    /// Dead-lettered with detail.
    DeadLetter(String),
}

/// Settlements of a [`ChannelSource`], by message number.
#[derive(Clone, Debug, Default)]
pub struct SettlementLog(Arc<Mutex<Vec<(u64, Settlement)>>>);

impl SettlementLog {
    /// Everything so far.
    pub fn all(&self) -> Vec<(u64, Settlement)> {
        self.0.lock().clone()
    }

    /// Number of settlements.
    pub fn len(&self) -> usize {
        self.0.lock().len()
    }

    /// Whether none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Dead-letters so far.
    pub fn dead_letters(&self) -> Vec<(u64, String)> {
        self.0
            .lock()
            .iter()
            .filter_map(|(n, s)| match s {
                Settlement::DeadLetter(d) => Some((*n, d.clone())),
                _ => None,
            })
            .collect()
    }
}

struct ChannelSettle {
    n: u64,
    log: SettlementLog,
}

#[async_trait]
impl Settle for ChannelSettle {
    async fn ack(self: Box<Self>) -> Result<(), String> {
        self.log.0.lock().push((self.n, Settlement::Ack));
        Ok(())
    }
    async fn nak(self: Box<Self>, delay: Duration) -> Result<(), String> {
        self.log.0.lock().push((self.n, Settlement::Nak(delay)));
        Ok(())
    }
    async fn dead_letter(self: Box<Self>, detail: &str) -> Result<(), String> {
        self.log
            .0
            .lock()
            .push((self.n, Settlement::DeadLetter(detail.to_owned())));
        Ok(())
    }
    async fn in_progress(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Pushes messages into a [`ChannelSource`].
#[derive(Clone, Debug)]
pub struct ChannelSender {
    tx: mpsc::Sender<Incoming>,
    log: SettlementLog,
    next: Arc<Mutex<u64>>,
    /// Identity of this channel: message identities are `(epoch << 32) + number`, so a channel
    /// opened after a restart never reuses the identity of a message an earlier channel
    /// committed (which the restored pipeline would take for a redelivery and skip).
    epoch: u64,
}

/// Channels opened so far in this process (see [`ChannelSender`]).
static CHANNEL_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl ChannelSender {
    /// Sends `payload` from `producer`; returns its message number.
    pub async fn send(
        &self,
        payload: impl Into<Bytes>,
        producer: &str,
    ) -> Result<u64, WorkerError> {
        self.send_with(payload, producer, &[]).await
    }

    /// Sends `payload` from `producer` with extra headers; returns its message number.
    pub async fn send_with(
        &self,
        payload: impl Into<Bytes>,
        producer: &str,
        extra: &[(&str, &str)],
    ) -> Result<u64, WorkerError> {
        self.send_at(payload, producer, extra, None).await
    }

    /// As [`Self::send_with`], as a message the bus stored at `published`.
    pub async fn send_at(
        &self,
        payload: impl Into<Bytes>,
        producer: &str,
        extra: &[(&str, &str)],
        published: Option<SystemTime>,
    ) -> Result<u64, WorkerError> {
        let n = {
            let mut g = self.next.lock();
            *g = g.saturating_add(1);
            *g
        };
        let mut headers = rsh_bus::Headers::new();
        headers.insert(rsh_bus::header::PRODUCER_ID, producer);
        for (k, v) in extra {
            headers.insert(*k, *v);
        }
        let inc = Incoming {
            payload: payload.into(),
            origin: Origin {
                subject: format!("rsh.farm.{}", sanitize_producer(Some(producer))),
                stream: "CHANNEL".to_owned(),
                consumer: "test".to_owned(),
                stream_sequence: n,
                delivery_count: 1,
                published,
                headers,
            },
            producer: sanitize_producer(Some(producer)),
            id: Some(MessageId {
                stream: "CHANNEL".to_owned(),
                sequence: (self.epoch << 32).wrapping_add(n),
            }),
            settle: Box::new(ChannelSettle {
                n,
                log: self.log.clone(),
            }),
        };
        self.tx
            .send(inc)
            .await
            .map_err(|_| WorkerError::Stopped("channel source closed".into()))?;
        Ok(n)
    }

    /// The settlement log.
    pub fn log(&self) -> &SettlementLog {
        &self.log
    }
}

/// A source fed through a [`ChannelSender`]; ends when every sender is dropped.
pub struct ChannelSource {
    rx: mpsc::Receiver<Incoming>,
}

impl ChannelSource {
    /// A source with room for `capacity` queued messages.
    pub fn new(capacity: usize) -> (ChannelSender, ChannelSource) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            ChannelSender {
                tx,
                log: SettlementLog::default(),
                next: Arc::new(Mutex::new(0)),
                epoch: CHANNEL_EPOCH
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    .wrapping_add(1),
            },
            ChannelSource { rx },
        )
    }
}

#[async_trait]
impl MessageSource for ChannelSource {
    fn describe(&self) -> String {
        "channel".to_owned()
    }

    async fn fetch(&mut self, max: usize, wait: Duration) -> Result<Fetched, WorkerError> {
        let first = match tokio::time::timeout(wait, self.rx.recv()).await {
            Err(_) => return Ok(Fetched::Idle),
            Ok(None) => return Ok(Fetched::End),
            Ok(Some(m)) => m,
        };
        let mut out = vec![first];
        while out.len() < max.max(1) {
            match self.rx.try_recv() {
                Ok(m) => out.push(m),
                Err(_) => break,
            }
        }
        Ok(Fetched::Messages(out))
    }
}
