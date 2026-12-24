//! Batches the bus stores in order: all of a batch or none of it (JetStream atomic publish,
//! NATS 2.12).
//!
//! A batch may only hold messages of one stream, which the publisher learns from the
//! acknowledgements: a subject is batched once a message of it has been stored. Whatever a
//! batch cannot do (an older server, a stream without `allow_atomic`, a refused message, a
//! message already stored) is done again one message at a time, which the idempotency keys
//! make safe; only messages that have one are batched.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_nats::{HeaderName, HeaderValue};
use bytes::Bytes;
use parking_lot::Mutex;
use serde::Deserialize;

use super::{PublishSettings, publish_with_retry, to_nats_headers};
use crate::error::BusError;
use crate::message::{OutboundMessage, PublishAck, header};
use crate::traits::Attempt;

/// Most messages of one batch (the server takes up to 1000 by default).
const MAX_BATCH: usize = 256;
/// Most subjects whose stream is remembered.
const MAX_SUBJECTS: usize = 4096;
/// How long a stream that refused batches is not asked again.
const REFUSED_FOR: Duration = Duration::from_secs(60);
/// The server's "atomic publish is disabled".
const DISABLED: u64 = 10174;

const BATCH_ID: &str = "Nats-Batch-Id";
const BATCH_SEQUENCE: &str = "Nats-Batch-Sequence";
const BATCH_COMMIT: &str = "Nats-Batch-Commit";

/// What a publisher knows about the streams behind its subjects.
#[derive(Debug, Default)]
pub(crate) struct AtomicState {
    subjects: Mutex<HashMap<String, String>>,
    refused: Mutex<HashMap<String, Instant>>,
    /// The server behind this connection stores batched messages one by one.
    unsupported: AtomicBool,
}

impl AtomicState {
    fn learn(&self, subject: &str, stream: &str) {
        let mut subjects = self.subjects.lock();
        if subjects.len() >= MAX_SUBJECTS {
            subjects.clear();
        }
        subjects.insert(subject.to_owned(), stream.to_owned());
    }

    /// How many of `messages`, from the first, can go in one batch.
    fn run(&self, messages: &[OutboundMessage]) -> usize {
        let subjects = self.subjects.lock();
        let refused = self.refused.lock();
        let mut stream = None;
        messages
            .iter()
            .take(MAX_BATCH)
            .take_while(|m| {
                if m.headers.get(header::IDEMPOTENCY_KEY).is_none() {
                    return false;
                }
                let Some(s) = subjects.get(&m.subject) else {
                    return false;
                };
                if refused.get(s).is_some_and(|at| at.elapsed() < REFUSED_FOR) {
                    return false;
                }
                *stream.get_or_insert(s) == s
            })
            .count()
    }

    fn refuse(&self, subject: &str) {
        let Some(stream) = self.subjects.lock().get(subject).cloned() else {
            return;
        };
        self.refused.lock().insert(stream, Instant::now());
    }
}

/// The server's answer to a batched request.
#[derive(Debug, Deserialize)]
struct Reply {
    error: Option<ReplyError>,
    stream: Option<String>,
    #[serde(default)]
    seq: u64,
    batch: Option<String>,
    #[serde(default)]
    count: u64,
}

#[derive(Debug, Deserialize)]
struct ReplyError {
    #[serde(default)]
    err_code: u64,
    #[serde(default)]
    description: String,
}

enum Batch {
    /// Every message of the batch was stored.
    Stored(Vec<PublishAck>),
    /// Nothing is known to be stored and the bus did not answer: send again later.
    Failed(BusError),
    /// Nothing of the batch was stored as a batch: send one message at a time.
    OneByOne,
}

/// One publisher's means of publishing.
pub(crate) struct Ordered<'a> {
    pub client: &'a async_nats::Client,
    pub js: &'a async_nats::jetstream::Context,
    pub settings: &'a PublishSettings,
    pub state: &'a Arc<AtomicState>,
}

impl Ordered<'_> {
    /// Whether batches are used at all with this server.
    pub(crate) fn batches(&self) -> bool {
        !self.state.unsupported.load(Ordering::Relaxed)
            && self.client.is_server_compatible(2, 12, 0)
    }

    pub(crate) async fn publish(
        &self,
        messages: &[OutboundMessage],
        step: Duration,
    ) -> Vec<Attempt> {
        let mut out = Vec::with_capacity(messages.len());
        let mut rest = messages;
        while !rest.is_empty() {
            let run = if self.batches() {
                self.state.run(rest)
            } else {
                0
            };
            let (now, later) = rest.split_at(run.max(1).min(rest.len()));
            rest = later;
            if now.len() > 1 {
                let start = Instant::now();
                match self.batch(now, step).await {
                    Batch::Stored(acks) => {
                        let took = start.elapsed();
                        out.extend(acks.into_iter().map(|a| Attempt {
                            outcome: Ok(a),
                            took,
                        }));
                        continue;
                    }
                    Batch::Failed(e) => {
                        out.push(Attempt {
                            outcome: Err(e),
                            took: start.elapsed(),
                        });
                        return out;
                    }
                    Batch::OneByOne => {}
                }
            }
            for message in now {
                let start = Instant::now();
                let outcome =
                    tokio::time::timeout(step, publish_with_retry(self.js, message, self.settings))
                        .await
                        .unwrap_or_else(|_| {
                            Err(BusError::Timeout("publish acknowledgement".into()))
                        });
                if let Ok(ack) = &outcome {
                    self.state.learn(&message.subject, &ack.stream);
                }
                let stop = matches!(&outcome, Err(e) if e.is_transient());
                out.push(Attempt {
                    outcome,
                    took: start.elapsed(),
                });
                if stop {
                    return out;
                }
            }
        }
        out
    }

    /// Sends `messages` (two or more, of one stream) as one batch.
    async fn batch(&self, messages: &[OutboundMessage], step: Duration) -> Batch {
        let inbox = self.client.new_inbox();
        let Some(id) = inbox.rsplit('.').next() else {
            return Batch::OneByOne;
        };
        // Every message is checked before the first is sent.
        let mut prepared = Vec::with_capacity(messages.len());
        for (n, message) in messages.iter().enumerate() {
            if message.validate(usize::MAX).is_err() {
                return Batch::OneByOne;
            }
            let Ok(mut headers) = to_nats_headers(&message.headers) else {
                return Batch::OneByOne;
            };
            let Ok(id) = id.parse::<HeaderValue>() else {
                return Batch::OneByOne;
            };
            headers.insert(HeaderName::from_static(BATCH_ID), id);
            headers.insert(
                HeaderName::from_static(BATCH_SEQUENCE),
                HeaderValue::from(n.saturating_add(1) as u64),
            );
            prepared.push((message.subject.clone(), headers, message.payload.clone()));
        }
        let Some((subject, mut headers, payload)) = prepared.pop() else {
            return Batch::OneByOne;
        };
        headers.insert(
            HeaderName::from_static(BATCH_COMMIT),
            HeaderValue::from(1u64),
        );
        let mut prepared = prepared.into_iter();
        let Some((first_subject, first_headers, first_payload)) = prepared.next() else {
            return Batch::OneByOne;
        };

        // The first message opens the batch; the server says whether it takes one.
        match self
            .request(&first_subject, first_headers, first_payload, step)
            .await
        {
            Ok(None) => {}
            Ok(Some(reply)) => return self.declined(&first_subject, &reply),
            Err(Some(e)) => return Batch::Failed(e),
            Err(None) => return Batch::OneByOne,
        }
        for (subject, headers, payload) in prepared {
            if self
                .client
                .publish_with_headers(subject, headers, payload)
                .await
                .is_err()
            {
                return Batch::OneByOne;
            }
        }
        let total = messages.len() as u64;
        match self.request(&subject, headers, payload, step).await {
            Ok(Some(Reply {
                error: None,
                stream: Some(stream),
                seq,
                batch: Some(_),
                count,
            })) if count == total && seq >= total => Batch::Stored(
                (seq.saturating_sub(total)..seq)
                    .map(|before| PublishAck {
                        stream: stream.clone(),
                        sequence: before.saturating_add(1),
                        duplicate: false,
                    })
                    .collect(),
            ),
            Ok(Some(reply)) => self.declined(&subject, &reply),
            Ok(None) => Batch::OneByOne,
            Err(Some(e)) => Batch::Failed(e),
            Err(None) => Batch::OneByOne,
        }
    }

    /// An answer that is not the acknowledgement of a batch.
    fn declined(&self, subject: &str, reply: &Reply) -> Batch {
        match &reply.error {
            Some(e) => {
                tracing::debug!(
                    code = e.err_code,
                    error = %e.description,
                    "rsh-bus: batch declined, publishing one at a time"
                );
                if e.err_code == DISABLED {
                    self.state.refuse(subject);
                }
            }
            // An acknowledgement of one message: the stream's server knows no batches (a
            // leaf node in front of an older one).
            None if reply.batch.is_none() && reply.stream.is_some() => {
                self.state.unsupported.store(true, Ordering::Relaxed);
            }
            None => {}
        }
        Batch::OneByOne
    }

    /// Sends one message of a batch and waits for the server's answer: `None` for the empty
    /// one that lets the batch go on. `Err(Some)` when the server stayed silent, `Err(None)`
    /// when the message could not be asked about.
    async fn request(
        &self,
        subject: &str,
        headers: async_nats::HeaderMap,
        payload: Bytes,
        step: Duration,
    ) -> Result<Option<Reply>, Option<BusError>> {
        let silent = || Some(BusError::Timeout(format!("publish to {subject}")));
        let answer = tokio::time::timeout(
            step,
            self.client
                .request_with_headers(subject.to_owned(), headers, payload),
        )
        .await
        .map_err(|_| silent())?;
        match answer {
            Ok(message) if message.payload.is_empty() && message.status.is_none() => Ok(None),
            Ok(message) => serde_json::from_slice(&message.payload)
                .map(Some)
                .map_err(|_| None),
            Err(e) if e.kind() == async_nats::RequestErrorKind::TimedOut => Err(silent()),
            Err(_) => Err(None),
        }
    }
}
