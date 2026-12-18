//! Where accepted mail goes. The engine never relays or delivers: it streams each message to
//! a [`MailSink`] supplied by the caller.

use std::sync::{Arc, Mutex};

use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};

/// An ESMTP parameter of MAIL or RCPT (`SIZE=1024`, `SMTPUTF8`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailParam {
    /// Keyword, upper case.
    pub keyword: String,
    /// Value, as sent.
    pub value: Option<String>,
}

/// How the message body was transferred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transfer {
    /// DATA with dot-stuffing.
    Data,
    /// BDAT chunks (RFC 3030).
    Bdat,
}

/// Everything the client declared about a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Name given in HELO/EHLO.
    pub client_name: Option<String>,
    /// The client used EHLO.
    pub esmtp: bool,
    /// Reverse path without brackets; empty for the null sender.
    pub mail_from: String,
    /// MAIL parameters.
    pub mail_params: Vec<MailParam>,
    /// Accepted forward paths, in order.
    pub rcpt_to: Vec<String>,
    /// Principal of a successful AUTH.
    pub authenticated_as: Option<String>,
    /// The session was TLS when the message was sent.
    pub tls: bool,
    /// `BODY=` value, upper case.
    pub body: Option<String>,
    /// `SMTPUTF8` was given.
    pub smtputf8: bool,
    /// `SIZE=` value.
    pub declared_size: Option<u64>,
    /// DATA or BDAT.
    pub transfer: Transfer,
    /// RCPT parameters, in the order of `rcpt_to` (empty lists for recipients without any).
    #[serde(default)]
    pub rcpt_params: Vec<Vec<MailParam>>,
    /// DSN request (RFC 3461), when MAIL or RCPT carried DSN parameters.
    #[serde(default)]
    pub dsn: Option<DsnRequest>,
    /// Attributes claimed through an accepted XCLIENT.
    #[serde(default)]
    pub xclient: Vec<MailParam>,
    /// Attributes claimed through an accepted XFORWARD.
    #[serde(default)]
    pub xforward: Vec<MailParam>,
}

/// DSN parameters of one transaction, xtext-decoded (RFC 3461).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsnRequest {
    /// `RET` (`FULL` or `HDRS`), upper case.
    pub ret: Option<String>,
    /// `ENVID`.
    pub envid: Option<String>,
    /// Per accepted recipient.
    pub recipients: Vec<RecipientDsn>,
}

/// DSN parameters of one recipient.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientDsn {
    /// The forward path.
    pub address: String,
    /// `NOTIFY` values, upper case (`NEVER`, or `SUCCESS`, `FAILURE`, `DELAY`).
    pub notify: Vec<String>,
    /// `ORCPT` (`addr-type;address`).
    pub orcpt: Option<String>,
}

/// How a message transfer ended, handed to [`MessageWriter::finish`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageOutcome {
    /// Message size after dot-unstuffing (including bytes past the limit).
    pub size: u64,
    /// Bytes written to the sink.
    pub stored: u64,
    /// SHA-256 of the stored bytes, lower-case hex.
    pub sha256: String,
    /// The message passed the size limit; only the first `stored` bytes were written.
    pub truncated: bool,
    /// The end of the message was received (false if the client vanished mid-message).
    pub complete: bool,
    /// The engine will accept the message (2xx) if `finish` succeeds.
    pub will_accept: bool,
    /// Queue identifier that will be given to the client.
    pub queue_id: Option<String>,
}

/// Failure of the sink. The engine answers with the persona's `data.failed` reply.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("mail sink error: {0}")]
pub struct SinkError(pub String);

/// Receives messages. Implemented by the caller (object store, quarantine, test double).
pub trait MailSink: Send + Sync + 'static {
    /// Starts a message. Called when the 354 reply (DATA) or the first chunk (BDAT) is
    /// about to be read.
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        envelope: &'a Envelope,
    ) -> BoxFuture<'a, Result<Box<dyn MessageWriter>, SinkError>>;
}

/// One message being written.
pub trait MessageWriter: Send {
    /// Appends raw message bytes (dot-unstuffed, line endings as sent).
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>>;
    /// Ends the message. Always called once, also for interrupted or oversized messages.
    fn finish(
        self: Box<Self>,
        outcome: MessageOutcome,
    ) -> BoxFuture<'static, Result<(), SinkError>>;
}

/// A message kept by [`MemorySink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMessage {
    /// The connection it came from.
    pub conn: ConnInfo,
    /// The envelope.
    pub envelope: Envelope,
    /// The stored bytes.
    pub data: Vec<u8>,
    /// How it ended.
    pub outcome: MessageOutcome,
}

/// A sink that keeps messages in memory, up to a total byte budget. For tests and small
/// deployments; bytes past the budget are counted but not kept.
#[derive(Debug, Clone)]
pub struct MemorySink {
    inner: Arc<Mutex<MemoryInner>>,
}

#[derive(Debug)]
struct MemoryInner {
    budget: usize,
    used: usize,
    messages: Vec<StoredMessage>,
}

impl MemorySink {
    /// A sink keeping at most `budget` bytes of message data in total.
    pub fn new(budget: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MemoryInner {
                budget,
                used: 0,
                messages: Vec::new(),
            })),
        }
    }

    /// Messages finished so far.
    pub fn messages(&self) -> Vec<StoredMessage> {
        lock(&self.inner).messages.clone()
    }
}

fn lock(m: &Mutex<MemoryInner>) -> std::sync::MutexGuard<'_, MemoryInner> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct MemoryWriter {
    inner: Arc<Mutex<MemoryInner>>,
    conn: ConnInfo,
    envelope: Envelope,
    data: Vec<u8>,
}

impl MailSink for MemorySink {
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        envelope: &'a Envelope,
    ) -> BoxFuture<'a, Result<Box<dyn MessageWriter>, SinkError>> {
        let w = MemoryWriter {
            inner: self.inner.clone(),
            conn: conn.clone(),
            envelope: envelope.clone(),
            data: Vec::new(),
        };
        Box::pin(async move { Ok(Box::new(w) as Box<dyn MessageWriter>) })
    }
}

impl MessageWriter for MemoryWriter {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        let mut g = lock(&self.inner);
        let room = g.budget.saturating_sub(g.used);
        let take = room.min(chunk.len());
        if let Some(part) = chunk.get(..take) {
            self.data.extend_from_slice(part);
            g.used = g.used.saturating_add(take);
        }
        Box::pin(async { Ok(()) })
    }

    fn finish(
        self: Box<Self>,
        outcome: MessageOutcome,
    ) -> BoxFuture<'static, Result<(), SinkError>> {
        let me = *self;
        lock(&me.inner).messages.push(StoredMessage {
            conn: me.conn,
            envelope: me.envelope,
            data: me.data,
            outcome,
        });
        Box::pin(async { Ok(()) })
    }
}
