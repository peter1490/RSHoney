//! What an HTTP connection publishes behind its answers.
//!
//! The event of a request names the objects that keep it, so it can only go out once the
//! recording's sink has taken them, and a client must not be able to time that sink. The
//! request path hands each such event over with what to store; one task per connection stores
//! and publishes, in the order given. The queue is bounded (`limits.publish_queue` events,
//! `limits.publish_queue_bytes` held for them): past it the next request is not handled until
//! there is room, which a client sees as a busy server. Nothing is dropped.
//!
//! At the end of a session the queue is emptied ([`Publisher::drain`]). When that takes too
//! long (a session cancelled while the sink is slow), the events left go out without their
//! objects, saying so.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_core::event::{Capture, Event, ObjectRef};
use rsh_recorder::{BodyMeta, BodyRole, BodyWriter, RecorderError, Sha256Digest, StorageError};
use serde_json::{Map, Value};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::HttpInstance;
use crate::services::SessionCtx;
use crate::shared::access;

/// Longest a session that ended by itself waits for its events to be published. The client
/// has its connection closed by then.
const DRAIN: Duration = Duration::from_secs(20);
/// The same for a cancelled session, which the node stops after two seconds; the second
/// wait, for the events published without their objects, is half of it.
const CANCEL_DRAIN: Duration = Duration::from_secs(1);
/// What a queued event is counted for, besides the bytes it holds.
const EVENT_BYTES: usize = 4 * 1024;

/// The body of a request, to keep before its event goes out.
#[derive(Debug, Default)]
pub enum Body {
    /// Nothing to keep: no body, one below `store_bodies_from`, or a tunnel.
    #[default]
    None,
    /// Held in memory, with its declared media type.
    Held(Bytes, Option<String>),
    /// Written to the recording as it streamed: its commit is what is left.
    Streamed(Box<BodyWriter>),
    /// It should have been kept and was not, and why.
    Lost(&'static str),
}

/// A request's event and what to store for it.
pub(super) struct RequestJob {
    pub event: Event,
    /// The request as HTTP/1 bytes.
    pub raw: Bytes,
    pub h2: bool,
    /// `raw` is not the whole request.
    pub cut: bool,
    /// The request had trailer fields, which `raw` does not.
    pub trailers_dropped: bool,
    pub body: Body,
    /// The request holds, or may hold, a secret: its objects are marked.
    pub holds: bool,
}

pub(super) enum Job {
    Request(Box<RequestJob>),
    /// The event of a TLS handshake, and the raw client hello it refers to.
    Hello(Box<Event>, Vec<u8>),
}

impl Job {
    fn bytes(&self) -> usize {
        let held = match self {
            Job::Request(r) => r.raw.len().saturating_add(match &r.body {
                Body::Held(b, _) => b.len(),
                _ => 0,
            }),
            Job::Hello(_, raw) => raw.len(),
        };
        held.saturating_add(EVENT_BYTES)
    }
}

/// Why the recorder did not store something: what the event says is missing.
pub(super) fn not_kept(error: &RecorderError) -> &'static str {
    match error {
        // The sink's budget for what clients send ([`crate::objects`]).
        RecorderError::Storage(StorageError::Refused(_)) => "budget",
        // The recording's own limit on bodies.
        RecorderError::Limit(_) => "limit",
        _ => "storage",
    }
}

/// What is waiting to be published.
#[derive(Clone, Copy, Debug, Default)]
struct Depth {
    jobs: usize,
    bytes: usize,
}

/// The publishing side of one connection.
pub(super) struct Publisher {
    jobs: mpsc::UnboundedSender<(Job, usize)>,
    depth: Arc<watch::Sender<Depth>>,
    /// Stops the storing: what is left is published without objects.
    give_up: CancellationToken,
    max_jobs: usize,
    max_bytes: usize,
}

impl Publisher {
    pub fn start(inst: Arc<HttpInstance>, ctx: SessionCtx) -> Self {
        let (jobs, rx) = mpsc::unbounded_channel();
        let depth = Arc::new(watch::Sender::new(Depth::default()));
        let give_up = CancellationToken::new();
        let max_jobs = inst.policy.limits.publish_queue.max(1);
        let max_bytes = inst.policy.limits.publish_queue_bytes.max(1);
        let worker = Worker {
            inst,
            ctx,
            stored: 0,
            kept: HashMap::new(),
            give_up: give_up.clone(),
        };
        tokio::spawn(worker.run(rx, depth.clone()));
        Self {
            jobs,
            depth,
            give_up,
            max_jobs,
            max_bytes,
        }
    }

    /// Queues one job. Never waits: [`Self::room`] is what holds a client back.
    pub fn push(&self, job: Job) {
        let bytes = job.bytes();
        self.depth.send_modify(|d| {
            d.jobs = d.jobs.saturating_add(1);
            d.bytes = d.bytes.saturating_add(bytes);
        });
        // The worker lives as long as this sender.
        let _ = self.jobs.send((job, bytes));
    }

    /// Waits until the queue is below its bounds: before the next request is handled.
    pub async fn room(&self) {
        let mut depth = self.depth.subscribe();
        let _ = depth
            .wait_for(|d| d.jobs < self.max_jobs && d.bytes < self.max_bytes)
            .await;
    }

    /// Empties the queue, within a bound: what the sink has not taken by then is published
    /// without its objects.
    pub async fn drain(&self, cancel: &CancellationToken) {
        let mut depth = self.depth.subscribe();
        let idle = async move {
            let _ = depth.wait_for(|d| d.jobs == 0).await;
        };
        tokio::pin!(idle);
        let cancelled = async {
            cancel.cancelled().await;
            tokio::time::sleep(CANCEL_DRAIN).await;
        };
        tokio::select! {
            biased;
            () = &mut idle => return,
            () = cancelled => {}
            () = tokio::time::sleep(DRAIN) => {}
        }
        self.give_up.cancel();
        let _ = tokio::time::timeout(CANCEL_DRAIN / 2, idle).await;
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        // Nothing waits for the objects any more (the session's task was stopped).
        self.give_up.cancel();
    }
}

/// A request kept as an object.
#[derive(Clone, Copy)]
struct KeptRequest {
    /// The object's digest.
    object: Sha256Digest,
    /// Whether the object is shorter than what was given to the recorder.
    truncated: bool,
    /// Whether it was stored marked as holding a credential.
    marked: bool,
}

struct Worker {
    inst: Arc<HttpInstance>,
    ctx: SessionCtx,
    /// Requests of new bytes this connection has tried to keep as objects.
    stored: u32,
    /// The ones kept, by the digest of their bytes: the same bytes again cost nothing.
    kept: HashMap<Sha256Digest, KeptRequest>,
    give_up: CancellationToken,
}

impl Worker {
    async fn run(
        mut self,
        mut jobs: mpsc::UnboundedReceiver<(Job, usize)>,
        depth: Arc<watch::Sender<Depth>>,
    ) {
        while let Some((job, bytes)) = jobs.recv().await {
            match job {
                Job::Request(r) => self.request(*r).await,
                Job::Hello(event, raw) => self.hello(*event, raw).await,
            }
            depth.send_modify(|d| {
                d.jobs = d.jobs.saturating_sub(1);
                d.bytes = d.bytes.saturating_sub(bytes);
            });
        }
    }

    /// `store`, unless the session gave up waiting for its sink.
    async fn unless_given_up<T>(
        &self,
        store: impl Future<Output = Result<T, RecorderError>>,
    ) -> Result<T, &'static str> {
        tokio::select! {
            biased;
            () = self.give_up.cancelled() => Err("stopped"),
            r = store => r.map_err(|e| {
                tracing::debug!(error = %e, "object of a request not stored");
                not_kept(&e)
            }),
        }
    }

    /// Keeps the request's bytes and its body as objects of the recording, names them in its
    /// event and publishes it.
    async fn request(&mut self, job: RequestJob) {
        let RequestJob {
            mut event,
            raw,
            h2,
            cut,
            trailers_dropped,
            body,
            holds,
        } = job;
        let mut extra = Map::new();
        let body_ref = match self.body(body, holds).await {
            Ok(r) => r,
            Err(why) => {
                extra.insert("request_body_not_kept".into(), why.into());
                None
            }
        };
        self.keep(&raw, h2, cut, holds, &mut extra).await;
        if trailers_dropped && extra.contains_key("request_sha256") {
            extra.insert("request_trailers_dropped".into(), true.into());
        }
        if holds && (body_ref.is_some() || extra.contains_key("request_sha256")) {
            extra.insert("request_access".into(), "credential".into());
        }
        if body_ref.is_some() || !extra.is_empty() {
            let capture = event.rshoney.capture.get_or_insert_with(Capture::default);
            capture.request_body_sha256 = body_ref;
            capture.extra.extend(extra);
        }
        self.ctx.emitter.emit(event).await;
    }

    /// Stores a body: its digest, `None` for one that is not an object of its own, or why it
    /// was not stored.
    async fn body(&self, body: Body, holds: bool) -> Result<Option<String>, &'static str> {
        let entry = match body {
            Body::None => return Ok(None),
            Body::Lost(why) => return Err(why),
            Body::Held(bytes, media_type) => {
                if bytes.is_empty() || bytes.len() < self.inst.http.store_bodies_from {
                    return Ok(None);
                }
                let mut meta = BodyMeta::new(BodyRole::Request);
                meta.label = Some(access::label("http-request-body", holds));
                meta.media_type = media_type;
                self.unless_given_up(self.ctx.recorder.store_body(meta, &bytes))
                    .await?
            }
            Body::Streamed(writer) => self.unless_given_up(writer.finish()).await?,
        };
        Ok(Some(entry.sha256.to_hex()))
    }

    /// The request as one object, head and body as received, cut at the policy's limit: what
    /// a replay sends again.
    async fn keep(
        &mut self,
        raw: &[u8],
        h2: bool,
        cut: bool,
        holds: bool,
        out: &mut Map<String, Value>,
    ) {
        let limits = &self.inst.policy.limits;
        if limits.stored_request_bytes == 0 || raw.is_empty() {
            return;
        }
        let kept = raw
            .get(..raw.len().min(limits.stored_request_bytes))
            .unwrap_or_default();
        let bytes = Sha256Digest::of(kept);
        let object = match self.kept.get(&bytes) {
            Some(k) if k.marked || !holds => *k,
            _ => {
                if self.stored >= limits.stored_requests {
                    out.insert("request_not_kept".into(), "limit".into());
                    return;
                }
                self.stored = self.stored.saturating_add(1);
                let mut meta = BodyMeta::new(BodyRole::Request);
                meta.label = Some(access::label("http-request", holds));
                meta.media_type = Some("application/http".into());
                match self
                    .unless_given_up(self.ctx.recorder.store_body(meta, kept))
                    .await
                {
                    Ok(entry) => {
                        let k = KeptRequest {
                            object: entry.sha256,
                            truncated: entry.truncated,
                            marked: holds,
                        };
                        self.kept.insert(bytes, k);
                        k
                    }
                    Err(why) => {
                        out.insert("request_not_kept".into(), why.into());
                        return;
                    }
                }
            }
        };
        let cut = cut || object.truncated || kept.len() < raw.len();
        // HTTP/2 has no such bytes on the wire: this is its HTTP/1.1 form.
        let form = if h2 { "rebuilt" } else { "exact" };
        out.insert("request_sha256".into(), object.object.to_hex().into());
        out.insert("request_bytes".into(), raw.len().into());
        out.insert("request_truncated".into(), cut.into());
        out.insert("request_form".into(), form.into());
    }

    async fn hello(&self, mut event: Event, raw: Vec<u8>) {
        if !raw.is_empty() {
            let mut meta = BodyMeta::new(BodyRole::Other);
            meta.label = Some("tls-client-hello".into());
            meta.media_type = Some("application/octet-stream".into());
            let stored = self
                .unless_given_up(self.ctx.recorder.store_body(meta, &raw))
                .await;
            if let (Ok(entry), Some(tls)) = (stored, event.rshoney.tls.as_mut()) {
                tls.client_hello = Some(ObjectRef {
                    sha256: Some(entry.sha256.to_hex()),
                    size: Some(entry.size),
                    ..Default::default()
                });
            }
        }
        self.ctx.emitter.emit(event).await;
    }
}
