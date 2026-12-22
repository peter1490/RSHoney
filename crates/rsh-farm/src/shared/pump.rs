//! The bounded queues between an engine and the event bus, and what the recording keeps.
//!
//! Engine callbacks are synchronous and must not block, so every service puts a bounded queue
//! between them and the session's [`Emitter`]. A full queue drops the item; the drop is
//! counted and reported by the node ([`Emitter::event_dropped`]) under the queue's name.
//!
//! * [`Bridge`]: the bare queue of any item type, drained by the service's own task (SMB, RDP,
//!   FTP engine events).
//! * [`EventPump`]: a queue of finished events (and, when started with a byte budget, of
//!   content to store first) drained by its own task into the emitter (mail, directory,
//!   key-value and SQL Server services).
//! * [`EventQueue`]: engine events still to translate and finished events, in one order,
//!   drained by the service's translator (PostgreSQL, MySQL).
//!
//! All three are kept: they differ in who drains the queue and in what travels through it,
//! which is what each engine's callback shape requires.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::event::{Event, ObjectRef};
use rsh_recorder::{BodyMeta, BodyRole, BodyWriter};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::events::Emitter;
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::SessionCtx;

fn default_event_queue() -> usize {
    1024
}

/// Bounds of the bridge between an engine and the event bus. Not visible to the client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeLimits {
    /// Events queued between the engine and the bus; past it events are dropped and counted.
    #[serde(default = "default_event_queue")]
    pub event_queue: usize,
}

impl Default for BridgeLimits {
    fn default() -> Self {
        Self {
            event_queue: default_event_queue(),
        }
    }
}

/// Counts a handled request (command, statement, query) for the node and the decoy.
pub fn count_request(ctx: &SessionCtx) {
    Metrics::inc(&ctx.metrics.requests);
    ctx.metrics.decoy(&ctx.conn.decoy_id, DecoyCounter::Request);
}

// ---------------------------------------------------------------------------------------------
// Bridge
// ---------------------------------------------------------------------------------------------

/// A bounded queue of `W` between an engine's synchronous callbacks and the session's task.
pub struct Bridge<W> {
    tx: Mutex<Option<mpsc::Sender<W>>>,
    emitter: Arc<Emitter>,
    queue: &'static str,
}

impl<W> std::fmt::Debug for Bridge<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

impl<W: Send + 'static> Bridge<W> {
    /// A bridge of `capacity` items (at least one) and its receiving end. `queue` names it in
    /// `events_dropped` reports.
    pub fn new(
        emitter: Arc<Emitter>,
        capacity: usize,
        queue: &'static str,
    ) -> (Arc<Self>, mpsc::Receiver<W>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Arc::new(Self {
                tx: Mutex::new(Some(tx)),
                emitter,
                queue,
            }),
            rx,
        )
    }

    /// Queues `item` without waiting; a full or closed queue drops it.
    pub fn push(&self, item: W) {
        self.offer(item);
    }

    /// [`Bridge::push`]; `false` when the item was dropped.
    fn offer(&self, item: W) -> bool {
        let sent = match self.tx.lock().as_ref() {
            Some(tx) => tx.try_send(item).is_ok(),
            None => false,
        };
        if !sent {
            self.emitter.event_dropped(self.queue);
        }
        sent
    }

    /// Queues `item`, waiting for room; a closed queue drops it.
    pub async fn send(&self, item: W) {
        let tx = self.tx.lock().clone();
        let sent = match tx {
            Some(tx) => tx.send(item).await.is_ok(),
            None => false,
        };
        if !sent {
            self.emitter.event_dropped(self.queue);
        }
    }

    /// Closes the queue: the receiver ends once it has taken what was queued.
    pub fn close(&self) {
        drop(self.tx.lock().take());
    }

    /// The session's emitter.
    pub fn emitter(&self) -> &Arc<Emitter> {
        &self.emitter
    }
}

/// Pushes finished events into a session's queue, waiting for room, in order with what the
/// engine queued before (the TLS handshake event goes through it).
pub trait EventPush: Send + Sync + 'static {
    /// Queues `event`.
    fn push_event(&self, event: Event) -> BoxFuture<'_, ()>;
}

// ---------------------------------------------------------------------------------------------
// Event pump
// ---------------------------------------------------------------------------------------------

/// Builds the events of stored content once the recording has (or has not) kept it.
pub type AfterStore = Box<dyn FnOnce(Option<StoredObject>) -> Vec<Event> + Send>;

enum Job {
    Event(Box<Event>),
    Store {
        meta: BodyMeta,
        bytes: Vec<u8>,
        then: AfterStore,
    },
}

/// A bounded queue of finished events, emptied by its own task into the session's emitter.
/// Content to store travels through it too, bounded in bytes.
pub struct EventPump {
    bridge: Arc<Bridge<Job>>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl std::fmt::Debug for EventPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventPump")
            .field("queue", &self.bridge.queue)
            .finish_non_exhaustive()
    }
}

/// The task emptying a pump.
#[derive(Debug)]
pub struct PumpTask(JoinHandle<()>);

impl EventPump {
    /// A pump of `capacity` events for one session, and the task that empties it. `queue`
    /// names it in `events_dropped` reports. Content cannot be stored through it.
    pub fn start(ctx: &SessionCtx, capacity: usize, queue: &'static str) -> (Arc<Self>, PumpTask) {
        Self::start_storing(ctx, capacity, 0, queue)
    }

    /// A pump of `capacity` jobs holding at most `max_bytes` of content to store, and the task
    /// that empties it into the session's emitter and recording.
    pub fn start_storing(
        ctx: &SessionCtx,
        capacity: usize,
        max_bytes: usize,
        queue: &'static str,
    ) -> (Arc<Self>, PumpTask) {
        let (bridge, mut rx) = Bridge::new(ctx.emitter.clone(), capacity, queue);
        let emitter = ctx.emitter.clone();
        let recorder = ctx.recorder.clone();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let queued = queued_bytes.clone();
        let task = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    Job::Event(e) => emitter.emit(*e).await,
                    Job::Store { meta, bytes, then } => {
                        let stored = match recorder.store_body(meta, &bytes).await {
                            Ok(entry) => Some(StoredObject {
                                sha256: entry.sha256.to_hex(),
                                size: entry.size,
                                truncated: entry.truncated,
                            }),
                            Err(e) => {
                                tracing::debug!(error = %e, "captured content not stored");
                                None
                            }
                        };
                        queued.fetch_sub(bytes.len(), Ordering::Relaxed);
                        drop(bytes);
                        for e in then(stored) {
                            emitter.emit(e).await;
                        }
                    }
                }
            }
        });
        (
            Arc::new(Self {
                bridge,
                queued_bytes,
                max_bytes,
            }),
            PumpTask(task),
        )
    }

    /// The session's emitter (to build events).
    pub fn emitter(&self) -> &Arc<Emitter> {
        self.bridge.emitter()
    }

    fn try_push(&self, job: Job) -> Result<(), Job> {
        match self.bridge.tx.lock().as_ref() {
            Some(tx) => tx.try_send(job).map_err(|e| match e {
                mpsc::error::TrySendError::Full(j) | mpsc::error::TrySendError::Closed(j) => j,
            }),
            None => Err(job),
        }
    }

    /// Queues `event` without waiting; a full queue drops it and the node counts the drop.
    pub fn push(&self, event: Event) {
        if let Err(job) = self.try_push(Job::Event(Box::new(event))) {
            if let Job::Event(dropped) = job {
                self.bridge.emitter.withdraw(&dropped);
            }
            self.bridge.emitter.event_dropped(self.bridge.queue);
        }
    }

    /// Queues `event`, waiting for room.
    pub async fn send(&self, event: Event) {
        self.bridge.send(Job::Event(Box::new(event))).await;
    }

    /// Queues `bytes` to be stored in the recording (as `meta`), then the events `then`
    /// builds. Past the byte budget the content is not stored and `then` gets `None`.
    pub fn store(&self, meta: BodyMeta, bytes: Vec<u8>, then: AfterStore) {
        let len = bytes.len();
        let before = self.queued_bytes.fetch_add(len, Ordering::Relaxed);
        if before.saturating_add(len) > self.max_bytes {
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            for e in then(None) {
                self.push(e);
            }
            return;
        }
        if let Err(job) = self.try_push(Job::Store { meta, bytes, then }) {
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            if let Job::Store { then, .. } = job {
                for e in then(None) {
                    self.push(e);
                }
            }
        }
    }

    /// Closes the queue and waits until everything queued was emitted.
    pub async fn finish(&self, task: PumpTask) {
        self.bridge.close();
        let _ = task.0.await;
    }
}

impl EventPush for EventPump {
    fn push_event(&self, event: Event) -> BoxFuture<'_, ()> {
        Box::pin(self.send(event))
    }
}

// ---------------------------------------------------------------------------------------------
// Event queue
// ---------------------------------------------------------------------------------------------

/// What goes through an [`EventQueue`]: an engine event still to translate, or a finished
/// event (TLS handshake, captured statement).
pub enum Item<T> {
    /// An engine event.
    Engine(T),
    /// A ready event.
    Ready(Box<Event>),
}

/// A bounded queue of engine events and finished events, in one order, drained by the
/// service's own translator task.
pub struct EventQueue<T: Send + 'static> {
    bridge: Arc<Bridge<Item<T>>>,
}

impl<T: Send + 'static> std::fmt::Debug for EventQueue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventQueue")
            .field("queue", &self.bridge.queue)
            .finish_non_exhaustive()
    }
}

/// The task draining an [`EventQueue`].
#[derive(Debug)]
pub struct QueueTask(JoinHandle<()>);

impl<T: Send + 'static> EventQueue<T> {
    /// A queue of `capacity` items and its receiving end; `queue` names it in
    /// `events_dropped` reports.
    pub fn new(
        ctx: &SessionCtx,
        capacity: usize,
        queue: &'static str,
    ) -> (Arc<Self>, mpsc::Receiver<Item<T>>) {
        let (bridge, rx) = Bridge::new(ctx.emitter.clone(), capacity, queue);
        (Arc::new(Self { bridge }), rx)
    }

    /// Queues an engine event without waiting; a full queue drops it. `false` when it was.
    pub fn push(&self, event: T) -> bool {
        self.bridge.offer(Item::Engine(event))
    }

    /// The session's emitter.
    pub fn emitter(&self) -> &Arc<Emitter> {
        self.bridge.emitter()
    }

    /// Starts the task that hands every item to `run`.
    pub fn spawn<F>(run: F) -> QueueTask
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        QueueTask(tokio::spawn(run))
    }

    /// Closes the queue and waits until every queued item was handled.
    pub async fn finish(&self, task: QueueTask) {
        self.bridge.close();
        let _ = task.0.await;
    }
}

impl<T: Send + 'static> EventPush for EventQueue<T> {
    fn push_event(&self, event: Event) -> BoxFuture<'_, ()> {
        Box::pin(self.bridge.send(Item::Ready(Box::new(event))))
    }
}

// ---------------------------------------------------------------------------------------------
// Stored objects
// ---------------------------------------------------------------------------------------------

/// An object the recording kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    /// SHA-256 (hex) of the stored bytes.
    pub sha256: String,
    /// Stored size.
    pub size: u64,
    /// The recorder cut it at its size limit.
    pub truncated: bool,
}

impl StoredObject {
    /// The rsh-core reference.
    pub fn object_ref(&self) -> ObjectRef {
        ObjectRef {
            sha256: Some(self.sha256.clone()),
            size: Some(self.size),
            truncated: Some(self.truncated),
            ..ObjectRef::default()
        }
    }
}

/// Stores `data` in the session's recording as `label` (at most 256 characters). `None` when
/// there is nothing to store or the recorder refuses (body limit) or fails; the session goes
/// on.
pub async fn store_bytes(
    ctx: &SessionCtx,
    role: BodyRole,
    label: &str,
    media_type: &str,
    data: &[u8],
) -> Option<StoredObject> {
    if data.is_empty() {
        return None;
    }
    let mut meta = BodyMeta::new(role);
    meta.label = Some(super::text::cap(label, 256));
    meta.media_type = Some(media_type.to_owned());
    match ctx.recorder.store_body(meta, data).await {
        Ok(entry) => Some(StoredObject {
            sha256: entry.sha256.to_hex(),
            size: entry.size,
            truncated: entry.truncated,
        }),
        Err(e) => {
            tracing::debug!(error = %e, label, "object not stored");
            None
        }
    }
}

/// A body streamed into the recording (uploads).
pub struct BodyCapture {
    writer: Option<BodyWriter>,
}

impl std::fmt::Debug for BodyCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyCapture")
            .field("storing", &self.writer.is_some())
            .finish()
    }
}

impl BodyCapture {
    /// Opens a body in the recording. When the recorder refuses (body limit), the bytes are
    /// still received (and hashed by the engine), only not stored.
    pub async fn open(ctx: &SessionCtx, label: &str) -> Self {
        let mut meta = BodyMeta::new(BodyRole::Upload);
        meta.label = Some(super::text::cap(label, 256));
        meta.media_type = Some("application/octet-stream".into());
        let writer = match ctx.recorder.body_writer(meta).await {
            Ok(w) => Some(w),
            Err(e) => {
                tracing::debug!(error = %e, "upload not stored");
                None
            }
        };
        Self { writer }
    }

    /// Appends bytes. A storage failure stops storing, never the transfer.
    pub async fn write(&mut self, chunk: &[u8]) {
        if let Some(w) = self.writer.as_mut()
            && let Err(e) = w.write(chunk).await
        {
            tracing::debug!(error = %e, "upload storage failed");
            self.writer = None;
        }
    }

    /// Commits the stored object.
    pub async fn finish(self) -> Option<StoredObject> {
        match self.writer {
            Some(w) => match w.finish().await {
                Ok(entry) => Some(StoredObject {
                    sha256: entry.sha256.to_hex(),
                    size: entry.size,
                    truncated: entry.truncated,
                }),
                Err(e) => {
                    tracing::debug!(error = %e, "upload not committed");
                    None
                }
            },
            None => None,
        }
    }
}
