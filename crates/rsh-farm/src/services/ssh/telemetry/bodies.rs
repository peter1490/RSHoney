//! The objects of one session, stored by a task of their own, so that a slow store holds up
//! the events that name them and nothing else.
//!
//! An object waits for the store in a queue of its own, bounded in count and bytes, and the
//! event that names it leaves once it is stored or given up: an event never names an object
//! that is not there. A store that keeps up is waited for, so that events leave in the order
//! of what they report; one that lets [`GRACE`] pass is not waited for again until it has
//! answered something.

use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rsh_core::event::{Event, ObjectRef};
use rsh_recorder::{BodyMeta, SessionHandle};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::events::Emitter;

/// Longest a note waits for the store: for room in its queue, and, before an event that
/// names no object, for the events of the objects queued.
const GRACE: Duration = Duration::from_millis(250);

/// Where one object is, once known: `None` when it was not stored.
pub(super) type Place = Arc<OnceLock<Option<ObjectRef>>>;

/// Builds an event once what was queued before it is stored or given up.
pub(super) type Later = Box<dyn FnOnce() -> Event + Send>;

/// The bounds of the queue.
#[derive(Clone, Copy, Debug)]
pub(super) struct Bounds {
    /// Most objects queued or being stored.
    pub(super) objects: usize,
    /// Most bytes of them; one object alone may be larger.
    pub(super) bytes: u64,
    /// Longest one object is waited for, and all of them when the session ends.
    pub(super) timeout: Duration,
}

enum Job {
    Store(BodyMeta, Vec<u8>, Place),
    Emit(Later),
}

#[derive(Clone, Copy, Debug, Default)]
struct Progress {
    /// Jobs queued or under way.
    jobs: usize,
    /// Objects among them, and their bytes.
    objects: usize,
    bytes: u64,
    /// Jobs done.
    done: u64,
}

pub(super) struct Bodies {
    jobs: mpsc::Sender<Job>,
    progress: Arc<watch::Sender<Progress>>,
    bounds: Bounds,
    emitter: Arc<Emitter>,
    /// One more than the jobs done when the last wait ran out; zero when none has.
    stalled: AtomicU64,
    /// Objects that were not stored.
    lost: Arc<AtomicU64>,
    give_up: CancellationToken,
}

fn len_of(data: &[u8]) -> u64 {
    u64::try_from(data.len()).unwrap_or(u64::MAX)
}

impl Bodies {
    /// Starts the task that stores the objects of the session recorded by `recorder`.
    pub(super) fn start(recorder: SessionHandle, emitter: Arc<Emitter>, bounds: Bounds) -> Self {
        let (jobs, queue) = mpsc::channel(bounds.objects.clamp(1, 1 << 20).saturating_mul(4));
        let progress = Arc::new(watch::Sender::new(Progress::default()));
        let lost = Arc::new(AtomicU64::new(0));
        let give_up = CancellationToken::new();
        let worker = Worker {
            recorder,
            emitter: emitter.clone(),
            progress: progress.clone(),
            lost: lost.clone(),
            give_up: give_up.clone(),
            timeout: bounds.timeout,
        };
        tokio::spawn(worker.run(queue));
        Self {
            jobs,
            progress,
            bounds,
            emitter,
            stalled: AtomicU64::new(0),
            lost,
            give_up,
        }
    }

    /// Waits until `ready` holds of the queue, at most [`GRACE`], and not at all while the
    /// store has answered nothing since a wait ran out. Whether it holds.
    async fn wait(&self, ready: impl Fn(&Progress) -> bool) -> bool {
        let mut progress = self.progress.subscribe();
        let now = *progress.borrow();
        if ready(&now) {
            return true;
        }
        if self.stalled.load(Ordering::Relaxed) == now.done.saturating_add(1) {
            return false;
        }
        let came = tokio::time::timeout(GRACE, progress.wait_for(&ready)).await;
        if came.is_ok() {
            return true;
        }
        let done = self.progress.borrow().done;
        self.stalled
            .store(done.saturating_add(1), Ordering::Relaxed);
        false
    }

    /// Before an event that names no object: lets those queued leave first.
    pub(super) async fn settle(&self) {
        self.wait(|p| p.jobs == 0).await;
    }

    fn queue(&self, job: Job, len: Option<u64>) -> Result<(), Job> {
        let count = |p: &mut Progress, up: bool| {
            let step = |v: usize| {
                if up {
                    v.saturating_add(1)
                } else {
                    v.saturating_sub(1)
                }
            };
            p.jobs = step(p.jobs);
            if let Some(len) = len {
                p.objects = step(p.objects);
                p.bytes = if up {
                    p.bytes.saturating_add(len)
                } else {
                    p.bytes.saturating_sub(len)
                };
            }
        };
        // Counted first: the task counts it down as soon as it has it.
        self.progress.send_modify(|p| count(p, true));
        self.jobs.try_send(job).map_err(|refused| {
            self.progress.send_modify(|p| count(p, false));
            refused.into_inner()
        })
    }

    /// Queues `data` to be stored. The place is filled when the store has it, or has not; it
    /// is filled with nothing at once when the queue has no room.
    pub(super) async fn keep(&self, meta: BodyMeta, data: Vec<u8>) -> Place {
        let place = Place::default();
        let len = len_of(&data);
        let Bounds { objects, bytes, .. } = self.bounds;
        let room = self
            .wait(|p| {
                p.objects < objects && (p.objects == 0 || p.bytes.saturating_add(len) <= bytes)
            })
            .await;
        if !room
            || self
                .queue(Job::Store(meta, data, place.clone()), Some(len))
                .is_err()
        {
            self.lost.fetch_add(1, Ordering::Relaxed);
            let _ = place.set(None);
        }
        place
    }

    /// Emits what `later` builds: once the object at `place` is stored or given up, at once
    /// (after those queued) when that is already known.
    pub(super) async fn emit(&self, place: Option<&Place>, later: Later) {
        let later = match place {
            Some(place) if place.get().is_none() => match self.queue(Job::Emit(later), None) {
                Ok(()) => return,
                // No room for one more event: it leaves now, and says the object is not there.
                Err(Job::Emit(later)) => later,
                Err(Job::Store(..)) => return,
            },
            _ => {
                self.settle().await;
                later
            }
        };
        self.emitter.emit(later()).await;
    }

    /// Waits, at most the timeout, for what is queued; then gives the rest up, so that its
    /// events leave all the same. How many objects were not stored.
    pub(super) async fn finish(&self) -> u64 {
        let mut progress = self.progress.subscribe();
        let done = |p: &Progress| p.jobs == 0;
        let in_time = tokio::time::timeout(self.bounds.timeout, progress.wait_for(done))
            .await
            .is_ok();
        if !in_time {
            self.give_up.cancel();
            // Every store returns at once now: this is the time the events take.
            let _ = tokio::time::timeout(self.bounds.timeout, progress.wait_for(done)).await;
        }
        self.lost.load(Ordering::Relaxed)
    }
}

struct Worker {
    recorder: SessionHandle,
    emitter: Arc<Emitter>,
    progress: Arc<watch::Sender<Progress>>,
    lost: Arc<AtomicU64>,
    give_up: CancellationToken,
    timeout: Duration,
}

impl Worker {
    async fn run(self, mut queue: mpsc::Receiver<Job>) {
        while let Some(job) = queue.recv().await {
            let stored = match job {
                Job::Store(meta, data, place) => {
                    let len = len_of(&data);
                    let _ = place.set(self.store(meta, &data).await);
                    Some(len)
                }
                Job::Emit(later) => {
                    self.emitter.emit(later()).await;
                    None
                }
            };
            self.progress.send_modify(|p| {
                p.jobs = p.jobs.saturating_sub(1);
                p.done = p.done.saturating_add(1);
                if let Some(len) = stored {
                    p.objects = p.objects.saturating_sub(1);
                    p.bytes = p.bytes.saturating_sub(len);
                }
            });
        }
    }

    async fn store(&self, meta: BodyMeta, data: &[u8]) -> Option<ObjectRef> {
        let stored = tokio::select! {
            biased;
            () = self.give_up.cancelled() => None,
            stored = tokio::time::timeout(self.timeout, self.recorder.store_body(meta, data)) => {
                match stored {
                    Ok(Ok(entry)) => Some(ObjectRef {
                        sha256: Some(entry.sha256.to_hex()),
                        size: Some(entry.size),
                        truncated: entry.truncated.then_some(true),
                        ..ObjectRef::default()
                    }),
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "body not stored");
                        None
                    }
                    Err(_) => {
                        tracing::debug!("body not stored: the store did not answer in time");
                        None
                    }
                }
            }
        };
        if stored.is_none() {
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
        stored
    }
}
