//! The objects of one session, stored by a task of their own, so that a slow store holds up
//! the events that name them and nothing else.
//!
//! An object waits for the store in a queue of its own, bounded in count and bytes, and the
//! event that names it leaves once it is stored or given up: an event never names an object
//! that is not there, nor says that one is not which then is. A store that keeps up is waited
//! for, so that events leave in the order of what they report; one that lets [`GRACE`] pass
//! is not waited for again until it has answered something. Once the session is cancelled,
//! the objects have [`CANCELLED_GRACE`] left, so that its events still leave.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rsh_core::event::{Event, ObjectRef};
use rsh_recorder::{BodyMeta, SessionHandle};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::events::Emitter;

/// Longest a note waits for the store: for room in its queue, and, before an event that
/// names no object, for the events of the objects queued.
const GRACE: Duration = Duration::from_millis(250);

/// What the objects of a cancelled session still get: a session that is told to stop is
/// stopped soon after, whether or not its events have left.
const CANCELLED_GRACE: Duration = Duration::from_secs(1);

/// Where one object is, once known, and the room in the queue kept for the event that names
/// it.
#[derive(Default)]
pub(super) struct Slot {
    /// `None` inside: it was not stored.
    at: OnceLock<Option<ObjectRef>>,
    room: Mutex<Option<mpsc::OwnedPermit<Job>>>,
}

impl Slot {
    /// `None`: not known yet; `Some(None)`: not stored.
    pub(super) fn get(&self) -> Option<&Option<ObjectRef>> {
        self.at.get()
    }

    fn room(&self) -> MutexGuard<'_, Option<mpsc::OwnedPermit<Job>>> {
        self.room.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Says where the object is; the room nothing waits in is given back.
    pub(super) fn set(&self, at: Option<ObjectRef>) {
        let _ = self.at.set(at);
        self.room().take();
    }
}

pub(super) type Place = Arc<Slot>;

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
    /// Starts the task that stores the objects of the session recorded by `recorder`, which
    /// `cancel` stops.
    pub(super) fn start(
        recorder: SessionHandle,
        emitter: Arc<Emitter>,
        bounds: Bounds,
        cancel: CancellationToken,
    ) -> Self {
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
            session: cancel,
            end: OnceLock::new(),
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

    /// Counts a job as queued: before it is sent, as the task counts it down as soon as it
    /// has it.
    fn count(&self, len: Option<u64>) {
        self.progress.send_modify(|p| {
            p.jobs = p.jobs.saturating_add(1);
            if let Some(len) = len {
                p.objects = p.objects.saturating_add(1);
                p.bytes = p.bytes.saturating_add(len);
            }
        });
    }

    /// Queues `data` to be stored, with room for the event that will name it. The place is
    /// filled when the store has it, or has not; it is filled with nothing at once when the
    /// queue has no room for both.
    pub(super) async fn keep(&self, meta: BodyMeta, data: Vec<u8>) -> Place {
        let place = Place::default();
        let len = len_of(&data);
        let Bounds { objects, bytes, .. } = self.bounds;
        let room = self
            .wait(|p| {
                p.objects < objects && (p.objects == 0 || p.bytes.saturating_add(len) <= bytes)
            })
            .await;
        let reserve = || self.jobs.clone().try_reserve_owned().ok();
        match room.then(|| Some((reserve()?, reserve()?))).flatten() {
            Some((store, named)) => {
                *place.room() = Some(named);
                self.count(Some(len));
                store.send(Job::Store(meta, data, place.clone()));
            }
            None => {
                self.lost.fetch_add(1, Ordering::Relaxed);
                place.set(None);
            }
        }
        place
    }

    /// Emits what `later` builds: once the object at `place` is stored or given up, at once
    /// (after those queued) when that is already known.
    pub(super) async fn emit(&self, place: Option<&Place>, later: Later) {
        if let Some(place) = place
            && place.get().is_none()
        {
            // The first event of an object has its room; another one of it waits for some.
            let kept = place.room().take();
            if let Some(room) = kept {
                self.count(None);
                room.send(Job::Emit(later));
                return;
            }
            // An error: the task is gone.
            if let Ok(room) = self.jobs.reserve().await {
                self.count(None);
                room.send(Job::Emit(later));
                return;
            }
        } else {
            self.settle().await;
        }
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
    /// Cancelled when the session is.
    session: CancellationToken,
    /// When the objects of a cancelled session are given up.
    end: OnceLock<Instant>,
    timeout: Duration,
}

impl Worker {
    /// When the objects are given up, counted from the first look at a cancelled session.
    fn end(&self) -> Instant {
        *self.end.get_or_init(|| {
            let now = Instant::now();
            now.checked_add(CANCELLED_GRACE).unwrap_or(now)
        })
    }

    /// Resolves once the session has been cancelled for [`CANCELLED_GRACE`].
    async fn cancelled_long_ago(&self) {
        self.session.cancelled().await;
        tokio::time::sleep_until(self.end()).await;
    }

    async fn run(self, mut queue: mpsc::Receiver<Job>) {
        let mut cancelled = false;
        loop {
            let job = tokio::select! {
                biased;
                () = self.session.cancelled(), if !cancelled => {
                    // The time runs from now, also with nothing under way.
                    self.end();
                    cancelled = true;
                    continue;
                }
                job = queue.recv() => job,
            };
            let Some(job) = job else {
                break;
            };
            let stored = match job {
                Job::Store(meta, data, place) => {
                    let len = len_of(&data);
                    place.set(self.store(meta, &data).await);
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
            () = self.cancelled_long_ago() => None,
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

#[cfg(test)]
mod tests {
    use rsh_base::{ConnInfo, SystemEnv};
    use rsh_core::event::{AnomalyDetail, Payload};
    use rsh_core::ports::memory::MemoryEventSink;
    use rsh_recorder::{
        BodyRole, ManifestSigner, MemorySink, NullObserver, ObjectSink, ObjectUpload, Recorder,
        RecorderConfig, StorageError,
    };

    use super::*;

    /// A store that takes objects once it is let.
    struct Held {
        store: MemorySink,
        open: watch::Sender<bool>,
    }

    impl ObjectSink for Held {
        fn begin<'a>(
            &'a self,
            media_type: &'a str,
        ) -> rsh_base::BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
            Box::pin(async move {
                let _ = self.open.subscribe().wait_for(|open| *open).await;
                self.store.begin(media_type).await
            })
        }
    }

    /// An event of the object at `place`, which says whether it was there when it left.
    fn says(emitter: &Emitter, place: &Place) -> Later {
        let mut event = emitter.event(Payload::Anomaly(AnomalyDetail::default()));
        let at = place.clone();
        Box::new(move || {
            if let Some(a) = event.rshoney.anomaly.as_mut() {
                let stored = at.get().is_some_and(Option::is_some);
                a.code = Some(if stored { "stored" } else { "absent" }.into());
            }
            event
        })
    }

    /// The event of an object has its room from the moment the object is queued, and no event
    /// leaves before its object is known, however full the queue is.
    #[tokio::test]
    async fn an_event_never_says_that_a_queued_object_is_not_there() {
        let env = Arc::new(SystemEnv::new());
        let store = Arc::new(Held {
            store: MemorySink::new(),
            open: watch::Sender::new(false),
        });
        let recorder = Recorder::new(
            RecorderConfig::default(),
            store.clone(),
            Arc::new(NullObserver),
            env.clone(),
            ManifestSigner::generate(env.as_ref(), "test"),
        );
        let session = recorder.start_session(ConnInfo::for_test());
        let events = Arc::new(MemoryEventSink::new(64));
        let emitter = Arc::new(crate::events::tests::emitter_to(events.clone()));
        let bounds = Bounds {
            objects: 2,
            bytes: 1024,
            timeout: Duration::from_secs(30),
        };
        let cancel = CancellationToken::new();
        let bodies = Bodies::start(session.handle(), emitter.clone(), bounds, cancel);
        let keep = |byte: u8| bodies.keep(BodyMeta::new(BodyRole::Other), vec![byte]);
        let (first, second) = (keep(1).await, keep(2).await);
        // One object named again and again, as long as there is room.
        let brief = Duration::from_millis(100);
        for _ in 0..32 {
            let named = bodies.emit(Some(&first), says(&emitter, &first));
            if tokio::time::timeout(brief, named).await.is_err() {
                break;
            }
        }
        let other = bodies.emit(Some(&second), says(&emitter, &second));
        assert!(tokio::time::timeout(brief, other).await.is_ok());
        store.open.send_replace(true);
        assert_eq!(bodies.finish().await, 0);
        let codes: Vec<String> = (events.events().into_iter())
            .filter_map(|e| e.rshoney.anomaly.and_then(|a| a.code))
            .collect();
        assert!(codes.len() > 2, "{codes:?}");
        assert!(codes.iter().all(|c| c == "stored"), "{codes:?}");
    }
}
