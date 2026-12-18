//! In-memory sinks for tests: bounded, idempotent by key, and controllable (stall, fail).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::{DerivedPublisher, DerivedStore, EventStore, SinkError, SinkPolicy, StoredEvent};
use crate::records::Derived;

/// Test control shared by the memory sinks: stall writes, fail writes.
#[derive(Debug, Default)]
pub struct SinkControl {
    stalled: AtomicBool,
    fail_next: AtomicU32,
    resume: Notify,
}

impl SinkControl {
    /// Writes block until [`SinkControl::resume`].
    pub fn stall(&self) {
        self.stalled.store(true, Ordering::SeqCst);
    }

    /// Unblocks writes.
    pub fn resume(&self) {
        self.stalled.store(false, Ordering::SeqCst);
        self.resume.notify_waiters();
    }

    /// The next `n` writes fail.
    pub fn fail_next(&self, n: u32) {
        self.fail_next.store(n, Ordering::SeqCst);
    }

    async fn gate(&self) -> Result<(), SinkError> {
        loop {
            let notified = self.resume.notified();
            if !self.stalled.load(Ordering::SeqCst) {
                break;
            }
            notified.await;
        }
        let failed = self
            .fail_next
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if failed {
            return Err(SinkError("injected failure".into()));
        }
        Ok(())
    }
}

/// Keyed records, first write wins.
#[derive(Debug)]
struct Keyed<T> {
    map: BTreeMap<String, T>,
    order: Vec<String>,
    duplicates: u64,
    conflicts: u64,
}

impl<T> Default for Keyed<T> {
    fn default() -> Self {
        Self {
            map: BTreeMap::new(),
            order: Vec::new(),
            duplicates: 0,
            conflicts: 0,
        }
    }
}

impl<T: PartialEq + Clone> Keyed<T> {
    fn put(&mut self, key: &str, value: &T, capacity: usize) -> Result<(), SinkError> {
        match self.map.get(key) {
            Some(existing) => {
                self.duplicates += 1;
                if existing != value {
                    self.conflicts += 1;
                }
                Ok(())
            }
            None => {
                if self.map.len() >= capacity {
                    return Err(SinkError("memory sink full".into()));
                }
                self.map.insert(key.to_owned(), value.clone());
                self.order.push(key.to_owned());
                Ok(())
            }
        }
    }
}

macro_rules! memory_common {
    ($t:ty, $v:ty) => {
        impl $t {
            /// A sink holding at most `capacity` records (a full sink fails writes, which the
            /// pipeline retries: back-pressure).
            pub fn new(capacity: usize) -> Self {
                Self {
                    inner: Arc::new(Mutex::new(Keyed::default())),
                    capacity,
                    control: Arc::new(SinkControl::default()),
                    writes: Arc::new(AtomicU64::new(0)),
                    policy: SinkPolicy {
                        max_batch: 64,
                        max_delay_ms: 5,
                        retry_initial_ms: 2,
                        retry_max_ms: 50,
                    },
                }
            }

            /// Replaces the batching policy.
            pub fn with_policy(mut self, policy: SinkPolicy) -> Self {
                self.policy = policy;
                self
            }

            /// Test control.
            pub fn control(&self) -> &Arc<SinkControl> {
                &self.control
            }

            /// Distinct records.
            pub fn len(&self) -> usize {
                self.inner.lock().map.len()
            }

            /// Whether empty.
            pub fn is_empty(&self) -> bool {
                self.len() == 0
            }

            /// Records in first-write order.
            pub fn records(&self) -> Vec<(String, $v)> {
                let g = self.inner.lock();
                g.order
                    .iter()
                    .filter_map(|k| g.map.get(k).map(|v| (k.clone(), v.clone())))
                    .collect()
            }

            /// Records by key.
            pub fn by_key(&self) -> BTreeMap<String, $v> {
                self.inner.lock().map.clone()
            }

            /// Writes of an already-present key.
            pub fn duplicates(&self) -> u64 {
                self.inner.lock().duplicates
            }

            /// Writes of an already-present key with different content.
            pub fn conflicts(&self) -> u64 {
                self.inner.lock().conflicts
            }

            /// Successful write calls.
            pub fn writes(&self) -> u64 {
                self.writes.load(Ordering::SeqCst)
            }
        }
    };
}

/// In-memory [`EventStore`]. Clones share content.
#[derive(Clone, Debug)]
pub struct MemoryEventStore {
    inner: Arc<Mutex<Keyed<rsh_core::Event>>>,
    capacity: usize,
    control: Arc<SinkControl>,
    writes: Arc<AtomicU64>,
    policy: SinkPolicy,
}

memory_common!(MemoryEventStore, rsh_core::Event);

#[async_trait]
impl EventStore for MemoryEventStore {
    fn name(&self) -> &str {
        "memory-events"
    }
    fn policy(&self) -> SinkPolicy {
        self.policy
    }
    async fn write(&self, batch: &[StoredEvent]) -> Result<(), SinkError> {
        self.control.gate().await?;
        let mut g = self.inner.lock();
        for e in batch {
            g.put(&e.key, &e.event, self.capacity)?;
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// In-memory [`DerivedStore`]. Clones share content.
#[derive(Clone, Debug)]
pub struct MemoryDerivedStore {
    inner: Arc<Mutex<Keyed<crate::records::DerivedRecord>>>,
    capacity: usize,
    control: Arc<SinkControl>,
    writes: Arc<AtomicU64>,
    policy: SinkPolicy,
}

memory_common!(MemoryDerivedStore, crate::records::DerivedRecord);

#[async_trait]
impl DerivedStore for MemoryDerivedStore {
    fn name(&self) -> &str {
        "memory-derived"
    }
    fn policy(&self) -> SinkPolicy {
        self.policy
    }
    async fn write(&self, batch: &[Derived]) -> Result<(), SinkError> {
        self.control.gate().await?;
        let mut g = self.inner.lock();
        for d in batch {
            g.put(&d.key, &d.record, self.capacity)?;
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// In-memory [`DerivedPublisher`] (records what would be published). Clones share content.
#[derive(Clone, Debug)]
pub struct MemoryPublisher {
    inner: Arc<Mutex<Keyed<crate::records::DerivedRecord>>>,
    capacity: usize,
    control: Arc<SinkControl>,
    writes: Arc<AtomicU64>,
    policy: SinkPolicy,
}

memory_common!(MemoryPublisher, crate::records::DerivedRecord);

#[async_trait]
impl DerivedPublisher for MemoryPublisher {
    fn name(&self) -> &str {
        "memory-publisher"
    }
    fn policy(&self) -> SinkPolicy {
        self.policy
    }
    async fn publish(&self, batch: &[Derived]) -> Result<(), SinkError> {
        self.control.gate().await?;
        let mut g = self.inner.lock();
        for d in batch {
            g.put(&d.key, &d.record, self.capacity)?;
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
