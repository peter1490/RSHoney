//! Ports of the profile studio: the profile registry (bundles, signatures, gate status), the
//! fidelity lab (scorecards, diffs, replays), and their in-memory implementations. Corpora and
//! misses are plain records behind `Repository<CorpusSet>` and `Repository<Miss>`.

use std::collections::BTreeMap;

use parking_lot::{Mutex, RwLock};
use rsh_base::BoxFuture;
use rsh_core::{ProfileRef, Timestamp};

use super::model::{BundleRecord, DiffReport, LabJob, Scorecard};
use crate::error::ApiError;
use crate::ids::LabReplayId;

/// The profile registry: bundles as loaded and verified by `rsh-profile` (digest, signature,
/// gate status, packs).
pub trait ProfileRegistry: Send + Sync + 'static {
    /// The bundle of `profile`.
    fn get<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<BundleRecord>, ApiError>>;
    /// Up to `limit` bundles, in `name@version` order.
    fn list(&self, limit: usize) -> BoxFuture<'_, Result<Vec<BundleRecord>, ApiError>>;
}

/// In-memory [`ProfileRegistry`] (tests and development): starts empty; fill it with
/// [`MemoryProfileRegistry::insert`].
#[derive(Default)]
pub struct MemoryProfileRegistry {
    bundles: RwLock<BTreeMap<String, BundleRecord>>,
}

impl MemoryProfileRegistry {
    /// Adds or replaces a bundle.
    pub fn insert(&self, bundle: BundleRecord) {
        let mut b = self.bundles.write();
        if b.len() < 100_000 || b.contains_key(&bundle.profile.to_string()) {
            b.insert(bundle.profile.to_string(), bundle);
        }
    }
}

impl ProfileRegistry for MemoryProfileRegistry {
    fn get<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<BundleRecord>, ApiError>> {
        Box::pin(async move { Ok(self.bundles.read().get(&profile.to_string()).cloned()) })
    }
    fn list(&self, limit: usize) -> BoxFuture<'_, Result<Vec<BundleRecord>, ApiError>> {
        Box::pin(async move { Ok(self.bundles.read().values().take(limit).cloned().collect()) })
    }
}

/// The fidelity lab (`rsh-lab` as a service): latest scorecard and diff per version, and the
/// replay queue.
pub trait FidelityLab: Send + Sync + 'static {
    /// Latest scorecard of `profile`.
    fn scorecard<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<Scorecard>, ApiError>>;
    /// Latest diff of `profile` against its reference.
    fn diff<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<DiffReport>, ApiError>>;
    /// Queues a replay of a miss against the reference (the lab has no egress and reverts the
    /// reference afterwards). It is held back: the caller writes it on its miss, then calls
    /// [`Self::release_replay`], so that no miss waits for a job that is not queued.
    fn enqueue_replay(&self, job: LabJob) -> BoxFuture<'_, Result<LabJob, ApiError>>;
    /// Offers a queued replay to the lab. A lab that does not hold jobs back has nothing to do.
    fn release_replay(&self, _job: LabReplayId) -> BoxFuture<'_, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }
    /// Takes back a queued replay that could not be written on its miss.
    fn drop_replay(&self, _job: LabReplayId) -> BoxFuture<'_, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }
    /// Whether a queued job would be taken by anything. `false` refuses the request before
    /// anything is written.
    fn available(&self) -> BoxFuture<'_, Result<bool, ApiError>> {
        Box::pin(async { Ok(true) })
    }
    /// When a lab worker last called; `None`: never, or this lab cannot say.
    fn worker_last_seen(&self) -> BoxFuture<'_, Result<Option<Timestamp>, ApiError>> {
        Box::pin(async { Ok(None) })
    }
}

/// In-memory [`FidelityLab`]: measurements are inserted by tests or a development loader;
/// replays stay queued.
pub struct MemoryLab {
    scorecards: RwLock<BTreeMap<String, Scorecard>>,
    diffs: RwLock<BTreeMap<String, DiffReport>>,
    /// Queued replays, oldest first.
    pub replays: Mutex<Vec<LabJob>>,
    capacity: usize,
}

impl Default for MemoryLab {
    fn default() -> Self {
        Self {
            scorecards: RwLock::new(BTreeMap::new()),
            diffs: RwLock::new(BTreeMap::new()),
            replays: Mutex::new(Vec::new()),
            capacity: 10_000,
        }
    }
}

impl MemoryLab {
    /// Records a scorecard.
    pub fn insert_scorecard(&self, s: Scorecard) {
        self.scorecards.write().insert(s.profile.to_string(), s);
    }
    /// Records a diff.
    pub fn insert_diff(&self, d: DiffReport) {
        self.diffs.write().insert(d.profile.to_string(), d);
    }
}

impl FidelityLab for MemoryLab {
    fn scorecard<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<Scorecard>, ApiError>> {
        Box::pin(async move { Ok(self.scorecards.read().get(&profile.to_string()).cloned()) })
    }
    fn diff<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<DiffReport>, ApiError>> {
        Box::pin(async move { Ok(self.diffs.read().get(&profile.to_string()).cloned()) })
    }
    fn enqueue_replay(&self, job: LabJob) -> BoxFuture<'_, Result<LabJob, ApiError>> {
        Box::pin(async move {
            let mut q = self.replays.lock();
            if q.len() >= self.capacity {
                return Err(ApiError::unavailable().detail("the lab queue is full"));
            }
            q.push(job.clone());
            Ok(job)
        })
    }
    fn drop_replay(&self, job: LabReplayId) -> BoxFuture<'_, Result<(), ApiError>> {
        Box::pin(async move {
            self.replays.lock().retain(|j| j.id != job);
            Ok(())
        })
    }
}
