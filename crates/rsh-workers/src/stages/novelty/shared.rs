//! What the lanes share with the periodic baseline job: the replaceable baseline they read
//! ([`BaselineSlot`]), the sink their rarity deltas go to ([`DeltaSink`]), and each lane's
//! deltas waiting to be merged ([`PendingLayers`]).
//!
//! Hand-over is exactly once (rsh-novelty's delta protocol, `rsh_novelty::Baseline`):
//!
//! 1. at a checkpoint barrier the lane splits its recent rarity state off as a numbered delta;
//!    the delta stays readable as a pending layer and is part of the lane snapshot;
//! 2. once that checkpoint is committed, the lane submits the delta to the sink;
//! 3. the job merges submitted deltas into the stored baseline (a delta number already merged
//!    for the same contributor is skipped), publishes the new baseline through the slot, and
//!    only then reports the number as stored;
//! 4. the lane drops the pending layers that the stored baseline covers.
//!
//! A crash before step 2 restores the snapshot before the split (nothing was submitted); a
//! crash after it restores the pending delta, which is submitted again and skipped as a
//! duplicate.

use std::sync::Arc;

use parking_lot::RwLock;
use rsh_novelty::MemoryState;
use rsh_novelty::state::StateSnapshot;

use super::baseline::SharedBaseline;

/// The baseline the lanes read, replaced by the baseline job after each merge. Cheap to
/// clone; clones share the slot.
#[derive(Clone, Default)]
pub struct BaselineSlot {
    inner: Arc<RwLock<Option<SharedBaseline>>>,
}

impl std::fmt::Debug for BaselineSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaselineSlot")
            .field("set", &self.inner.read().is_some())
            .finish()
    }
}

impl BaselineSlot {
    /// A slot holding `initial`.
    pub fn new(initial: Option<SharedBaseline>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// The baseline in force.
    pub fn get(&self) -> Option<SharedBaseline> {
        self.inner.read().clone()
    }

    /// Replaces the baseline (the lanes read the new one from their next request).
    pub fn set(&self, baseline: Option<SharedBaseline>) {
        *self.inner.write() = baseline;
    }
}

/// Where lanes hand over their rarity deltas: the periodic baseline job
/// ([`super::BaselineJob`]), inserted in `Services` as `Arc<dyn DeltaSink>`.
pub trait DeltaSink: Send + Sync {
    /// Queues the `seq`-th delta of `contributor` for the next merge. Returns `false` when
    /// the queue is full (the lane keeps the delta and submits it again later).
    fn submit(&self, contributor: &str, seq: u64, delta: StateSnapshot) -> bool;

    /// Highest delta number of `contributor` that the stored baseline covers and that the
    /// slot already shows (0: none).
    fn stored_through(&self, contributor: &str) -> u64;

    /// The baseline the lanes read.
    fn slot(&self) -> BaselineSlot;

    /// Offers a configured baseline (`baseline_file`, or one in `Services`) as the starting
    /// point when nothing is stored yet. Ignored once a baseline is stored.
    fn seed(&self, baseline: &SharedBaseline);
}

/// One delta split off a lane and not yet covered by the stored baseline.
pub struct PendingLayer {
    /// Delta number (per lane contributor, from 1).
    pub seq: u64,
    /// Checkpoint whose barrier split it off (0: restored from a committed snapshot).
    pub checkpoint: u64,
    /// The delta, readable.
    pub state: MemoryState,
}

/// A lane's pending deltas.
#[derive(Default)]
pub struct LanePending {
    /// Number of the last delta split off.
    pub next_seq: u64,
    /// Deltas not yet covered by the stored baseline, oldest first.
    pub layers: Vec<PendingLayer>,
    /// Barrier being taken (set by the stage just before splitting).
    pub barrier: u64,
}

/// A lane's pending deltas, shared between the lane's state and the stage.
pub type PendingLayers = Arc<RwLock<LanePending>>;

/// Whether a delta carries anything.
pub fn is_empty(delta: &StateSnapshot) -> bool {
    delta.templates.is_empty() && delta.sources.is_empty() && delta.routes.is_empty()
}
