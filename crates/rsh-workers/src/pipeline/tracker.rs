//! Messages between admission and settlement, and messages already committed.
//!
//! Every admitted message gets a ticket and an entry holding its settlement handle and its
//! in-flight permits. A redelivery of a message still in flight (the bus's acknowledgement wait
//! elapsed) is folded into the existing entry: the newer handle replaces the older one and the
//! message is not processed twice. A redelivery of a message already committed (its outputs
//! are durable but the acknowledgement was lost, or the process died between writing the
//! checkpoint and acknowledging) is recognised through the done set and settled again without
//! processing. The part of the done set whose settlement is not confirmed is saved in every
//! checkpoint.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;

use crate::source::{MessageId, Settle};

/// How a committed message is settled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoneAction {
    /// Acknowledge.
    Ack,
    /// Dead-letter with this detail.
    DeadLetter(String),
}

/// A committed message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoneEntry {
    /// Identity.
    pub id: MessageId,
    /// Settlement.
    pub action: DoneAction,
    /// Whether the bus confirmed the settlement.
    pub confirmed: bool,
}

/// The pipeline's own checkpointed state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PipelineState {
    /// Committed messages whose settlement is not confirmed.
    pub done: Vec<DoneEntry>,
    /// Hash seed of the lane routing: per-lane state belongs to the keys this seed routed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane_seed: Option<u64>,
}

/// Shared settlement handle: heartbeats and the final settlement take turns.
pub type SharedHandle = Arc<tokio::sync::Mutex<Option<Box<dyn Settle>>>>;

pub(crate) struct Entry {
    pub id: Option<MessageId>,
    pub handle: SharedHandle,
    pub last_beat: Instant,
    pub permits: Vec<OwnedSemaphorePermit>,
}

/// Outcome of registering an incoming message.
pub(crate) enum Registered {
    /// New: process it under this ticket.
    Fresh(u64),
    /// A redelivery of a message in flight; folded.
    Folded,
    /// A redelivery of a committed message: settle it again with this action.
    Done(DoneAction, Box<dyn Settle>),
}

pub(crate) struct AckTracker {
    entries: HashMap<u64, Entry>,
    by_id: HashMap<MessageId, u64>,
    done: HashMap<MessageId, DoneEntry>,
    done_order: VecDeque<MessageId>,
    done_capacity: usize,
    next_ticket: u64,
    lane_seed: Option<u64>,
}

impl AckTracker {
    pub fn new(done_capacity: usize, restored: PipelineState) -> Self {
        let mut t = Self {
            entries: HashMap::new(),
            by_id: HashMap::new(),
            done: HashMap::new(),
            done_order: VecDeque::new(),
            done_capacity: done_capacity.max(16),
            next_ticket: 1,
            lane_seed: restored.lane_seed,
        };
        for d in restored.done {
            t.insert_done(d);
        }
        t
    }

    /// A ticket for something that is not a message (ticks).
    pub fn ticket(&mut self) -> u64 {
        let t = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1);
        t
    }

    pub fn register(&mut self, id: Option<MessageId>, handle: Box<dyn Settle>) -> Registered {
        if let Some(id) = &id {
            if let Some(ticket) = self.by_id.get(id).copied()
                && let Some(e) = self.entries.get(&ticket)
            {
                // Replace the handle without waiting: if a heartbeat holds the lock, keep the
                // old handle; the newer delivery is then left to expire, which is harmless.
                if let Ok(mut g) = e.handle.try_lock() {
                    *g = Some(handle);
                }
                return Registered::Folded;
            }
            if let Some(d) = self.done.get(id) {
                return Registered::Done(d.action.clone(), handle);
            }
        }
        let ticket = self.ticket();
        if let Some(id) = &id {
            self.by_id.insert(id.clone(), ticket);
        }
        self.entries.insert(
            ticket,
            Entry {
                id,
                handle: Arc::new(tokio::sync::Mutex::new(Some(handle))),
                last_beat: Instant::now(),
                permits: Vec::new(),
            },
        );
        Registered::Fresh(ticket)
    }

    pub fn attach_permits(&mut self, ticket: u64, permits: Vec<OwnedSemaphorePermit>) {
        if let Some(e) = self.entries.get_mut(&ticket) {
            e.permits = permits;
        }
    }

    /// Removes an entry that will not be processed (deferred at admission).
    pub fn forget(&mut self, ticket: u64) -> Option<SharedHandle> {
        let e = self.entries.remove(&ticket)?;
        if let Some(id) = &e.id {
            self.by_id.remove(id);
        }
        Some(e.handle)
    }

    /// Takes the entry of a committed message, recording it in the done set. Its permits are
    /// released when the returned entry is dropped.
    pub fn commit(&mut self, ticket: u64, action: DoneAction) -> Option<(SharedHandle, Entry)> {
        let e = self.entries.remove(&ticket)?;
        if let Some(id) = &e.id {
            self.by_id.remove(id);
            self.insert_done(DoneEntry {
                id: id.clone(),
                action,
                confirmed: false,
            });
        }
        Some((e.handle.clone(), e))
    }

    pub fn confirm(&mut self, id: &MessageId) {
        if let Some(d) = self.done.get_mut(id) {
            d.confirmed = true;
        }
    }

    fn insert_done(&mut self, d: DoneEntry) {
        if self.done.insert(d.id.clone(), d.clone()).is_none() {
            self.done_order.push_back(d.id);
        }
        while self.done_order.len() > self.done_capacity {
            if let Some(old) = self.done_order.pop_front() {
                self.done.remove(&old);
            }
        }
    }

    /// The checkpointed part: committed, settlement not confirmed.
    pub fn state(&self) -> PipelineState {
        PipelineState {
            done: self
                .done_order
                .iter()
                .filter_map(|id| self.done.get(id))
                .filter(|d| !d.confirmed)
                .cloned()
                .collect(),
            lane_seed: self.lane_seed,
        }
    }

    /// Handles due for a heartbeat (last one older than `every`); marks them beaten.
    pub fn due_heartbeats(&mut self, every: std::time::Duration) -> Vec<SharedHandle> {
        let now = Instant::now();
        self.entries
            .values_mut()
            .filter(|e| now.duration_since(e.last_beat) >= every)
            .map(|e| {
                e.last_beat = now;
                e.handle.clone()
            })
            .collect()
    }

    pub fn in_flight(&self) -> usize {
        self.entries.len()
    }

    pub fn id_of(&self, ticket: u64) -> Option<&MessageId> {
        self.entries.get(&ticket).and_then(|e| e.id.as_ref())
    }
}
