//! Typed events the recorder emits through a [`RecorderObserver`].

use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::ConnInfo;
use serde::{Deserialize, Serialize};

use crate::config::FailurePolicy;
use crate::manifest::{ArtifactEntry, LimitKind, SessionEndReason};
use crate::sink::Sha256Digest;
use crate::stamp::WallTime;
use crate::transcript::StreamId;

/// What the recorder did after a storage failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureAction {
    /// Serving continues; the lost material is listed in the manifest.
    Continued,
    /// The session was signalled to stop and its streams now fail.
    FailedClosed,
}

impl From<FailurePolicy> for FailureAction {
    fn from(p: FailurePolicy) -> Self {
        match p {
            FailurePolicy::ContinueUnrecorded => Self::Continued,
            FailurePolicy::FailClosed => Self::FailedClosed,
        }
    }
}

/// An event about one session's recording.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RecorderEvent {
    /// A session started recording.
    CaptureStarted {
        session_id: String,
        decoy_id: String,
        at: WallTime,
        connection: ConnInfo,
    },
    /// An artifact was stored (and hashed) — at capture time for bodies, at finish for
    /// captures, key log and notes.
    ArtifactStored {
        session_id: String,
        decoy_id: String,
        at: WallTime,
        artifact: ArtifactEntry,
        deduplicated: bool,
    },
    /// A recording limit was reached.
    LimitHit {
        session_id: String,
        decoy_id: String,
        at: WallTime,
        limit: LimitKind,
        stream: Option<StreamId>,
        detail: String,
    },
    /// Something could not be stored.
    StorageFailure {
        session_id: String,
        decoy_id: String,
        at: WallTime,
        operation: String,
        error: String,
        action: FailureAction,
    },
    /// The session's manifest was sealed and stored.
    CaptureFinished {
        session_id: String,
        decoy_id: String,
        at: WallTime,
        manifest_sha256: Sha256Digest,
        sequence: u64,
        artifacts: u64,
        truncated: bool,
        end_reason: SessionEndReason,
    },
}

/// Receives recorder events. Called synchronously from I/O paths: implementations must be
/// fast and must not block (forward to a channel).
pub trait RecorderObserver: Send + Sync + 'static {
    fn on_event(&self, event: &RecorderEvent);
}

/// Discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl RecorderObserver for NullObserver {
    fn on_event(&self, _event: &RecorderEvent) {}
}

/// Keeps events in memory (tests, diagnostics). Holds at most `cap` events; older ones are
/// dropped first.
#[derive(Clone, Debug)]
pub struct MemoryObserver {
    events: Arc<Mutex<std::collections::VecDeque<RecorderEvent>>>,
    cap: usize,
}

impl MemoryObserver {
    /// Keeps the last `cap` events.
    pub fn new(cap: usize) -> Self {
        Self {
            events: Arc::default(),
            cap: cap.max(1),
        }
    }

    /// Copy of the events kept.
    pub fn events(&self) -> Vec<RecorderEvent> {
        self.events.lock().iter().cloned().collect()
    }
}

impl RecorderObserver for MemoryObserver {
    fn on_event(&self, event: &RecorderEvent) {
        let mut q = self.events.lock();
        if q.len() >= self.cap {
            q.pop_front();
        }
        q.push_back(event.clone());
    }
}
