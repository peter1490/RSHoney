//! Event sequence numbers (`event.sequence`), strictly increasing per producer and never
//! reused across restarts.
//!
//! The node numbers every event it publishes, in publication order, under one lock with the
//! hand-over to the bus publisher, so the bus sees them in increasing order. Numbers are
//! taken from blocks reserved on disk before use:
//!
//! * `<node.state_dir>/event-sequence` holds `{"version":1,"next":N}`: no number below `N`
//!   has been or will be used again. Before using a number at or beyond the reserved limit,
//!   the node writes `limit + BLOCK` (atomic replace, fsync). A crash loses at most the rest
//!   of a block (the consumer sees a gap, never a reuse). A graceful shutdown writes the
//!   exact next number, so a clean restart continues without a gap.
//! * Without a state directory, or when the file is missing or unreadable, the node starts
//!   at the wall-clock time in microseconds since the Unix epoch (never below a persisted
//!   value it could read): a later start never reuses a number unless the clock went back
//!   by more than the time between the two starts, or a run published more than a million
//!   events per second on average.
//!
//! When a reservation cannot be written, events are published without a sequence number
//! (counted and logged) rather than with one that could be reused.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::metrics::Metrics;

/// File name of the persisted high-water mark, in `node.state_dir`.
pub const SEQUENCE_FILE: &str = "event-sequence";
/// Numbers reserved on disk at a time.
pub const BLOCK: u64 = 4_096;

#[derive(Debug, Serialize, Deserialize)]
struct OnDisk {
    version: u32,
    next: u64,
}

#[derive(Debug)]
struct State {
    next: u64,
    reserved: u64,
}

/// Hands out event sequence numbers.
#[derive(Debug)]
pub struct EventSequencer {
    state: Mutex<State>,
    file: Option<PathBuf>,
    metrics: Arc<Metrics>,
}

fn epoch_micros(env: &dyn Env) -> u64 {
    u64::try_from(rsh_core::Timestamp::now(env).unix_nanos() / 1_000)
        .unwrap_or(1)
        .max(1)
}

fn read(file: &Path) -> Option<u64> {
    let bytes = std::fs::read(file).ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    let d: OnDisk = serde_json::from_slice(&bytes).ok()?;
    (d.version == 1 && d.next > 0).then_some(d.next)
}

fn write(file: &Path, next: u64) -> std::io::Result<()> {
    let tmp = file.with_extension("tmp");
    let body = serde_json::to_vec(&OnDisk { version: 1, next }).map_err(std::io::Error::other)?;
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, file)?;
    if let Some(dir) = file.parent()
        && let Ok(d) = std::fs::File::open(dir)
    {
        let _ = d.sync_all();
    }
    Ok(())
}

impl EventSequencer {
    /// Opens the sequence: from `<state_dir>/event-sequence` when it holds a valid value,
    /// otherwise from the wall clock.
    pub fn open(state_dir: Option<&Path>, env: &dyn Env, metrics: Arc<Metrics>) -> Self {
        let file = state_dir.map(|d| d.join(SEQUENCE_FILE));
        let persisted = file.as_deref().and_then(read);
        let next = match (persisted, &file) {
            (Some(n), _) => n,
            (None, Some(f)) => {
                if f.exists() {
                    tracing::warn!(file = %f.display(), "event sequence file unreadable; continuing from the wall clock");
                }
                epoch_micros(env)
            }
            (None, None) => epoch_micros(env),
        };
        let reserved = if file.is_some() { next } else { u64::MAX };
        Self {
            state: Mutex::new(State { next, reserved }),
            file,
            metrics,
        }
    }

    /// The number the next event gets (introspection).
    pub fn peek(&self) -> u64 {
        self.state.lock().next
    }

    /// Takes the next number, reserving a block on disk first when needed. `None` when the
    /// reservation could not be written. Call with the publication lock held.
    pub fn next(&self) -> Option<u64> {
        let mut st = self.state.lock();
        if st.next >= st.reserved {
            let file = self.file.as_deref()?;
            let limit = st.next.saturating_add(BLOCK);
            if let Err(e) = write(file, limit) {
                tracing::warn!(error = %e, "event sequence block not reserved; publishing without sequence numbers");
                return None;
            }
            Metrics::inc(&self.metrics.event_sequence_reservations);
            st.reserved = limit;
        }
        let n = st.next;
        st.next = st.next.saturating_add(1);
        Some(n)
    }

    /// Writes the exact next number (graceful shutdown), so that a clean restart continues
    /// without a gap. Later numbers reserve a new block.
    pub fn close(&self) {
        let mut st = self.state.lock();
        let Some(file) = self.file.as_deref() else {
            return;
        };
        match write(file, st.next) {
            Ok(()) => st.reserved = st.next,
            Err(e) => tracing::warn!(error = %e, "event sequence high-water mark not written"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_increase_and_survive_restarts() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        // A clock that moves only when told: the wall-clock starts below are exact, however
        // fast the disk is (with the system clock, the whole test can run within the
        // 2 × BLOCK microseconds its simulated crash skips, and the last check then fails).
        let env = rsh_base::TestEnv::default();
        let m = Arc::new(Metrics::default());
        let s = EventSequencer::open(Some(dir.path()), &env, m.clone());
        // No file yet: the wall clock.
        assert_eq!(s.peek(), epoch_micros(&env));
        let first = s.next().unwrap_or(0);
        let second = s.next().unwrap_or(0);
        assert!(second == first + 1, "{first} {second}");
        // Crash: the next start begins at the reserved limit (gap, no reuse).
        let crashed = EventSequencer::open(Some(dir.path()), &env, m.clone());
        assert_eq!(crashed.peek(), first + BLOCK);
        // Graceful stop: the next start continues exactly.
        let s = EventSequencer::open(Some(dir.path()), &env, m.clone());
        let a = s.next().unwrap_or(0);
        s.close();
        let s2 = EventSequencer::open(Some(dir.path()), &env, m.clone());
        assert_eq!(s2.next(), Some(a + 1));
        // Unreadable file, one second later: the wall clock, far above every number used or
        // reserved so far.
        env.advance(std::time::Duration::from_secs(1));
        std::fs::write(dir.path().join(SEQUENCE_FILE), b"garbage")
            .unwrap_or_else(|e| panic!("{e}"));
        let s3 = EventSequencer::open(Some(dir.path()), &env, m);
        assert_eq!(s3.peek(), epoch_micros(&env));
        assert!(s3.peek() > a + 1 + BLOCK);
    }
}
