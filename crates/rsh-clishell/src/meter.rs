//! The work and memory one input line may spend, and a session in all.
//!
//! The interpreters run to completion inside an asynchronous task, so nothing outside can
//! stop them: they account for themselves. Every loop, recursion, expansion, join, pattern
//! match and comparison charges **work** (about one unit per byte examined or small
//! operation), and everything a line builds charges **memory** (bytes produced, not bytes
//! still held). When either runs out the line ends the way the dialect says an exhausted
//! shell ends, one anomaly is reported and the session goes on; when a session has spent its
//! total it ends.
//!
//! The counts, not elapsed time, are what bounds a line: they are the same on every machine.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::limits::Limits;

/// Which budget ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exhausted {
    /// The line's work.
    Work,
    /// The line's memory.
    Memory,
    /// Work or memory of the whole session.
    Session,
}

impl Exhausted {
    /// The name used in the anomaly that reports it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Work => "work_budget",
            Self::Memory => "memory_budget",
            Self::Session => "session_budget",
        }
    }
}

/// What the last line cost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LineCost {
    /// Work units charged.
    pub work: u64,
    /// Bytes charged.
    pub memory: u64,
    /// Set when the line was cut short.
    pub exhausted: Option<Exhausted>,
}

/// The counters of one session.
#[derive(Debug)]
pub struct Meter {
    line_work: u64,
    line_memory: u64,
    session_work: u64,
    session_memory: u64,
    work: AtomicU64,
    memory: AtomicU64,
    total_work: AtomicU64,
    total_memory: AtomicU64,
    tripped: AtomicU8,
    /// `total_work` when the execution last let others run.
    turn: AtomicU64,
}

/// Work an execution does between two turns it gives the scheduler.
pub const TURN_WORK: u64 = 200_000;

/// Adds `n` to `counter`, saturating, and returns the new value.
fn add(counter: &AtomicU64, n: u64) -> u64 {
    let mut now = counter.load(Ordering::Relaxed);
    loop {
        let next = now.saturating_add(n);
        match counter.compare_exchange_weak(now, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(seen) => now = seen,
        }
    }
}

impl Meter {
    /// A meter with the bounds of `limits`.
    pub fn new(limits: &Limits) -> Self {
        Self {
            line_work: limits.max_line_work,
            line_memory: limits.max_line_memory,
            session_work: limits.max_session_work,
            session_memory: limits.max_session_memory,
            work: AtomicU64::new(0),
            memory: AtomicU64::new(0),
            total_work: AtomicU64::new(0),
            total_memory: AtomicU64::new(0),
            tripped: AtomicU8::new(0),
            turn: AtomicU64::new(0),
        }
    }

    /// Starts a new input line. A spent session stays spent.
    pub fn begin_line(&self) {
        self.work.store(0, Ordering::Relaxed);
        self.memory.store(0, Ordering::Relaxed);
        self.tripped.store(0, Ordering::Relaxed);
        if self.session_spent() {
            self.trip(Exhausted::Session);
        }
    }

    fn trip(&self, what: Exhausted) {
        let code = match what {
            Exhausted::Work => 1,
            Exhausted::Memory => 2,
            Exhausted::Session => 3,
        };
        // The first budget to run out names the line's end.
        let _ = self
            .tripped
            .compare_exchange(0, code, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// Whether enough work was done since the last turn that other tasks should run.
    fn turn_due(&self) -> bool {
        let done = self.total_work.load(Ordering::Relaxed);
        if done.saturating_sub(self.turn.load(Ordering::Relaxed)) < TURN_WORK {
            return false;
        }
        self.turn.store(done, Ordering::Relaxed);
        true
    }

    /// Lets the scheduler run other tasks, if a turn is due: the interpreters do their work
    /// inside one task and would otherwise hold its thread for a whole line. Called between
    /// commands and loop rounds.
    pub async fn give_turn(&self) {
        if self.turn_due() {
            tokio::task::yield_now().await;
        }
    }

    /// Whether the session has spent all it may.
    pub fn session_spent(&self) -> bool {
        self.total_work.load(Ordering::Relaxed) > self.session_work
            || self.total_memory.load(Ordering::Relaxed) > self.session_memory
    }

    /// Why the current line must stop, if it must.
    pub fn exhausted(&self) -> Option<Exhausted> {
        match self.tripped.load(Ordering::Relaxed) {
            1 => Some(Exhausted::Work),
            2 => Some(Exhausted::Memory),
            3 => Some(Exhausted::Session),
            _ => None,
        }
    }

    /// Charges `n` units of work; `false` when the line must stop.
    pub fn work(&self, n: u64) -> bool {
        let line = add(&self.work, n);
        let total = add(&self.total_work, n);
        if line > self.line_work {
            self.trip(Exhausted::Work);
        }
        if total > self.session_work {
            self.trip(Exhausted::Session);
        }
        self.tripped.load(Ordering::Relaxed) == 0
    }

    /// Charges `n` bytes about to be built; `false` when they must not be.
    pub fn build(&self, n: usize) -> bool {
        let n = n as u64;
        let line = add(&self.memory, n);
        let total = add(&self.total_memory, n);
        if line > self.line_memory {
            self.trip(Exhausted::Memory);
        }
        if total > self.session_memory {
            self.trip(Exhausted::Session);
        }
        self.tripped.load(Ordering::Relaxed) == 0
    }

    /// Charges what is done between lines (completing a name) to the session alone;
    /// `false` once the session is spent.
    pub fn between_lines(&self, work: u64, bytes: usize) -> bool {
        add(&self.total_work, work);
        add(&self.total_memory, bytes as u64);
        !self.session_spent()
    }

    /// Ends the line over something too long to be held, whatever is left of its budgets.
    pub fn overrun(&self) {
        self.trip(Exhausted::Memory);
    }

    /// Appends `bytes` to `out` if the line can still afford them.
    pub fn append(&self, out: &mut Vec<u8>, bytes: &[u8]) -> bool {
        if !self.build(bytes.len()) {
            return false;
        }
        out.extend_from_slice(bytes);
        true
    }

    /// Appends `count` copies of `byte` if the line can still afford them.
    pub fn pad(&self, out: &mut Vec<u8>, byte: u8, count: usize) -> bool {
        if !self.build(count) {
            return false;
        }
        out.resize(out.len().saturating_add(count), byte);
        true
    }

    /// How much more work the line may do.
    pub fn work_left(&self) -> u64 {
        if self.exhausted().is_some() {
            return 0;
        }
        self.line_work
            .saturating_sub(self.work.load(Ordering::Relaxed))
    }

    /// How many more bytes the line may build.
    pub fn memory_left(&self) -> usize {
        if self.exhausted().is_some() {
            return 0;
        }
        usize::try_from(
            self.line_memory
                .saturating_sub(self.memory.load(Ordering::Relaxed)),
        )
        .unwrap_or(usize::MAX)
    }

    /// What the line has cost so far.
    pub fn line_cost(&self) -> LineCost {
        LineCost {
            work: self.work.load(Ordering::Relaxed),
            memory: self.memory.load(Ordering::Relaxed),
            exhausted: self.exhausted(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meter() -> Meter {
        Meter::new(&Limits {
            max_line_work: 100,
            max_line_memory: 10,
            max_session_work: 250,
            max_session_memory: 1000,
            ..Limits::default()
        })
    }

    #[test]
    fn a_line_stops_at_its_budget_and_the_next_one_starts_afresh() {
        let m = meter();
        assert!(m.work(100));
        assert!(!m.work(1));
        assert_eq!(m.exhausted(), Some(Exhausted::Work));
        assert!(!m.build(1), "nothing more on a stopped line");
        m.begin_line();
        assert!(m.work(1));
        let mut out = Vec::new();
        assert!(m.append(&mut out, b"0123456789"));
        assert!(!m.append(&mut out, b"x"));
        assert_eq!(out.len(), 10);
        assert_eq!(m.exhausted(), Some(Exhausted::Memory));
        m.begin_line();
        assert_eq!(m.memory_left(), 10);
        assert!(!m.pad(&mut out, b' ', usize::MAX));
        assert_eq!(out.len(), 10);
    }

    #[test]
    fn a_spent_session_stays_spent() {
        let m = meter();
        for _ in 0..3 {
            m.begin_line();
            m.work(u64::MAX);
        }
        m.begin_line();
        assert_eq!(m.exhausted(), Some(Exhausted::Session));
    }
}
