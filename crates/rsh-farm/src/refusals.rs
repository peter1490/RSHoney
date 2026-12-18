//! Reporting of sessions and datagrams refused by a budget.
//!
//! Every refusal is counted in the metrics (`refused_*`). Events (`rshoney.anomaly`, code
//! `budget_refused`) are rate-limited so that a flood never turns into one event per refused
//! packet: per source, the first refusal of a window is reported at once and the rest of the
//! window by one summary when it ends; all sources together, a token bucket bounds the event
//! rate; and the number of tracked sources is capped (beyond it refusals are only counted).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Transport;

use crate::config::RefusalEventLimits;
use crate::datagram::Bucket;
use crate::decoy::BuiltDecoy;

/// The budget that refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusedBy {
    /// Sessions of one source (`limits.max_sessions_per_source`).
    StreamPerSource,
    /// Sessions of one decoy (`limits.max_sessions_per_decoy` or the decoy's cap).
    StreamPerDecoy,
    /// Sessions of one surface (`limits.max_sessions_per_surface`).
    StreamPerSurface,
    /// Datagrams in flight on the node (`limits.max_datagrams_in_flight`).
    DatagramNode,
    /// Datagrams in flight on one surface.
    DatagramSurface,
    /// Datagrams in flight from one source.
    DatagramSource,
}

impl RefusedBy {
    /// The stable label carried by the event.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StreamPerSource => "sessions_per_source",
            Self::StreamPerDecoy => "sessions_per_decoy",
            Self::StreamPerSurface => "sessions_per_surface",
            Self::DatagramNode => "datagrams_in_flight",
            Self::DatagramSurface => "datagrams_per_surface",
            Self::DatagramSource => "datagrams_per_source",
        }
    }
}

/// One refusal to report.
#[derive(Clone)]
pub struct RefusalNotice {
    /// The decoy that refused.
    pub decoy: Arc<BuiltDecoy>,
    /// Its route the connection or datagram arrived on.
    pub route: usize,
    /// The refused peer.
    pub peer: SocketAddr,
    /// Stream or datagram.
    pub transport: Transport,
    /// The budget (for a summary, of the window's last refusal).
    pub by: RefusedBy,
    /// Refusals this notice stands for: 1 for the first of a window, the window's total for a
    /// summary.
    pub refused: u64,
    /// Whether this is the summary of a window.
    pub summary: bool,
    /// Window length in milliseconds.
    pub window_ms: u64,
}

impl std::fmt::Debug for RefusalNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefusalNotice")
            .field("decoy", &self.decoy.id)
            .field("peer", &self.peer)
            .field("by", &self.by)
            .field("refused", &self.refused)
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

struct Window {
    start: Duration,
    count: u64,
    last: RefusalNotice,
}

struct State {
    sources: HashMap<IpAddr, Window>,
    bucket: Bucket,
}

/// Rate-limits refusal events (see the module documentation).
pub struct RefusalReporter {
    limits: RefusalEventLimits,
    state: Mutex<State>,
}

impl std::fmt::Debug for RefusalReporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefusalReporter")
            .field("tracked", &self.tracked())
            .finish_non_exhaustive()
    }
}

impl RefusalReporter {
    /// A reporter with `limits`, its bucket full at `now`.
    pub fn new(limits: RefusalEventLimits, now: Duration) -> Self {
        let bucket = Bucket::new(limits.burst, limits.per_sec, now);
        Self {
            limits,
            state: Mutex::new(State {
                sources: HashMap::new(),
                bucket,
            }),
        }
    }

    /// Sources with an open window.
    pub fn tracked(&self) -> usize {
        self.state.lock().sources.len()
    }

    fn window(&self) -> Duration {
        Duration::from_millis(self.limits.window_ms.max(1))
    }

    /// Notes one refusal; returns the events to emit now (at most two: the summary of the
    /// source's previous window and the first refusal of a new one).
    pub fn refused(
        &self,
        now: Duration,
        decoy: &Arc<BuiltDecoy>,
        route: usize,
        peer: SocketAddr,
        transport: Transport,
        by: RefusedBy,
    ) -> Vec<RefusalNotice> {
        let window = self.window();
        let mut st = self.state.lock();
        let mut out = Vec::new();
        let source = peer.ip();
        let notice = RefusalNotice {
            decoy: decoy.clone(),
            route,
            peer,
            transport,
            by,
            refused: 1,
            summary: false,
            window_ms: self.limits.window_ms,
        };
        if let Some(w) = st.sources.get_mut(&source) {
            if now.saturating_sub(w.start) < window {
                w.count = w.count.saturating_add(1);
                w.last = notice;
                return out;
            }
            // The window is over: its summary, then a new window.
            if let Some(old) = st.sources.remove(&source)
                && let Some(s) = summary_of(old)
                && st.bucket.take(now)
            {
                out.push(s);
            }
        }
        if st.sources.len() >= self.limits.max_sources {
            let expired = take_expired(&mut st.sources, now, window, false);
            for s in expired.into_iter().filter_map(summary_of) {
                if st.bucket.take(now) {
                    out.push(s);
                }
            }
            if st.sources.len() >= self.limits.max_sources {
                return out;
            }
        }
        st.sources.insert(
            source,
            Window {
                start: now,
                count: 1,
                last: notice.clone(),
            },
        );
        if st.bucket.take(now) {
            out.push(notice);
        }
        out
    }

    /// Closes the windows that are over (all of them when `all`) and returns their summaries
    /// (windows with more than one refusal), within the event budget.
    pub fn due(&self, now: Duration, all: bool) -> Vec<RefusalNotice> {
        let window = self.window();
        let mut st = self.state.lock();
        let expired = take_expired(&mut st.sources, now, window, all);
        let mut out = Vec::new();
        for s in expired.into_iter().filter_map(summary_of) {
            if st.bucket.take(now) {
                out.push(s);
            }
        }
        out
    }
}

fn take_expired(
    sources: &mut HashMap<IpAddr, Window>,
    now: Duration,
    window: Duration,
    all: bool,
) -> Vec<Window> {
    let keys: Vec<IpAddr> = sources
        .iter()
        .filter(|(_, w)| all || now.saturating_sub(w.start) >= window)
        .map(|(k, _)| *k)
        .collect();
    keys.into_iter()
        .filter_map(|k| sources.remove(&k))
        .collect()
}

fn summary_of(w: Window) -> Option<RefusalNotice> {
    (w.count > 1).then(|| RefusalNotice {
        refused: w.count,
        summary: true,
        ..w.last
    })
}
