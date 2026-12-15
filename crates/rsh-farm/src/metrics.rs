//! Node counters, rendered in the Prometheus text format by [`crate::ops`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;

/// Per-decoy counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecoyCounters {
    /// Sessions started.
    pub sessions: u64,
    /// Requests or commands handled.
    pub requests: u64,
    /// Replica misses.
    pub misses: u64,
    /// Sessions handed to a twin.
    pub twin_sessions: u64,
    /// Sessions refused by a budget.
    pub refused: u64,
}

/// What a per-decoy counter update touches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecoyCounter {
    /// A session started.
    Session,
    /// A request was handled.
    Request,
    /// A miss happened.
    Miss,
    /// A twin took a session.
    Twin,
    /// A connection was refused.
    Refused,
}

macro_rules! counters {
    ($($name:ident: $help:literal),* $(,)?) => {
        /// Node-wide counters.
        #[derive(Debug, Default)]
        pub struct Metrics {
            $(#[doc = $help] pub $name: AtomicU64,)*
            decoys: Mutex<BTreeMap<String, DecoyCounters>>,
        }

        impl Metrics {
            fn write_counters(&self, out: &mut String) {
                $(
                    let _ = writeln!(out, "# HELP rsh_farm_{} {}", stringify!($name), $help);
                    let _ = writeln!(out, "# TYPE rsh_farm_{} counter", stringify!($name));
                    let _ = writeln!(out, "rsh_farm_{} {}", stringify!($name), self.$name.load(Ordering::Relaxed));
                )*
            }
        }
    };
}

counters! {
    sessions_started: "Sessions started.",
    sessions_ended: "Sessions ended (summary event emitted).",
    sessions_panicked: "Sessions whose service panicked.",
    sessions_aborted: "Sessions aborted at the drain deadline or by a kill switch.",
    sessions_timed_out: "Sessions that reached the maximum session duration.",
    refused_per_source: "Connections refused by the per-source budget.",
    refused_per_decoy: "Connections refused by the per-decoy cap.",
    refused_unrouted: "Connections to an endpoint with no decoy.",
    refused_killed: "Connections refused by a kill switch.",
    datagrams_handled: "Datagrams handled.",
    events_submitted: "Events submitted to the bus.",
    events_rejected: "Events the bus refused (queue and spool full).",
    events_invalid: "Events that failed schema validation (published anyway).",
    requests: "Requests handled by services.",
    misses: "Replica misses.",
    misses_degraded: "Misses answered with the degraded response.",
    misses_twin: "Misses relayed to a twin.",
    twin_refused: "Twin hand-overs refused (not qualified, gate closed, pool refused).",
    twin_failures: "Twin relays that failed.",
    recorder_failures: "Recorder storage failures.",
    tls_handshakes: "TLS handshakes completed.",
    tls_failures: "TLS handshakes failed.",
    reconcile_runs: "Reconciliations applied.",
    reconcile_failures: "Decoys whose new version failed to load (old version kept).",
    desired_state_refused: "Desired-state documents refused (signature, rollback, parse).",
    desired_state_unreachable: "Desired-state pulls that failed.",
}

impl Metrics {
    /// Increments a per-decoy counter.
    pub fn decoy(&self, decoy: &str, what: DecoyCounter) {
        let mut m = self.decoys.lock();
        if !m.contains_key(decoy) && m.len() >= 4096 {
            return;
        }
        let c = m.entry(decoy.to_owned()).or_default();
        let field = match what {
            DecoyCounter::Session => &mut c.sessions,
            DecoyCounter::Request => &mut c.requests,
            DecoyCounter::Miss => &mut c.misses,
            DecoyCounter::Twin => &mut c.twin_sessions,
            DecoyCounter::Refused => &mut c.refused,
        };
        *field = field.saturating_add(1);
    }

    /// Per-decoy counters.
    pub fn decoys(&self) -> BTreeMap<String, DecoyCounters> {
        self.decoys.lock().clone()
    }

    /// Increments a counter.
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    /// Reads a counter.
    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }

    /// Renders counters and the given gauges.
    pub fn render(&self, gauges: &[(String, String, f64)]) -> String {
        let mut out = String::new();
        self.write_counters(&mut out);
        for (name, help, v) in gauges {
            let _ = writeln!(out, "# HELP rsh_farm_{name} {help}");
            let _ = writeln!(out, "# TYPE rsh_farm_{name} gauge");
            let _ = writeln!(out, "rsh_farm_{name} {v}");
        }
        let decoys = self.decoys();
        for (metric, help) in [
            ("decoy_sessions", "Sessions started per decoy."),
            ("decoy_requests", "Requests per decoy."),
            ("decoy_misses", "Misses per decoy."),
            ("decoy_twin_sessions", "Twin sessions per decoy."),
            ("decoy_refused", "Refused connections per decoy."),
        ] {
            let _ = writeln!(out, "# HELP rsh_farm_{metric} {help}");
            let _ = writeln!(out, "# TYPE rsh_farm_{metric} counter");
            for (d, c) in &decoys {
                let v = match metric {
                    "decoy_sessions" => c.sessions,
                    "decoy_requests" => c.requests,
                    "decoy_misses" => c.misses,
                    "decoy_twin_sessions" => c.twin_sessions,
                    _ => c.refused,
                };
                let _ = writeln!(out, "rsh_farm_{metric}{{decoy=\"{d}\"}} {v}");
            }
        }
        out
    }
}
