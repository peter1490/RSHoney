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
    events_redacted: "Events in which a persona account's password was redacted before publication.",
    events_redaction_failed: "Events withheld because a password could not be redacted from them.",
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
    desired_state_refused: "Desired-state documents refused (signature, rollback, parse), and node tokens refused.",
    desired_state_unreachable: "Desired-state pulls that delivered nothing (no answer, timeout, HTTP error, broken body).",
    kill_list_refused: "Kill-list polls that ended in a refusal (signature, parse, an older or future list, node token).",
    kill_list_unreachable: "Kill-list polls that delivered nothing (no answer, timeout, HTTP error, broken body).",
    refused_per_surface: "Connections refused by the per-surface cap.",
    refused_datagram_budget: "Datagrams dropped by the node-wide datagram budget.",
    refused_datagram_surface: "Datagrams dropped by the per-surface datagram budget.",
    refused_datagram_source: "Datagrams dropped by the per-source datagram budget.",
    datagram_sessions_full: "Datagrams handled as a session with events of their own.",
    datagram_sessions_aggregated: "Datagrams folded into a per-source aggregate session.",
    datagram_sessions_overflow: "Datagrams folded into a per-surface overflow session.",
    datagram_replies_sent: "Datagram replies sent.",
    datagram_amplification_refused: "Datagrams not sent because they would exceed the amplification ratio.",
    unsolicited_sent: "Unsolicited datagrams (service timers) sent.",
    unsolicited_refused: "Unsolicited datagrams refused: no recent datagram from that peer to that instance.",
    unsolicited_over_tick_cap: "Unsolicited datagrams over the per-tick cap (dropped).",
    ticks: "Service timer ticks run.",
    tick_timeouts: "Service timer ticks abandoned at the tick timeout.",
    tick_panics: "Service timer ticks or shutdown hooks that panicked.",
    service_events_dropped: "Events a service's own queue dropped before they reached the node.",
    twin_events: "Events written about what twins did on the network.",
    twin_events_summarised: "Events of twins' traffic counted in a summary instead of written.",
    twin_events_lost: "Events of twins' traffic lost because their queue was full.",
    twin_objects_stored: "Objects of twins' traffic kept in a recording.",
    twin_objects_lost: "Objects of twins' traffic not kept: full queue, full recording or failed store.",
    budget_refusal_events: "Budget-refusal anomaly events emitted (rate-limited).",
    event_sequence_reservations: "Blocks of event sequence numbers reserved on disk.",
    objects_spooled: "Objects staged in the local object spool.",
    objects_uploaded: "Objects uploaded to the object store.",
    objects_upload_failures: "Object uploads that failed (retried).",
    objects_spool_refused: "Objects refused because the object spool was full.",
    objects_spool_evicted: "Spooled objects evicted to make room (policy drop_oldest).",
    data_listeners_opened: "Data listeners opened for sessions (FTP passive mode).",
    data_listeners_refused: "Data listener requests refused (session or node bound, no free port).",
    data_listener_timeouts: "Data listeners closed at their time limit without a connection.",
    data_connections_accepted: "Data connections accepted and handed to their session.",
    data_connections_foreign_refused: "Connections to a data listener from another address than the control peer, refused.",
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
