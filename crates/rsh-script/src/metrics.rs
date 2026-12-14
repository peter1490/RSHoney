//! Per-handler counters.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::ScriptError;

/// Counters of one handler, as returned by [`ScriptHost::metrics`](crate::ScriptHost::metrics).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandlerMetrics {
    pub module: String,
    pub handler: String,
    /// Calls that reached the sandbox.
    pub invocations: u64,
    /// Calls that returned a reply.
    pub replies: u64,
    /// Calls that returned "no opinion".
    pub misses: u64,
    /// Calls that failed, all causes.
    pub failures: u64,
    /// Failures by [`ScriptError::kind`].
    pub failures_by_kind: BTreeMap<String, u64>,
    /// Total time spent in calls, microseconds (as measured by the host's `Env`).
    pub total_micros: u64,
    /// Longest call, microseconds.
    pub max_micros: u64,
    /// Total fuel consumed.
    pub fuel_consumed: u64,
}

/// What one call contributes to the counters.
pub(crate) enum CallOutcome<'a> {
    Reply,
    Miss,
    Failure(&'a ScriptError),
}

#[derive(Default)]
pub(crate) struct Metrics {
    by_handler: Mutex<HashMap<(String, String), HandlerMetrics>>,
}

impl Metrics {
    pub(crate) fn record(
        &self,
        module: &str,
        handler: &str,
        outcome: CallOutcome<'_>,
        elapsed: Duration,
        fuel: u64,
    ) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let mut map = self.by_handler.lock();
        let m = map
            .entry((module.to_owned(), handler.to_owned()))
            .or_insert_with(|| HandlerMetrics {
                module: module.to_owned(),
                handler: handler.to_owned(),
                ..HandlerMetrics::default()
            });
        m.invocations = m.invocations.saturating_add(1);
        match outcome {
            CallOutcome::Reply => m.replies = m.replies.saturating_add(1),
            CallOutcome::Miss => m.misses = m.misses.saturating_add(1),
            CallOutcome::Failure(e) => {
                m.failures = m.failures.saturating_add(1);
                let slot = m.failures_by_kind.entry(e.kind().to_owned()).or_insert(0);
                *slot = slot.saturating_add(1);
            }
        }
        m.total_micros = m.total_micros.saturating_add(micros);
        m.max_micros = m.max_micros.max(micros);
        m.fuel_consumed = m.fuel_consumed.saturating_add(fuel);
    }

    pub(crate) fn snapshot(&self) -> Vec<HandlerMetrics> {
        let mut out: Vec<_> = self.by_handler.lock().values().cloned().collect();
        out.sort_by(|a, b| (&a.module, &a.handler).cmp(&(&b.module, &b.handler)));
        out
    }
}
