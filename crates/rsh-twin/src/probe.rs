//! Containment and recorder health probes.
//!
//! The pool refuses sessions unless every probe has passed recently. A failing, erroring or
//! slow probe freezes the pool (fail closed). Implementations live with whatever they watch:
//! the recorder, the fake internet, host-level escape monitoring, egress counters.

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

/// Result of one probe check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProbeStatus {
    /// What the probe watches is working.
    Healthy,
    /// It is not; the pool must freeze.
    Failed { reason: String },
}

/// A health probe for something twin sessions depend on (containment, recording).
pub trait ContainmentProbe: Send + Sync + 'static {
    /// Stable name for events.
    fn name(&self) -> &str;
    /// Runs one check. The pool bounds it with a timeout; a timeout counts as a failure.
    fn check(&self) -> BoxFuture<'_, ProbeStatus>;
}

/// A probe whose status is set by hand. Doubles as a manual kill switch and as a test probe.
#[derive(Debug)]
pub struct StaticProbe {
    name: String,
    status: Mutex<ProbeStatus>,
}

impl StaticProbe {
    /// A probe that starts healthy.
    pub fn healthy(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Mutex::new(ProbeStatus::Healthy),
        }
    }

    /// Sets the status returned by later checks.
    pub fn set(&self, status: ProbeStatus) {
        *self.status.lock() = status;
    }

    /// Marks the probe failed.
    pub fn fail(&self, reason: impl Into<String>) {
        self.set(ProbeStatus::Failed {
            reason: reason.into(),
        });
    }
}

impl ContainmentProbe for StaticProbe {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self) -> BoxFuture<'_, ProbeStatus> {
        let status = self.status.lock().clone();
        Box::pin(async move { status })
    }
}
