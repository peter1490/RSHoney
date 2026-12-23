//! Error types.

use std::time::Duration;

/// Errors from configuration, the pool and the drivers.
#[derive(Debug, thiserror::Error)]
pub enum TwinError {
    /// A configuration or descriptor value is invalid. Raised before anything is created.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// The pool is frozen (containment or recorder failure, or a manual kill switch). No
    /// session is granted until an operator unfreezes it.
    #[error("twin pool is frozen: {0}")]
    Frozen(String),
    /// The pool has not yet confirmed that containment is healthy, or the last confirmation is
    /// too old. Fail-closed: sessions are refused.
    #[error("twin pool is not ready: {0}")]
    NotReady(String),
    /// No twin of this kind can be handed out now.
    #[error("no twin capacity for kind {kind}: {reason}")]
    NoCapacity { kind: String, reason: String },
    /// The qualification policy denied the session.
    #[error("session not qualified for a twin: {reason}")]
    NotQualified {
        rule: Option<String>,
        reason: String,
    },
    /// The session was revoked: it never gets a twin again.
    #[error("session {0} was revoked")]
    SessionRevoked(String),
    /// The kind is not configured in this pool.
    #[error("unknown twin kind {0}")]
    UnknownKind(String),
    /// The driver has no twin with this identifier.
    #[error("unknown twin {0}")]
    UnknownTwin(String),
    /// The twin exposes no service with this name.
    #[error("twin {twin} exposes no service named {service}")]
    UnknownService { twin: String, service: String },
    /// The driver cannot do this (for example pause on a driver without that capability, or a
    /// backend descriptor written for another driver).
    #[error("driver {driver} does not support {what}")]
    Unsupported { driver: &'static str, what: String },
    /// The driver failed.
    #[error("driver {driver} failed during {op}: {detail}")]
    Driver {
        driver: &'static str,
        op: &'static str,
        detail: String,
    },
    /// A bounded operation did not finish in time.
    #[error("{op} timed out after {after:?}")]
    Timeout { op: &'static str, after: Duration },
    /// Underlying I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

impl TwinError {
    pub(crate) fn driver(
        driver: &'static str,
        op: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self::Driver {
            driver,
            op,
            detail: detail.into(),
        }
    }

    pub(crate) fn config(detail: impl Into<String>) -> Self {
        Self::Config(detail.into())
    }
}

/// Errors from the relay.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// Connecting to the twin service failed.
    #[error("cannot connect to twin service {service}: {detail}")]
    Connect { service: String, detail: String },
    /// Connecting to the twin service took too long.
    #[error("connecting to twin service {service} timed out after {after:?}")]
    ConnectTimeout { service: String, after: Duration },
    /// The twin exposes no such service on the lease.
    #[error("lease has no service named {0}")]
    UnknownService(String),
    /// Writing the request to the twin failed or timed out.
    #[error("sending to twin failed: {0}")]
    Send(String),
    /// Invalid relay limits.
    #[error("invalid relay limits: {0}")]
    Limits(String),
    /// The session was revoked before the relay started.
    #[error("session revoked")]
    Revoked,
}
