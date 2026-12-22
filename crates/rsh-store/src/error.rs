//! The error type shared by every store.

use rsh_core::ports::PortError;

/// Whether retrying the same operation later can succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// Transient: the backend is down, overloaded or timed out. Retrying the same request (with
    /// back-off) can succeed, and is safe because every write in this crate is idempotent.
    Retryable,
    /// Permanent: the request itself is wrong, conflicts with stored data or breaks a limit.
    /// Retrying it unchanged fails again.
    Permanent,
}

/// Failure of a store operation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The backend is unreachable, refused the connection or answered with a server error.
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    /// The operation did not finish within its time limit.
    #[error("timed out: {0}")]
    Timeout(String),
    /// The backend refused the request as malformed or unsupported.
    #[error("backend rejected the request: {0}")]
    Rejected(String),
    /// The request failed validation before it reached the backend.
    #[error("invalid request: {0}")]
    Invalid(String),
    /// No record with this identifier.
    #[error("{kind} {id} not found")]
    NotFound {
        /// Kind of record.
        kind: &'static str,
        /// Its identifier.
        id: String,
    },
    /// Optimistic concurrency conflict: the record changed since it was read.
    #[error("{kind} {id}: expected revision {expected}, found {actual:?}")]
    Conflict {
        /// Kind of record.
        kind: &'static str,
        /// Its identifier.
        id: String,
        /// Revision the caller based its change on.
        expected: i64,
        /// Current revision (`None` when deleted).
        actual: Option<i64>,
    },
    /// A uniqueness or reference constraint failed.
    #[error("constraint violated: {0}")]
    Constraint(String),
    /// A configured limit was hit.
    #[error("limit exceeded: {what} (limit {limit})")]
    LimitExceeded {
        /// Which limit.
        what: &'static str,
        /// Its value.
        limit: u64,
    },
    /// Stored data failed an integrity check (hash mismatch, broken audit chain).
    #[error("integrity check failed: {0}")]
    Integrity(String),
    /// The database schema is missing, newer than this code, or was altered.
    #[error("schema: {0}")]
    Schema(String),
    /// The permission model refused the operation (database role, two-person rule).
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// The component was shut down.
    #[error("closed")]
    Closed,
}

impl StoreError {
    /// Retryable or permanent.
    pub fn class(&self) -> ErrorClass {
        match self {
            StoreError::Unavailable(_) | StoreError::Timeout(_) => ErrorClass::Retryable,
            _ => ErrorClass::Permanent,
        }
    }

    /// Shorthand for `class() == Retryable`.
    pub fn is_retryable(&self) -> bool {
        self.class() == ErrorClass::Retryable
    }

    /// An [`StoreError::Invalid`] from anything printable.
    pub fn invalid(msg: impl Into<String>) -> Self {
        StoreError::Invalid(msg.into())
    }
}

impl From<StoreError> for PortError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Unavailable(m) | StoreError::Timeout(m) => PortError::Unavailable(m),
            // A missing table or a revoked grant is for an operator to repair: the value is
            // not at fault, so the caller keeps it and retries.
            StoreError::Schema(m) => PortError::Unavailable(format!("schema: {m}")),
            StoreError::Forbidden(m) => PortError::Unavailable(format!("forbidden: {m}")),
            StoreError::LimitExceeded { what, limit } => PortError::LimitExceeded { what, limit },
            StoreError::Integrity(m) => PortError::Integrity(m),
            StoreError::Closed => PortError::Unavailable("store closed".into()),
            other => PortError::Invalid(other.to_string()),
        }
    }
}

impl From<PortError> for StoreError {
    fn from(e: PortError) -> Self {
        match e {
            PortError::Unavailable(m) => StoreError::Unavailable(m),
            PortError::LimitExceeded { what, limit } => StoreError::LimitExceeded { what, limit },
            PortError::Invalid(m) => StoreError::Invalid(m),
            PortError::Integrity(m) => StoreError::Integrity(m),
        }
    }
}

/// Shorthand result type.
pub type StoreResult<T> = Result<T, StoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert!(StoreError::Unavailable("x".into()).is_retryable());
        assert!(StoreError::Timeout("x".into()).is_retryable());
        assert!(!StoreError::Invalid("x".into()).is_retryable());
        assert!(!StoreError::Rejected("x".into()).is_retryable());
        assert_eq!(
            StoreError::Constraint("dup".into()).class(),
            ErrorClass::Permanent
        );
    }

    #[test]
    fn port_error_round_trip() {
        let p: PortError = StoreError::Integrity("bad".into()).into();
        assert_eq!(p, PortError::Integrity("bad".into()));
        let s: StoreError = PortError::Unavailable("down".into()).into();
        assert!(s.is_retryable());
    }

    /// What a port user keeps and retries, and what it gives up on.
    #[test]
    fn port_errors_say_whether_to_retry() {
        for later in [
            StoreError::Timeout("x".into()),
            StoreError::Schema("x".into()),
            StoreError::Forbidden("x".into()),
            StoreError::Closed,
        ] {
            let p: PortError = later.into();
            assert!(matches!(p, PortError::Unavailable(_)), "{p:?}");
        }
        for never in [
            StoreError::Invalid("x".into()),
            StoreError::Rejected("x".into()),
        ] {
            let p: PortError = never.into();
            assert!(matches!(p, PortError::Invalid(_)), "{p:?}");
        }
    }
}
