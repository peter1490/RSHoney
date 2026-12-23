//! Library errors.

use thiserror::Error;

/// Errors returned by this crate. Analysis of hostile input never fails; only configuration,
/// descriptors, snapshots and analyst operations can.
#[derive(Debug, Error)]
pub enum NoveltyError {
    /// A marker descriptor or scoring configuration is malformed.
    #[error("invalid descriptor: {0}")]
    Descriptor(String),
    /// A configuration value is out of range.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// JSON (de)serialisation failed.
    #[error("serialisation: {0}")]
    Serde(#[from] serde_json::Error),
    /// A snapshot was produced by an incompatible version.
    #[error("incompatible snapshot: {0}")]
    Snapshot(String),
    /// The candidate does not exist.
    #[error("unknown candidate {0}")]
    UnknownCandidate(String),
    /// The verdict does not exist or was already reverted.
    #[error("unknown verdict {0}")]
    UnknownVerdict(String),
    /// As many suppressions are in force as the configuration allows; remove one first.
    #[error("the limit of {0} suppressions is reached")]
    SuppressionLimit(usize),
    /// A verdict with this identifier was already applied.
    #[error("duplicate verdict {0}")]
    DuplicateVerdict(String),
    /// The requested candidate state change is not allowed.
    #[error("invalid transition from {from} to {to}")]
    InvalidTransition {
        /// Current state.
        from: String,
        /// Requested state.
        to: String,
    },
}
