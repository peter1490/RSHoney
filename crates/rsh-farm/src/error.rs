//! Node-level errors.

use thiserror::Error;

/// Anything that stops the node, a decoy or a configuration from loading.
#[derive(Debug, Error)]
pub enum FarmError {
    /// The node configuration is invalid.
    #[error("configuration: {0}")]
    Config(String),
    /// The desired state could not be obtained.
    #[error("desired state: {0}")]
    DesiredState(String),
    /// The control plane did not deliver a document: no answer, a timeout, an HTTP error or a
    /// body that broke off. Nothing was received that could be judged.
    #[error("pull failed: {0}")]
    Pull(String),
    /// The control plane refused this node's token (or the token is unusable).
    #[error("node token: {0}")]
    NodeToken(String),
    /// The desired state's signature does not verify against the pinned keys.
    #[error("desired state signature refused: {0}")]
    Signature(String),
    /// A decoy could not be built from the desired state.
    #[error("decoy {decoy}: {reason}")]
    Build {
        /// Decoy identifier.
        decoy: String,
        /// What failed.
        reason: String,
    },
    /// A listener could not be opened.
    #[error("frontend: {0}")]
    Frontend(String),
    /// The event bus could not be set up.
    #[error("bus: {0}")]
    Bus(String),
    /// The recorder could not be set up.
    #[error("recorder: {0}")]
    Recorder(String),
    /// The twin pool or fake internet could not be set up.
    #[error("twins: {0}")]
    Twin(String),
    /// I/O on a local file.
    #[error("{path}: {source}")]
    Io {
        /// File involved.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
}

impl FarmError {
    /// Whether something was received, or the node's token was, and was refused: a document
    /// that does not verify, parse or follow on, or a token the control plane does not take.
    /// Anything else means nothing was received.
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::DesiredState(_) | Self::Signature(_) | Self::NodeToken(_)
        )
    }

    /// A build error for `decoy`.
    pub fn build(decoy: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Build {
            decoy: decoy.into(),
            reason: reason.into(),
        }
    }

    /// An I/O error on `path`.
    pub fn io(path: &std::path::Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.display().to_string(),
            source,
        }
    }
}
