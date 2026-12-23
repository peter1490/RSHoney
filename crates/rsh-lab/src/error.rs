//! Library error type.

use std::path::Path;

use thiserror::Error;

/// Errors of the lab tooling.
#[derive(Debug, Error)]
pub enum LabError {
    /// File-system access failed.
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// The corpus could not be loaded; the message lists every error.
    #[error("corpus errors:\n{0}")]
    Corpus(String),
    /// A target definition is malformed.
    #[error("target definition: {0}")]
    Target(String),
    /// A capture directory is malformed or inconsistent.
    #[error("capture: {0}")]
    Capture(String),
    /// Serialisation or deserialisation failed.
    #[error("{0}")]
    Format(String),
    /// Input is invalid for the requested operation.
    #[error("{0}")]
    Invalid(String),
    /// An external tool failed.
    #[error("tool: {0}")]
    Tool(String),
    /// Docker, or a container it runs, failed: the same work may succeed later.
    #[error("{0}")]
    Docker(String),
}

impl LabError {
    /// Wraps an I/O error with the path it concerns.
    pub fn io(path: &Path, source: std::io::Error) -> Self {
        LabError::Io {
            path: path.display().to_string(),
            source,
        }
    }
}

impl From<serde_json::Error> for LabError {
    fn from(e: serde_json::Error) -> Self {
        LabError::Format(format!("JSON: {e}"))
    }
}

impl From<serde_yaml_ng::Error> for LabError {
    fn from(e: serde_yaml_ng::Error) -> Self {
        LabError::Format(format!("YAML: {e}"))
    }
}
