//! Error types of the pipeline.

use crate::state::StateError;

/// Failure to configure, build or run the pipeline.
#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    /// The configuration is invalid.
    #[error("configuration: {0}")]
    Config(String),
    /// A stage could not be prepared (bad configuration section, missing resource).
    #[error("stage `{stage}`: {message}")]
    Setup {
        /// Stage name.
        stage: String,
        /// What went wrong.
        message: String,
    },
    /// The stage list is inconsistent (cycle, unknown name, unmet need).
    #[error("stage graph: {0}")]
    Graph(String),
    /// The bus failed.
    #[error("bus: {0}")]
    Bus(#[from] rsh_bus::BusError),
    /// The state backend failed.
    #[error("state: {0}")]
    State(#[from] StateError),
    /// A sink failed permanently.
    #[error("sink `{sink}`: {message}")]
    Sink {
        /// Sink name.
        sink: String,
        /// What went wrong.
        message: String,
    },
    /// Input/output error (configuration files, JSON-lines files).
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    /// The pipeline stopped before the operation completed.
    #[error("pipeline stopped: {0}")]
    Stopped(String),
}

impl WorkerError {
    /// A configuration error.
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// A stage setup error.
    pub fn setup(stage: &str, msg: impl Into<String>) -> Self {
        Self::Setup {
            stage: stage.to_owned(),
            message: msg.into(),
        }
    }
}
