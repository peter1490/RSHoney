//! Error types.

use thiserror::Error;

/// A dialect, persona or filesystem description that cannot be used.
///
/// Raised at load time, never while serving: a dialect that loads is internally consistent
/// (every referenced mode, group and template exists, every template and regular expression
/// compiles).
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{location}: {message}")]
pub struct DialectError {
    /// Where in the document the problem is, for example `modes.config.commands[2]`.
    pub location: String,
    pub message: String,
}

impl DialectError {
    /// Builds an error at `location`.
    pub fn new(location: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            location: location.into(),
            message: message.into(),
        }
    }
}

/// Errors returned by the public API of this crate.
#[derive(Debug, Error)]
pub enum ClishellError {
    /// The dialect or persona is unusable.
    #[error("invalid dialect: {0}")]
    Dialect(#[from] DialectError),
    /// YAML or JSON could not be parsed.
    #[error("cannot parse {what}: {detail}")]
    Parse { what: &'static str, detail: String },
    /// The underlying byte stream failed.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}
