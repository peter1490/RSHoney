//! Error types.

use std::fmt;

use thiserror::Error;

/// One problem found while loading a rule pack or an engine configuration.
///
/// `location` is a path into the document (`rules[3].when.all[1]`); `rule` names the rule
/// when the problem is inside one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadIssue {
    /// Path into the document.
    pub location: String,
    /// Identifier of the enclosing rule, when known.
    pub rule: Option<String>,
    /// What is wrong and what is expected.
    pub message: String,
}

impl LoadIssue {
    pub(crate) fn new(location: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            location: location.into(),
            rule: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for LoadIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.rule {
            Some(r) => write!(f, "{} (rule {r}): {}", self.location, self.message),
            None => write!(f, "{}: {}", self.location, self.message),
        }
    }
}

/// Failure to load a rule pack or configuration.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum LoadError {
    /// The document is not valid YAML (or JSON).
    #[error("syntax error{}: {message}", fmt_pos(*.line, *.column))]
    Syntax {
        /// 1-based line, when the parser reported one.
        line: Option<usize>,
        /// 1-based column, when the parser reported one.
        column: Option<usize>,
        /// Parser message.
        message: String,
    },
    /// The document is larger than the configured limit.
    #[error("document is {size} bytes; the limit is {limit}")]
    TooLarge {
        /// Size of the input.
        size: usize,
        /// Limit.
        limit: usize,
    },
    /// The document parsed but is not a valid pack or configuration. Every problem found is
    /// listed (up to a bound).
    #[error("{} problem(s): {}", .0.len(), join_issues(.0))]
    Invalid(Vec<LoadIssue>),
}

fn fmt_pos(line: Option<usize>, column: Option<usize>) -> String {
    match (line, column) {
        (Some(l), Some(c)) => format!(" at line {l}, column {c}"),
        (Some(l), None) => format!(" at line {l}"),
        _ => String::new(),
    }
}

fn join_issues(v: &[LoadIssue]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

impl LoadError {
    /// The individual issues (empty for syntax and size errors).
    pub fn issues(&self) -> &[LoadIssue] {
        match self {
            LoadError::Invalid(v) => v,
            _ => &[],
        }
    }
}

/// Failure of a state-store operation.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("state store: {0}")]
pub struct StateError(pub String);

/// Failure to change the engine's suppression or routing configuration at run time.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// The configuration is invalid.
    #[error(transparent)]
    Load(#[from] LoadError),
    /// A mute or maintenance window was rejected.
    #[error("{0}")]
    Rejected(String),
}

/// Failure to restore a snapshot.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SnapshotError {
    /// The snapshot was produced by an incompatible format version.
    #[error("snapshot format {found} is not supported (expected {expected})")]
    Format {
        /// Version found.
        found: u32,
        /// Version this build reads.
        expected: u32,
    },
    /// The snapshot could not be decoded.
    #[error("snapshot decode: {0}")]
    Decode(String),
}
