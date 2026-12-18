//! Error types.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Where in a bundle a problem was found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// Bundle-relative file path, `/`-separated (empty for bundle-wide problems).
    pub file: String,
    /// Path inside the YAML document, for example `routes[2].response.headers[1]`.
    pub path: String,
    /// 1-based line, when the YAML parser reported one.
    pub line: Option<usize>,
    /// 1-based column, when the YAML parser reported one.
    pub column: Option<usize>,
}

impl Location {
    /// A location in `file` at YAML `path`.
    pub fn new(file: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            path: path.into(),
            line: None,
            column: None,
        }
    }

    /// A child location (`path.child` or `path[child]`).
    pub fn child(&self, child: impl fmt::Display) -> Self {
        let child = child.to_string();
        let path = if self.path.is_empty() {
            child
        } else if child.starts_with('[') {
            format!("{}{}", self.path, child)
        } else {
            format!("{}.{}", self.path, child)
        };
        Self {
            file: self.file.clone(),
            path,
            line: None,
            column: None,
        }
    }

    /// A child location for an index.
    pub fn index(&self, i: usize) -> Self {
        self.child(format!("[{i}]"))
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.file.is_empty() {
            f.write_str("<bundle>")?;
        } else {
            f.write_str(&self.file)?;
        }
        if !self.path.is_empty() {
            write!(f, ": {}", self.path)?;
        }
        if let (Some(l), Some(c)) = (self.line, self.column) {
            write!(f, " (line {l}, column {c})")?;
        }
        Ok(())
    }
}

/// Severity of a [`Diagnostic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// The bundle is refused.
    Error,
    /// The bundle loads; the compiler should fix it.
    Warning,
}

/// One validation finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub location: Location,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{sev}: {}: {}", self.location, self.message)
    }
}

/// A bundle was refused. Holds every error found (validation continues after the first
/// error where it can), plus warnings.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct BundleError {
    pub diagnostics: Vec<Diagnostic>,
}

impl BundleError {
    /// A single error.
    pub fn single(location: Location, message: impl Into<String>) -> Self {
        Self {
            diagnostics: vec![Diagnostic {
                severity: Severity::Error,
                location,
                message: message.into(),
            }],
        }
    }

    /// Errors only.
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }

    /// True when some error message contains `needle` (test helper).
    pub fn mentions(&self, needle: &str) -> bool {
        self.errors()
            .any(|d| d.message.contains(needle) || d.location.to_string().contains(needle))
    }
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.errors().count();
        write!(f, "profile bundle refused ({n} error(s))")?;
        for d in &self.diagnostics {
            write!(f, "\n  {d}")?;
        }
        Ok(())
    }
}

/// A decoy could not be instantiated from a bundle (packs, facts, configuration).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InstantiateError {
    /// A pack named in the decoy configuration does not exist in the bundle.
    #[error("unknown vuln pack `{0}`")]
    UnknownPack(String),
    /// A pack's affected builds do not include the profile's build.
    #[error("vuln pack `{pack}` does not affect build `{build}` (affected: {affected:?})")]
    IncoherentPack {
        pack: String,
        build: String,
        affected: Vec<String>,
    },
    /// Persona facts referenced by the profile are missing or not scalar.
    #[error("persona facts missing or not scalar: {}", .0.iter().map(|(p, l)| format!("`{p}` (used at {l})")).collect::<Vec<_>>().join(", "))]
    MissingFacts(Vec<(String, Location)>),
}

/// Failure while rendering a template or a response.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum RenderError {
    /// A persona fact is missing or not a scalar.
    #[error("fact `{0}` is missing or not a scalar")]
    Fact(String),
    /// A value needs the request, and there is none (text rendering).
    #[error("`{0}` needs a request, and none is available here")]
    NoRequest(String),
    /// A value is scoped to a session, actor or decoy, and no state store was provided.
    #[error("variable `{0}` is stateful and no state was provided")]
    StateRequired(String),
    /// A honeytoken could not be resolved.
    #[error("honeytoken `{0}` could not be resolved")]
    Honeytoken(String),
    /// The rendered output exceeded the configured limit.
    #[error("rendered output exceeds {0} bytes")]
    TooLarge(usize),
    /// Variable evaluation went deeper than allowed.
    #[error("variable evaluation exceeded depth {0}")]
    TooDeep(u32),
    /// A time value could not be computed or formatted.
    #[error("time value: {0}")]
    Time(String),
    /// An extension generator failed.
    #[error("generator `{name}` failed: {message}")]
    Generator { name: String, message: String },
    /// Unknown template or text name.
    #[error("unknown template `{0}`")]
    UnknownTemplate(String),
    /// State store failure.
    #[error("state store: {0}")]
    State(String),
    /// An interim response rendered a status line that is not an interim one (1xx, not 101).
    #[error("interim response: {0}")]
    Interim(String),
}

/// Failure of a [`crate::StateStore`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum StateError {
    /// The store is unreachable or failed.
    #[error("state store unavailable: {0}")]
    Unavailable(String),
    /// The store is full.
    #[error("state store full")]
    Full,
    /// A stored value has an unexpected shape.
    #[error("corrupt state value: {0}")]
    Corrupt(String),
}
