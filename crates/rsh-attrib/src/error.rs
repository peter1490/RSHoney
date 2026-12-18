//! Errors of the strict rule loader.

use std::fmt;

/// A rule-file problem, located as precisely as possible: file, line and column when the YAML
/// parser knows them, the rule identifier, and the path inside the rule
/// (`when.all[1].regex`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleError {
    /// File name or other origin label given by the caller.
    pub origin: String,
    /// 1-based line, when known.
    pub line: Option<u32>,
    /// 1-based column, when known.
    pub column: Option<u32>,
    /// Identifier of the rule (signature or tool) concerned, when known.
    pub rule: Option<String>,
    /// Path to the offending element, when known (`signatures[2].when.any[0]`).
    pub path: Option<String>,
    /// What is wrong.
    pub message: String,
}

impl RuleError {
    pub(crate) fn new(origin: &str, message: impl Into<String>) -> Self {
        Self {
            origin: origin.to_owned(),
            line: None,
            column: None,
            rule: None,
            path: None,
            message: message.into(),
        }
    }

    pub(crate) fn with_rule(mut self, rule: &str) -> Self {
        self.rule = Some(rule.to_owned());
        self
    }

    pub(crate) fn with_path(mut self, path: impl Into<String>) -> Self {
        let p = path.into();
        if !p.is_empty() {
            self.path = Some(p);
        }
        self
    }

    /// Converts a YAML deserialisation error, splitting its path prefix and location off.
    pub(crate) fn from_yaml(origin: &str, err: &serde_yaml_ng::Error) -> Self {
        let mut message = err.to_string();
        let (line, column) = match err.location() {
            Some(loc) => {
                let suffix = format!(" at line {} column {}", loc.line(), loc.column());
                if let Some(stripped) = message.strip_suffix(&suffix) {
                    message = stripped.to_owned();
                }
                (
                    u32::try_from(loc.line()).ok(),
                    u32::try_from(loc.column()).ok(),
                )
            }
            None => (None, None),
        };
        // Up to two path prefixes: serde's (`signatures[3]`) and, for validation errors, the
        // path inside the rule (`when.all[1]`).
        let mut path: Option<String> = None;
        for _ in 0..2 {
            let Some((p, rest)) = message.split_once(": ") else {
                break;
            };
            if p.is_empty()
                || p == "."
                || !p
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_[].-".contains(c))
            {
                break;
            }
            let p = p.trim_start_matches('.');
            path = Some(match path {
                Some(prev) => format!("{prev}.{p}"),
                None => p.to_owned(),
            });
            message = rest.to_owned();
        }
        Self {
            origin: origin.to_owned(),
            line,
            column,
            rule: None,
            path,
            message,
        }
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.origin)?;
        if let Some(l) = self.line {
            write!(f, ":{l}")?;
            if let Some(c) = self.column {
                write!(f, ":{c}")?;
            }
        }
        f.write_str(": ")?;
        if let Some(r) = &self.rule {
            write!(f, "rule `{r}`: ")?;
        }
        if let Some(p) = &self.path {
            write!(f, "{p}: ")?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for RuleError {}
