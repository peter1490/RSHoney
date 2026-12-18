//! Text templates used by personas and recorded-exchange descriptors.
//!
//! A template is literal text with placeholders:
//!
//! * `{name}` — a value from the rendering context (`{user}`, `{session.database}`…);
//! * `{name|default}` — the value, or `default` when the context has none;
//! * `{name:argument}` — a value computed from an argument, for example
//!   `{now:[year]-[month]-[day]}` (a `time` format description);
//! * `{{` and `}}` — literal braces.
//!
//! Text without braces is emitted byte for byte. Placeholder names are checked when a persona
//! or descriptor is validated; at run time an unknown name renders as its default or empty.

use serde::{Deserialize, Serialize};

/// A text template (see the module documentation).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Template(pub String);

/// A malformed template.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("bad template `{template}`: {reason}")]
pub struct TemplateError {
    /// The template text.
    pub template: String,
    /// What is wrong.
    pub reason: String,
}

/// One piece of a parsed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part<'a> {
    /// Literal text.
    Text(std::borrow::Cow<'a, str>),
    /// A placeholder.
    Var {
        /// Name before `:` or `|`.
        name: &'a str,
        /// Text after `:`.
        arg: Option<&'a str>,
        /// Text after `|`.
        default: Option<&'a str>,
    },
}

impl Template {
    /// A template from text.
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// The template text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Splits the template into parts.
    pub fn parts(&self) -> Result<Vec<Part<'_>>, TemplateError> {
        let s = self.0.as_str();
        let mut parts = Vec::new();
        let mut lit = String::new();
        let mut rest = s;
        while let Some(i) = rest.find(['{', '}']) {
            let (before, after) = rest.split_at(i);
            lit.push_str(before);
            if let Some(tail) = after.strip_prefix("{{") {
                lit.push('{');
                rest = tail;
                continue;
            }
            if let Some(tail) = after.strip_prefix("}}") {
                lit.push('}');
                rest = tail;
                continue;
            }
            if after.starts_with('}') {
                return Err(self.err("unmatched `}` (write `}}` for a literal brace)"));
            }
            let body_and_rest = after.get(1..).unwrap_or_default();
            let Some(close) = body_and_rest.find('}') else {
                return Err(self.err("unclosed `{`"));
            };
            let (body, tail) = body_and_rest.split_at(close);
            rest = tail.get(1..).unwrap_or_default();
            if !lit.is_empty() {
                parts.push(Part::Text(std::mem::take(&mut lit).into()));
            }
            let (name, arg, default) = match body.find([':', '|']) {
                Some(j) => {
                    let (n, r) = body.split_at(j);
                    let r = r.get(1..).unwrap_or_default();
                    if body.as_bytes().get(j) == Some(&b':') {
                        (n, Some(r), None)
                    } else {
                        (n, None, Some(r))
                    }
                }
                None => (body, None, None),
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
            {
                return Err(self.err(&format!("bad placeholder name `{name}`")));
            }
            parts.push(Part::Var { name, arg, default });
        }
        lit.push_str(rest);
        if !lit.is_empty() {
            parts.push(Part::Text(lit.into()));
        }
        Ok(parts)
    }

    fn err(&self, reason: &str) -> TemplateError {
        TemplateError {
            template: self.0.clone(),
            reason: reason.to_owned(),
        }
    }

    /// Checks syntax, and that every placeholder name is accepted by `known`.
    pub fn check(&self, known: &dyn Fn(&str) -> bool) -> Result<(), TemplateError> {
        for p in self.parts()? {
            if let Part::Var { name, .. } = p
                && !known(name)
            {
                return Err(self.err(&format!("unknown placeholder `{name}`")));
            }
        }
        Ok(())
    }

    /// The template has no placeholder.
    pub fn is_literal(&self) -> bool {
        !self.0.contains(['{', '}'])
    }

    /// Renders with `resolve(name, arg)`. Malformed templates render as their raw text.
    pub fn render(&self, resolve: &dyn Fn(&str, Option<&str>) -> Option<String>) -> String {
        if self.is_literal() {
            return self.0.clone();
        }
        let Ok(parts) = self.parts() else {
            return self.0.clone();
        };
        let mut out = String::with_capacity(self.0.len());
        for p in parts {
            match p {
                Part::Text(t) => out.push_str(&t),
                Part::Var { name, arg, default } => match resolve(name, arg) {
                    Some(v) => out.push_str(&v),
                    None => out.push_str(default.unwrap_or_default()),
                },
            }
        }
        out
    }
}

impl From<&str> for Template {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

/// Renders a Unix time with a `time` format description (version 1) at a UTC offset in
/// minutes. Returns `None` when the description or offset is invalid.
pub fn render_time(unix_nanos: i128, format: &str, utc_offset_minutes: i32) -> Option<String> {
    let items = time::format_description::parse_borrowed::<1>(format).ok()?;
    let offset = time::UtcOffset::from_whole_seconds(utc_offset_minutes.checked_mul(60)?).ok()?;
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(unix_nanos).ok()?;
    dt.to_offset(offset).format(&items).ok()
}

/// Checks a `time` format description.
pub fn check_time_format(format: &str) -> Result<(), String> {
    render_time(0, format, 0)
        .map(|_| ())
        .ok_or_else(|| format!("bad time format description `{format}`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_placeholders_defaults_and_escapes() {
        let t = Template::new("a {x} {{lit}} {y|dflt} {now:[year]} }} end");
        let out = t.render(&|n, a| match (n, a) {
            ("x", None) => Some("X".into()),
            ("now", Some(f)) => render_time(0, f, 0),
            _ => None,
        });
        assert_eq!(out, "a X {lit} dflt 1970 } end");
        assert!(t.check(&|n| n == "x" || n == "y" || n == "now").is_ok());
        assert!(t.check(&|n| n == "x").is_err());
    }

    #[test]
    fn rejects_malformed() {
        assert!(Template::new("{open").parts().is_err());
        assert!(Template::new("close}").parts().is_err());
        assert!(Template::new("{bad name}").parts().is_err());
        assert_eq!(Template::new("{open").render(&|_, _| None), "{open");
    }

    #[test]
    fn time_rendering() {
        assert_eq!(
            render_time(86_400_000_000_000, "[year]-[month]-[day] [hour]", 60).as_deref(),
            Some("1970-01-02 01")
        );
        assert!(check_time_format("[nonsense").is_err());
    }
}
