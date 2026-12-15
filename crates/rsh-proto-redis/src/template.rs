//! Persona text templates: literal text with `{name}` or `{name:N}` placeholders and `{{` /
//! `}}` escapes. Unknown names are rejected when the persona is validated.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Placeholder names a persona may use.
pub const KNOWN: &[&str] = &[
    "version",
    "run_id",
    "port",
    "proto",
    "client_id",
    "client_name",
    "client_ip",
    "client_port",
    "local_ip",
    "local_port",
    "user",
    "command",
    "subcommand",
    "args",
    "arg",
    "db",
    "keys",
    "expires",
    "param",
    "sha",
    "uptime_in_seconds",
    "uptime_in_days",
    "connected_clients",
    "used_memory",
    "used_memory_human",
    "total_commands_processed",
    "total_connections_received",
    "keyspace_hits",
    "keyspace_misses",
    "unix_time",
    "unix_time_ms",
    "rand_hex",
    "rand_digits",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Lit(String),
    Var(String, Option<usize>),
}

/// A parsed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    source: String,
    parts: Vec<Part>,
}

/// A template that does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("template `{source_text}`: {reason}")]
pub struct TemplateError {
    /// The template text.
    pub source_text: String,
    /// What is wrong.
    pub reason: String,
}

impl Template {
    /// Parses `text`.
    pub fn parse(text: &str) -> Result<Self, TemplateError> {
        let err = |r: &str| TemplateError {
            source_text: text.to_owned(),
            reason: r.to_owned(),
        };
        let mut parts = Vec::new();
        let mut lit = String::new();
        let mut it = text.chars().peekable();
        while let Some(c) = it.next() {
            match c {
                '{' if it.peek() == Some(&'{') => {
                    it.next();
                    lit.push('{');
                }
                '}' if it.peek() == Some(&'}') => {
                    it.next();
                    lit.push('}');
                }
                '{' => {
                    let mut name = String::new();
                    loop {
                        match it.next() {
                            Some('}') => break,
                            Some(ch) => name.push(ch),
                            None => return Err(err("unterminated placeholder")),
                        }
                    }
                    let (n, arg) = match name.split_once(':') {
                        Some((n, a)) => (
                            n.to_owned(),
                            Some(
                                a.parse::<usize>()
                                    .map_err(|_| err("bad placeholder argument"))?,
                            ),
                        ),
                        None => (name, None),
                    };
                    if !KNOWN.contains(&n.as_str()) {
                        return Err(err(&format!("unknown placeholder `{n}`")));
                    }
                    if arg.is_some_and(|a| a > 64) {
                        return Err(err("placeholder argument over 64"));
                    }
                    if !lit.is_empty() {
                        parts.push(Part::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(Part::Var(n, arg));
                }
                '}' => return Err(err("unmatched `}`")),
                other => lit.push(other),
            }
        }
        if !lit.is_empty() {
            parts.push(Part::Lit(lit));
        }
        Ok(Self {
            source: text.to_owned(),
            parts,
        })
    }

    /// Template text as written.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Renders with `lookup(name, arg)`; unresolved placeholders render empty.
    pub fn render(&self, lookup: &dyn Fn(&str, Option<usize>) -> Option<String>) -> String {
        let mut out = String::new();
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Var(n, a) => out.push_str(&lookup(n, *a).unwrap_or_default()),
            }
        }
        out
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

impl Serialize for Template {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.source)
    }
}

impl<'de> Deserialize<'de> for Template {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Template::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_renders() {
        let t = Template::parse("v{version} {{x}} {rand_hex:4}").unwrap();
        let s = t.render(&|n, a| match (n, a) {
            ("version", None) => Some("1.2".into()),
            ("rand_hex", Some(4)) => Some("abcd".into()),
            _ => None,
        });
        assert_eq!(s, "v1.2 {x} abcd");
        assert!(Template::parse("{nope}").is_err());
        assert!(Template::parse("{version").is_err());
        assert!(Template::parse("a}").is_err());
    }
}
