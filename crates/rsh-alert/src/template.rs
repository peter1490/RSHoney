//! Title and summary templates: literal text with `{{placeholder}}` substitutions.
//!
//! A placeholder is either a field path resolved against the triggering event
//! (`{{source.ip}}`) or an engine variable starting with `$` (`{{$count}}`,
//! `{{$entities.user}}`). Substituted values come from attacker-controlled events, so they
//! are sanitised: control characters and bidirectional-override characters become spaces and
//! each value is capped in length; the whole rendering is capped too.

use serde_json::Value;

use crate::error::LoadIssue;
use crate::path::{FieldPath, floor_char_boundary, scalar_string};

/// Maximum template length.
pub const MAX_TEMPLATE_LEN: usize = 4_096;
/// Maximum length of one substituted value.
pub const MAX_VALUE_LEN: usize = 200;
/// Maximum values joined for a multi-valued placeholder.
pub const MAX_JOINED: usize = 10;

/// Engine variables available in templates.
pub const VARIABLES: &[&str] = &[
    "$rule",
    "$rule_version",
    "$severity",
    "$count",
    "$distinct",
    "$values",
    "$group",
    "$window",
    "$idle",
];

/// Entity kinds usable as `$entities.<kind>`.
pub const ENTITY_KINDS: &[&str] = &[
    "decoy",
    "session",
    "actor",
    "source",
    "vulnerability",
    "token",
    "user",
    "artifact",
    "sensor",
];

#[derive(Clone, Debug)]
enum Part {
    Lit(String),
    Field(FieldPath),
    Var(String),
}

/// A compiled template.
#[derive(Clone, Debug)]
pub struct Template {
    raw: String,
    parts: Vec<Part>,
}

/// Supplies engine variables during rendering.
pub trait VarSource {
    /// Value of `name` (with its `$`), or `None` when it does not apply to this alert.
    fn var(&self, name: &str) -> Option<String>;
}

impl Template {
    /// Compiles a template, validating every placeholder.
    pub fn parse(raw: &str, loc: &str) -> Result<Self, LoadIssue> {
        if raw.len() > MAX_TEMPLATE_LEN {
            return Err(LoadIssue::new(
                loc,
                format!("template longer than {MAX_TEMPLATE_LEN} bytes"),
            ));
        }
        let mut parts = Vec::new();
        let mut rest = raw;
        while let Some(open) = rest.find("{{") {
            if open > 0 {
                parts.push(Part::Lit(rest[..open].to_owned()));
            }
            let after = &rest[open + 2..];
            let Some(close) = after.find("}}") else {
                return Err(LoadIssue::new(
                    loc,
                    format!(
                        "unclosed placeholder starting at byte {}",
                        raw.len() - rest.len() + open
                    ),
                ));
            };
            let name = after[..close].trim();
            if name.is_empty() {
                return Err(LoadIssue::new(loc, "empty placeholder {{}}"));
            }
            if let Some(var) = name.strip_prefix('$') {
                let full = format!("${var}");
                let ok = VARIABLES.contains(&full.as_str())
                    || var
                        .strip_prefix("entities.")
                        .is_some_and(|k| ENTITY_KINDS.contains(&k));
                if !ok {
                    return Err(LoadIssue::new(
                        loc,
                        format!(
                            "unknown variable {{{{{full}}}}}; available: {} and $entities.<{}>",
                            VARIABLES.join(", "),
                            ENTITY_KINDS.join("|")
                        ),
                    ));
                }
                parts.push(Part::Var(full));
            } else {
                let p = FieldPath::parse(name)
                    .map_err(|m| LoadIssue::new(loc, format!("placeholder {{{{{name}}}}}: {m}")))?;
                parts.push(Part::Field(p));
            }
            rest = &after[close + 2..];
        }
        if rest.contains("}}") {
            return Err(LoadIssue::new(loc, "stray `}}` without a matching `{{`"));
        }
        if !rest.is_empty() {
            parts.push(Part::Lit(rest.to_owned()));
        }
        Ok(Self {
            raw: raw.to_owned(),
            parts,
        })
    }

    /// The template as written.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Renders against the triggering document and engine variables; missing values render
    /// as `?`. The output is at most `max_len` bytes.
    pub fn render(&self, doc: &Value, vars: &dyn VarSource, max_len: usize) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Lit(s) => out.push_str(s),
                Part::Field(p) => {
                    let vals: Vec<String> = p
                        .resolve(doc, MAX_JOINED)
                        .into_iter()
                        .filter_map(scalar_string)
                        .collect();
                    if vals.is_empty() {
                        out.push('?');
                    } else {
                        out.push_str(&sanitize(&vals.join(", "), MAX_VALUE_LEN));
                    }
                }
                Part::Var(name) => match vars.var(name) {
                    Some(v) => out.push_str(&sanitize(&v, MAX_VALUE_LEN)),
                    None => out.push('?'),
                },
            }
            if out.len() > max_len {
                break;
            }
        }
        if out.len() > max_len {
            let cut = floor_char_boundary(&out, max_len.saturating_sub(3));
            out.truncate(cut);
            out.push('…');
        }
        out
    }
}

/// Replaces control and bidirectional-formatting characters with spaces and caps the length.
pub fn sanitize(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len + 4));
    for c in s.chars() {
        if out.len() >= max_len {
            out.push('…');
            break;
        }
        let bad = c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}');
        out.push(if bad { ' ' } else { c });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct V;
    impl VarSource for V {
        fn var(&self, name: &str) -> Option<String> {
            match name {
                "$count" => Some("7".into()),
                _ => None,
            }
        }
    }

    #[test]
    fn renders_fields_and_vars() {
        let t = Template::parse(
            "{{$count}} logins from {{source.ip}} on {{x.y}} {{$group}}",
            "t",
        )
        .unwrap();
        let s = t.render(&json!({"source": {"ip": "203.0.113.9"}}), &V, 512);
        assert_eq!(s, "7 logins from 203.0.113.9 on ? ?");
    }

    #[test]
    fn sanitises_hostile_values() {
        let t = Template::parse("user {{user.name}}", "t").unwrap();
        let s = t.render(&json!({"user": {"name": "a\nb\u{202E}c\u{7}"}}), &V, 512);
        assert_eq!(s, "user a b c ");
        let long = "x".repeat(10_000);
        let s = t.render(&json!({"user": {"name": long}}), &V, 512);
        assert!(s.len() < 300);
        let s = t.render(&json!({"user": {"name": "y".repeat(150)}}), &V, 50);
        assert!(s.len() <= 52);
    }

    #[test]
    fn rejects_bad_templates() {
        assert!(Template::parse("{{source.ip", "t").is_err());
        assert!(Template::parse("{{$nope}}", "t").is_err());
        assert!(Template::parse("{{}}", "t").is_err());
        assert!(Template::parse("a }} b", "t").is_err());
        assert!(Template::parse("{{a b}}", "t").is_err());
        assert!(Template::parse("{{$entities.user}} {{$entities.source}}", "t").is_ok());
        assert!(Template::parse("{{$entities.planet}}", "t").is_err());
    }
}
